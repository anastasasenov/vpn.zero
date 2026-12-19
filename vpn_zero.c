/**
 * VPN zero conf
 * 
 * Version 1.0.1
 * 
 * Compile with OpenSSL 3.0+ / 4.x:
 * 
 *   gcc -std=c11 -Wall -Wextra -O2 pqc_dtls13_vpn.c -o pqc_dtls13_vpn \
 *     -I/usr/local/ssl/include -L/usr/local/ssl/lib64 \
 *      -Wl,-rpath,/usr/local/ssl/lib64 \
 *      -lssl -lcrypto -lpthread
 *
 * Quick start in test mode (--test) : srvA <- vpn-tunnel -> srvB
 * 
 * sudo ./vpn_zero server --test # srvA
 * sudo ./vpn_zero client 192.168.0.13 --test # srvB
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_tun.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>


#define VPN_PORT 4433
#define MAX_CLIENTS 64
#define BUF_SIZE 2048
#define TUN_DEV_NAME "tun0"
#define VPN_SUBNET_PREFIX "10.99.0."

#define VER_MAJOR 1
#define VER_MINOR 2

/** Key rotation thresholds: 1 hour (3600s) OR 1,000,000 bytes */
#define KEY_UPDATE_INTERVAL_SEC 3600
#define KEY_UPDATE_MAX_BYTES    1000000ULL


/** Session for clinets */
typedef struct {

    int id;
    bool active;
    bool verified;
    SSL *ssl;
    uint32_t vpn_ip_net;      /* Network byte order */
    char vpn_ip_str[INET_ADDRSTRLEN];
    char peer_ip_str[INET_ADDRSTRLEN];
    uint16_t peer_port;
    char sas_code[16];
    time_t last_key_update;
    uint64_t bytes_since_key_update;
    pthread_mutex_t ssl_lock;

} client_session_t;

/** Client context */
typedef struct {

    SSL *ssl;
    pthread_mutex_t ssl_lock;
    volatile bool verified;
    time_t last_key_update;
    uint64_t bytes_since_key_update;

} client_ctx_t;

/** static globals */
static int g_tun_fd = -1;
static bool g_test_mode = false;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_tun_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_clients_lock = PTHREAD_MUTEX_INITIALIZER;
static client_session_t g_clients[MAX_CLIENTS];

/* logger ( thread-safe ) */
void vpn_log(
    const char *level,
    const char *fmt, ...) {

    pthread_mutex_lock(&g_log_lock);
    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_info);

    fprintf(stdout, "[%s] [%s] ", time_buf, level);
    va_list args;
    va_start(args, fmt);
    vfprintf(stdout, fmt, args);
    va_end(args);
    fprintf(stdout, "\n");
    fflush(stdout);
    pthread_mutex_unlock(&g_log_lock);
}

void log_openssl_errors(
    const char *context) {

    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        vpn_log("SSL-ERR", "%s: %s", context, buf);
    }
}

/** Create and configure Linux TUN virtual network interface (tun0) */
int setup_tun_interface(
    const char *dev_name,
    const char *ip_cidr) {

    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        vpn_log("ERROR", "Failed to open /dev/net/tun: %s (Requires root / CAP_NET_ADMIN)", strerror(errno));
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, dev_name, IFNAMSIZ - 1);

    if (ioctl(fd, TUNSETIFF, (void *)&ifr) < 0) {
        vpn_log("ERROR", "TUNSETIFF failed for %s: %s", dev_name, strerror(errno));
        close(fd);
        return -1;
    }

    vpn_log("INFO", "Created virtual network interface: %s", ifr.ifr_name);

    char cmd[256];
    /* MTU set to 1350 to accommodate DTLS 1.3 + UDP/IPv4 headers without IP fragmentation */
    snprintf(cmd, sizeof(cmd), "ip addr flush dev %s && ip addr add %s dev %s && ip link set dev %s up mtu 1350",
             ifr.ifr_name, ip_cidr, ifr.ifr_name, ifr.ifr_name);
    if (system(cmd) != 0) {
        vpn_log("ERROR", "Failed to configure IP address %s on %s", ip_cidr, ifr.ifr_name);
        close(fd);
        return -1;
    }

    vpn_log("INFO", "Interface %s is UP with address %s (MTU 1350)", ifr.ifr_name, ip_cidr);
    return fd;
}

/** Generate ephemeral PQC key (ML-DSA-65) and self-signed X.509 certificate strictly in RAM */
bool generate_ephemeral_pqc_credentials(
    SSL_CTX *ctx) {

    vpn_log("CRYPTO", "Generating ephemeral post-quantum ML-DSA-65 keypair in RAM...");
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    EVP_PKEY *pkey = NULL;

    if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        log_openssl_errors("ML-DSA-65 keygen");
        if (pctx) EVP_PKEY_CTX_free(pctx);
        return false;
    }
    EVP_PKEY_CTX_free(pctx);

    X509 *x509 = X509_new();
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 86400L);
    X509_set_pubkey(x509, pkey);

    X509_NAME *name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)"ZeroConf-DTLS13-PQC-VPN", -1, -1, 0);
    X509_set_issuer_name(x509, name);

    if (X509_sign(x509, pkey, NULL) == 0) {
        log_openssl_errors("X509_sign (ML-DSA-65)");
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return false;
    }

    if (SSL_CTX_use_certificate(ctx, x509) <= 0 || SSL_CTX_use_PrivateKey(ctx, pkey) <= 0) {
        log_openssl_errors("SSL_CTX_use_certificate/PrivateKey");
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return false;
    }

    X509_free(x509);
    EVP_PKEY_free(pkey);
    vpn_log("CRYPTO", "Ephemeral self-signed ML-DSA-65 certificate loaded into RAM (0 bytes written to disk).");
    return true;
}

/* Derive Short Authentication String (SAS) from the shared DTLS 1.3 session secret */
bool compute_session_sas(
    SSL *ssl,
    char *out_sas,
    size_t out_len) {

    unsigned char exported[32];
    const char *label = "EXPORTER-ZeroConf-DTLS13-PQC-SAS-v1";

    if (SSL_export_keying_material(ssl, exported, sizeof(exported),
                                   label, strlen(label), NULL, 0, 0) != 1) {
        log_openssl_errors("SSL_export_keying_material");
        return false;
    }

    uint32_t part1 = ((uint32_t)exported[0] << 24) | ((uint32_t)exported[1] << 16) |
                     ((uint32_t)exported[2] << 8)  | (uint32_t)exported[3];
    uint32_t part2 = ((uint32_t)exported[4] << 24) | ((uint32_t)exported[5] << 16) |
                     ((uint32_t)exported[6] << 8)  | (uint32_t)exported[7];

    snprintf(out_sas, out_len, "%04u-%04u", part1 % 10000, part2 % 10000);
    OPENSSL_cleanse(exported, sizeof(exported));

    return true;
}

/* Check key rotation conditions (1 hour elapsed OR > 1,000,000 bytes transferred) and trigger DTLS 1.3 KeyUpdate */
void check_and_rotate_keys(
    SSL *ssl,
    time_t *last_update,
    uint64_t *byte_counter,
    const char *peer_label) {

    time_t now = time(NULL);
    double elapsed = difftime(now, *last_update);

    if (elapsed >= KEY_UPDATE_INTERVAL_SEC || *byte_counter > KEY_UPDATE_MAX_BYTES) {
        const char *reason = (elapsed >= KEY_UPDATE_INTERVAL_SEC) ? "1-hour timer expired" : "1,000,000 bytes threshold exceeded";
        vpn_log("REKEY", "Initiating DTLS 1.3 KeyUpdate for %s (Reason: %s | Elapsed: %.0fs | Bytes: %llu)",
                peer_label, reason, elapsed, (unsigned long long)*byte_counter);

        if (SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED) == 1) {
            *last_update = now;
            *byte_counter = 0;
            vpn_log("REKEY", "DTLS 1.3 KeyUpdate successfully scheduled for %s.", peer_label);
        } else {
            log_openssl_errors("SSL_key_update");
        }
    }
}

/* Send a single datagram over DTLS 1.3 and update byte/time rotation counters */
bool dtls_send_datagram(
    SSL *ssl,
    pthread_mutex_t *lock,
    const uint8_t *buf,
    size_t len,
    time_t *last_update,
    uint64_t *byte_counter,
    const char *peer_label) {

    pthread_mutex_lock(lock);
    check_and_rotate_keys(ssl, last_update, byte_counter, peer_label);

    int ret = SSL_write(ssl, buf, (int)len);
    if (ret <= 0) {
        int err = SSL_get_error(ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            log_openssl_errors("SSL_write (DTLS)");
        }
        pthread_mutex_unlock(lock);
        return false;
    }

    *byte_counter += (uint64_t)ret;
    pthread_mutex_unlock(lock);
    return true;
}

/** Thread reading IPv4 packets from tun0 and routing them to the corresponding verified DTLS client */
void *server_tun_reader_thread(
    void *arg) {

    (void)arg;
    uint8_t buf[BUF_SIZE];

    vpn_log("INFO", "Started TUN reader thread on %s for packet routing.", TUN_DEV_NAME);
    while (1) {
        int n = read(g_tun_fd, buf, sizeof(buf));
        if (n <= 0) {
            if (errno == EINTR) continue;
            vpn_log("ERROR", "Error reading from %s: %s", TUN_DEV_NAME, strerror(errno));
            break;
        }

        /* Validate IPv4 header */
        if (n < 20 || (buf[0] >> 4) != 4) continue;

        uint32_t dst_ip;
        memcpy(&dst_ip, buf + 16, 4);

        pthread_mutex_lock(&g_clients_lock);
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (g_clients[i].active && g_clients[i].vpn_ip_net == dst_ip) {
                if (g_clients[i].verified) {
                    char label[64];
                    snprintf(label, sizeof(label), "Client #%d (%s)", g_clients[i].id, g_clients[i].vpn_ip_str);
                    if (!dtls_send_datagram(g_clients[i].ssl, &g_clients[i].ssl_lock, buf, (size_t)n,
                                            &g_clients[i].last_key_update, &g_clients[i].bytes_since_key_update, label)) {
                        vpn_log("WARN", "Failed to send %d-byte datagram to %s", n, label);
                    }
                }
                break;
            }
        }
        pthread_mutex_unlock(&g_clients_lock);
    }
    return NULL;
}

/* Per-client worker thread handling DTLS 1.3 handshake, SAS verification, and datagram forwarding */
void *server_client_handler(
    void *arg) {

    client_session_t *client = (client_session_t *)arg;
    uint8_t buf[BUF_SIZE];
    char label[64];
    snprintf(label, sizeof(label), "Client #%d (%s)", client->id, client->vpn_ip_str);

    vpn_log("CONN", "Client #%d (%s:%u): Starting DTLS 1.3 PQC handshake...",
            client->id, client->peer_ip_str, client->peer_port);

    /* Complete DTLS 1.3 handshake on the accepted listener connection */
    pthread_mutex_lock(&client->ssl_lock);
    int hs_ret = SSL_accept(client->ssl);
    pthread_mutex_unlock(&client->ssl_lock);
    
    if (hs_ret <= 0) {
        log_openssl_errors("SSL_accept (DTLS 1.3)");
        goto cleanup; /** @note goto */
    }

    char group_name[64] = "unknown";
    int nid = SSL_get_shared_group(client->ssl, 0);
    if (nid != 0) {
        const char *g = SSL_group_to_name(client->ssl, nid);
        if (g) snprintf(group_name, sizeof(group_name), "%s", g);
    }

    if (!compute_session_sas(client->ssl, client->sas_code, sizeof(client->sas_code))) {
        goto cleanup;  /** @note goto */
    }

    /* Send dynamically assigned VPN IP address as the first DTLS application datagram */
    if (!dtls_send_datagram(client->ssl, &client->ssl_lock,
                            (uint8_t *)client->vpn_ip_str, strlen(client->vpn_ip_str) + 1,
                            &client->last_key_update, &client->bytes_since_key_update, label)) {
        vpn_log("ERROR", "Client #%d: Failed to send VPN IP assignment datagram.", client->id);
        goto cleanup; /** @note goto */
    }

    vpn_log("AUTH", "=================================================================");
    vpn_log("AUTH", "NEW DTLS 1.3 CLIENT #%d from %s:%u -> Assigned VPN IP: %s",
            client->id, client->peer_ip_str, client->peer_port, client->vpn_ip_str);
    vpn_log("AUTH", "Protocol: %s | Cipher: %s | PQC Group: %s",
            SSL_get_version(client->ssl), SSL_get_cipher(client->ssl), group_name);
    vpn_log("AUTH", "SAS VERIFICATION CODE: [ %s ]", client->sas_code);
    
    if (g_test_mode) {
        client->verified = true;
        vpn_log("TEST-MODE", "Auto-approving Client #%d SAS code [%s] in test mode! Tunnel is ACTIVE.",
                client->id, client->sas_code);
    } else {
        vpn_log("AUTH", "Traffic is BLOCKED until verified! Type 'approve %d' in server console.", client->id);
    }
    vpn_log("AUTH", "=================================================================");

    while (1) {
        int n = SSL_read(client->ssl, buf, sizeof(buf));
        if (n <= 0) {
            int err = SSL_get_error(client->ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                usleep(1000);
                continue;
            }
            if (err == SSL_ERROR_ZERO_RETURN) {
                vpn_log("CONN", "Client #%d (%s) closed DTLS session cleanly.", client->id, client->vpn_ip_str);
            } else {
                vpn_log("CONN", "Client #%d (%s) disconnected or DTLS error (%d).", client->id, client->vpn_ip_str, err);
            }
            break;
        }

        pthread_mutex_lock(&client->ssl_lock);
        client->bytes_since_key_update += (uint64_t)n;
        check_and_rotate_keys(client->ssl, &client->last_key_update, &client->bytes_since_key_update, label);
        pthread_mutex_unlock(&client->ssl_lock);

        if (!client->verified) {
            vpn_log("SEC", "Dropped %d-byte datagram from unverified Client #%d (%s).",
                    n, client->id, client->vpn_ip_str);
            continue;
        }

        if (n < 20 || (buf[0] >> 4) != 4) continue;

        /* Check if destination IP belongs to another VPN client (client-to-client routing) */
        uint32_t dst_ip;
        memcpy(&dst_ip, buf + 16, 4);
        bool routed_to_peer = false;

        pthread_mutex_lock(&g_clients_lock);
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (g_clients[i].active && g_clients[i].verified &&
                g_clients[i].id != client->id && g_clients[i].vpn_ip_net == dst_ip) {
                char dst_label[64];
                snprintf(dst_label, sizeof(dst_label), "Client #%d (%s)", g_clients[i].id, g_clients[i].vpn_ip_str);
                dtls_send_datagram(g_clients[i].ssl, &g_clients[i].ssl_lock, buf, (size_t)n,
                                   &g_clients[i].last_key_update, &g_clients[i].bytes_since_key_update, dst_label);
                routed_to_peer = true;
                break;
            }
        }
        pthread_mutex_unlock(&g_clients_lock);

        if (!routed_to_peer) {
            pthread_mutex_lock(&g_tun_lock);
            if (write(g_tun_fd, buf, n) < 0) {
                vpn_log("ERROR", "Error writing to %s: %s", TUN_DEV_NAME, strerror(errno));
            }
            pthread_mutex_unlock(&g_tun_lock);
        }
    }

cleanup:
    pthread_mutex_lock(&g_clients_lock);
    pthread_mutex_lock(&client->ssl_lock);
    if (client->ssl) {
        SSL_shutdown(client->ssl);
        SSL_free(client->ssl);
        client->ssl = NULL;
    }
    pthread_mutex_unlock(&client->ssl_lock);
    pthread_mutex_destroy(&client->ssl_lock);
    client->active = false;
    client->verified = false;
    vpn_log("INFO", "Cleaned up resources for Client #%d (%s).", client->id, client->vpn_ip_str);
    pthread_mutex_unlock(&g_clients_lock);

    return NULL;
}

/** Interactive server console thread for SAS approval and monitoring */
void *server_console_thread(
    void *arg) {

    (void)arg;
    char line[128];
    vpn_log("INFO", "Server console ready. Commands: 'list', 'approve <id>', 'kick <id>'.");
    
    while (fgets(line, sizeof(line), stdin)) {
        int target_id = -1;
        if (strncmp(line, "list", 4) == 0) {
            pthread_mutex_lock(&g_clients_lock);
            vpn_log("STATUS", "--- Active DTLS 1.3 VPN Sessions ---");
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (g_clients[i].active) {
                    vpn_log("STATUS", "ID: %d | Peer: %s:%u | VPN: %s | SAS: [%s] | Bytes since rekey: %llu | Status: %s",
                            g_clients[i].id, g_clients[i].peer_ip_str, g_clients[i].peer_port,
                            g_clients[i].vpn_ip_str, g_clients[i].sas_code,
                            (unsigned long long)g_clients[i].bytes_since_key_update,
                            g_clients[i].verified ? "VERIFIED (100% Protected)" : "PENDING APPROVAL");
                }
            }
            pthread_mutex_unlock(&g_clients_lock);
        } else if (sscanf(line, "approve %d", &target_id) == 1) {
            pthread_mutex_lock(&g_clients_lock);
            bool found = false;
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (g_clients[i].active && g_clients[i].id == target_id) {
                    g_clients[i].verified = true;
                    found = true;
                    vpn_log("SEC", "Client #%d (%s) APPROVED! Tunnel is 100%% protected and active.",
                            target_id, g_clients[i].vpn_ip_str);
                    break;
                }
            }
            if (!found) vpn_log("WARN", "No active client found with ID %d.", target_id);
            pthread_mutex_unlock(&g_clients_lock);
        } else if (sscanf(line, "kick %d", &target_id) == 1) {
            pthread_mutex_lock(&g_clients_lock);
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (g_clients[i].active && g_clients[i].id == target_id) {
                    vpn_log("SEC", "Terminating Client #%d by operator command.", target_id);
                    pthread_mutex_lock(&g_clients[i].ssl_lock);
                    if (g_clients[i].ssl) SSL_shutdown(g_clients[i].ssl);
                    pthread_mutex_unlock(&g_clients[i].ssl_lock);
                    break;
                }
            }
            pthread_mutex_unlock(&g_clients_lock);
        }
    }

    return NULL;
}

int run_server(void) {

    vpn_log("INFO", "Starting Zero-Conf DTLS 1.3 PQC VPN SERVER (OpenSSL: %s)...", OpenSSL_version(OPENSSL_VERSION));
    if (g_test_mode) {
        vpn_log("WARN", "TEST MODE ENABLED: SAS codes will be automatically accepted without manual verification!");
    }
    
    g_tun_fd = setup_tun_interface(TUN_DEV_NAME, "10.99.0.1/24");
    if (g_tun_fd < 0) return 1;

    SSL_CTX *ctx = SSL_CTX_new(DTLS_server_method());
    if (!ctx) {
        log_openssl_errors("SSL_CTX_new(DTLS_server_method)");
        return 1;
    }

    if (SSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION) != 1) {
        log_openssl_errors("SSL_CTX_set_min_proto_version(DTLS1_3_VERSION)");
        return 1;
    }

    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:MLKEM768:X25519") == 1) {
        vpn_log("CRYPTO", "Enabled hybrid post-quantum key exchange: X25519MLKEM768");
    } else {
        vpn_log("WARN", "Failed to set X25519MLKEM768, falling back to default groups.");
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if (!generate_ephemeral_pqc_credentials(ctx)) {
        SSL_CTX_free(ctx);
        return 1;
    }

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        vpn_log("ERROR", "Failed to create UDP socket: %s", strerror(errno));
        return 1;
    }

    int opt = 1;
    setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(VPN_PORT);

    if (bind(udp_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        vpn_log("ERROR", "Failed to bind UDP port %d: %s", VPN_PORT, strerror(errno));
        close(udp_fd);
        return 1;
    }

    SSL *listener = SSL_new_listener(ctx, 0);
    if (!listener) {
        log_openssl_errors("SSL_new_listener");
        close(udp_fd);
        return 1;
    }

    BIO *bio = BIO_new_dgram(udp_fd, BIO_NOCLOSE);
    if (!bio) {
        log_openssl_errors("BIO_new_dgram");
        SSL_free(listener);
        close(udp_fd);
        return 1;
    }

    SSL_set_bio(listener, bio, bio);
    if (SSL_listen(listener) != 1) {
        log_openssl_errors("SSL_listen");
        SSL_free(listener);
        close(udp_fd);
        return 1;
    }

    pthread_t tun_tid, console_tid;
    pthread_create(&tun_tid, NULL, server_tun_reader_thread, NULL);
    pthread_create(&console_tid, NULL, server_console_thread, NULL);

    vpn_log("INFO", "DTLS 1.3 Listener active on UDP 0.0.0.0:%d. Waiting for clients...", VPN_PORT);
    int next_id = 1;

    while (1) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            int err = SSL_get_error(listener, 0);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                usleep(1000);
                continue;
            }
            log_openssl_errors("SSL_accept_connection");
            usleep(10000);
            continue;
        }

        pthread_mutex_lock(&g_clients_lock);
        int slot = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!g_clients[i].active) {
                slot = i;
                break;
            }
        }

        if (slot == -1) {
            pthread_mutex_unlock(&g_clients_lock);
            vpn_log("WARN", "Max client limit (%d) reached, dropping incoming DTLS connection.", MAX_CLIENTS);
            SSL_free(conn);
            continue;
        }

        client_session_t *c = &g_clients[slot];
        memset(c, 0, sizeof(client_session_t));
        c->id = next_id++;
        c->active = true;
        c->verified = false;
        c->ssl = conn;
        c->last_key_update = time(NULL);
        c->bytes_since_key_update = 0;
        pthread_mutex_init(&c->ssl_lock, NULL);

        BIO_ADDR *peer_addr = BIO_ADDR_new();
        BIO *conn_rbio = SSL_get_rbio(conn);
        if (peer_addr && conn_rbio && BIO_dgram_get_peer(conn_rbio, peer_addr) > 0) {
            char *ip_s = BIO_ADDR_hostname_string(peer_addr, 1);
            if (ip_s) {
                snprintf(c->peer_ip_str, sizeof(c->peer_ip_str), "%s", ip_s);
                OPENSSL_free(ip_s);
            }
            c->peer_port = ntohs(BIO_ADDR_rawport(peer_addr));
        } else {
            snprintf(c->peer_ip_str, sizeof(c->peer_ip_str), "unknown");
        }
        if (peer_addr) BIO_ADDR_free(peer_addr);

        snprintf(c->vpn_ip_str, sizeof(c->vpn_ip_str), "%s%d", VPN_SUBNET_PREFIX, slot + 2);
        inet_pton(AF_INET, c->vpn_ip_str, &c->vpn_ip_net);

        pthread_t tid;
        pthread_create(&tid, NULL, server_client_handler, c);
        pthread_detach(tid);
        pthread_mutex_unlock(&g_clients_lock);
    }

    SSL_free(listener);
    close(udp_fd);
    SSL_CTX_free(ctx);
    return 0;
}

void *client_tun_reader_thread(void *arg) {
    client_ctx_t *cctx = (client_ctx_t *)arg;
    uint8_t buf[BUF_SIZE];
    
    while (1) {
        int n = read(g_tun_fd, buf, sizeof(buf));
        if (n <= 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!cctx->verified) continue;
        if (n < 20 || (buf[0] >> 4) != 4) continue;
        
        if (!dtls_send_datagram(cctx->ssl, &cctx->ssl_lock, buf, (size_t)n,
                                &cctx->last_key_update, &cctx->bytes_since_key_update, "Server")) {
            vpn_log("ERROR", "Failed to send datagram to DTLS server.");
        }
    }
    return NULL;
}

int run_client(
    const char *server_ip) {

    vpn_log("INFO", "Starting Zero-Conf DTLS 1.3 PQC VPN CLIENT (OpenSSL: %s)...", OpenSSL_version(OPENSSL_VERSION));
    if (g_test_mode) {
        vpn_log("WARN", "TEST MODE ENABLED: SAS code will be automatically confirmed!");
    }

    SSL_CTX *ctx = SSL_CTX_new(DTLS_client_method());
    if (!ctx) {
        log_openssl_errors("SSL_CTX_new(DTLS_client_method)");
        return 1;
    }

    if (SSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION) != 1) {
        log_openssl_errors("SSL_CTX_set_min_proto_version(DTLS1_3_VERSION)");
        return 1;
    }

    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:MLKEM768:X25519") == 1) {
        vpn_log("CRYPTO", "Enabled hybrid post-quantum key exchange: X25519MLKEM768");
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        vpn_log("ERROR", "Failed to create UDP socket: %s", strerror(errno));
        return 1;
    }

    struct sockaddr_in srv_addr;
    memset(&srv_addr, 0, sizeof(srv_addr));
    srv_addr.sin_family = AF_INET;
    srv_addr.sin_port = htons(VPN_PORT);
    
    if (inet_pton(AF_INET, server_ip, &srv_addr.sin_addr) <= 0) {
        vpn_log("ERROR", "Invalid server IPv4 address: %s", server_ip);
        close(udp_fd);
        return 1;
    }

    if (connect(udp_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr)) < 0) {
        vpn_log("ERROR", "UDP connect failed: %s", strerror(errno));
        close(udp_fd);
        return 1;
    }

    SSL *ssl = SSL_new(ctx);
    BIO *bio = BIO_new_dgram(udp_fd, BIO_NOCLOSE);
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &srv_addr);
    SSL_set_bio(ssl, bio, bio);

    vpn_log("CONN", "Initiating DTLS 1.3 PQC handshake with server %s:%d...", server_ip, VPN_PORT);
    if (SSL_connect(ssl) <= 0) {
        log_openssl_errors("SSL_connect (DTLS 1.3)");
        SSL_free(ssl);
        close(udp_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    char group_name[64] = "unknown";
    int nid = SSL_get_shared_group(ssl, 0);
    if (nid != 0) {
        const char *g = SSL_group_to_name(ssl, nid);
        if (g) snprintf(group_name, sizeof(group_name), "%s", g);
    }

    char sas_code[16];
    if (!compute_session_sas(ssl, sas_code, sizeof(sas_code))) {
        SSL_free(ssl);
        close(udp_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    uint8_t ip_buf[64];
    int ip_len = SSL_read(ssl, ip_buf, sizeof(ip_buf) - 1);
    if (ip_len <= 0) {
        log_openssl_errors("SSL_read (VPN IP assignment)");
        vpn_log("ERROR", "Failed to receive VPN IP assignment from server.");
        SSL_free(ssl);
        close(udp_fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    ip_buf[ip_len] = '\0';

    char cidr[80];
    snprintf(cidr, sizeof(cidr), "%s/24", (char *)ip_buf);

    vpn_log("AUTH", "=================================================================");
    vpn_log("AUTH", "CONNECTED TO DTLS 1.3 SERVER %s | Assigned VPN IP: %s", server_ip, cidr);
    vpn_log("AUTH", "Protocol: %s | Cipher: %s | PQC Group: %s",
            SSL_get_version(ssl), SSL_get_cipher(ssl), group_name);
    vpn_log("AUTH", "SAS VERIFICATION CODE: [ %s ]", sas_code);
    
    if (g_test_mode) {
        vpn_log("TEST-MODE", "Auto-confirming SAS code [%s] in test mode!", sas_code);
    } else {
        vpn_log("AUTH", "Compare this code with the server! Do they match? Enter 'y' to confirm:");
    }
    vpn_log("AUTH", "=================================================================");

    if (!g_test_mode) {
        char ans[16];
        if (!fgets(ans, sizeof(ans), stdin) || (ans[0] != 'y' && ans[0] != 'Y')) {
            vpn_log("SEC", "SAS code NOT confirmed! Aborting connection due to potential MITM attack.");
            SSL_shutdown(ssl);
            SSL_free(ssl);
            close(udp_fd);
            SSL_CTX_free(ctx);
            return 1;
        }
    }

    g_tun_fd = setup_tun_interface(TUN_DEV_NAME, cidr);
    if (g_tun_fd < 0) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(udp_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    client_ctx_t cctx;
    cctx.ssl = ssl;
    pthread_mutex_init(&cctx.ssl_lock, NULL);
    cctx.verified = true;
    cctx.last_key_update = time(NULL);
    cctx.bytes_since_key_update = 0;

    vpn_log("SEC", "SAS verified! DTLS 1.3 VPN tunnel (%s <-> 10.99.0.1) is 100%% protected.", (char *)ip_buf);

    pthread_t tun_tid;
    pthread_create(&tun_tid, NULL, client_tun_reader_thread, &cctx);

    uint8_t buf[BUF_SIZE];
    while (1) {
        int n = SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                usleep(1000);
                continue;
            }
            vpn_log("CONN", "Connection to DTLS 1.3 server closed (err=%d).", err);
            break;
        }

        pthread_mutex_lock(&cctx.ssl_lock);
        cctx.bytes_since_key_update += (uint64_t)n;
        check_and_rotate_keys(ssl, &cctx.last_key_update, &cctx.bytes_since_key_update, "Server");
        pthread_mutex_unlock(&cctx.ssl_lock);

        if (write(g_tun_fd, buf, n) < 0) {
            vpn_log("ERROR", "Error writing to %s: %s", TUN_DEV_NAME, strerror(errno));
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(udp_fd);
    SSL_CTX_free(ctx);
    return 0;
}

/** entry point */
int main(
    int argc,
    char **argv) {

    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) {
        fprintf(stderr, "%s %d.%d\n", argv[0], VER_MAJOR, VER_MINOR);
        fprintf(stderr, "Usage:\n");
        fprintf(stderr, "  Server mode: sudo %s server [--test]\n", argv[0]);
        fprintf(stderr, "  Client mode: sudo %s client <SERVER_LAN_IPv4> [--test]\n", argv[0]);
        return 1;
    }

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--test") == 0) {
            g_test_mode = true;
        }
    }

    if (strcmp(argv[1], "server") == 0) {
        return run_server();
    } else if (strcmp(argv[1], "client") == 0) {
        if (argc < 3 || strcmp(argv[2], "--test") == 0) {
            fprintf(stderr, "Error: Specify server IPv4 address (e.g., 192.168.1.10)\n");
            return 1;
        }
        return run_client(argv[2]);
    } else {
        fprintf(stderr, "Unknown mode: %s\n", argv[1]);
        return 1;
    }
}

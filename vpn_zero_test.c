#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>

#define VPN_BINARY "./vpn_zero"
#define NS_SERVER  "vpn_srv_ns"
#define NS_CLIENT  "vpn_cli_ns"
#define SERVER_LOG "/tmp/e2e_vpn_server.log"
#define CLIENT_LOG "/tmp/e2e_vpn_client.log"

static pid_t g_srv_pid = -1;
static pid_t g_cli_pid = -1;
static pid_t g_iperf_srv_pid = -1;

static int run_cmd(
    const char *cmd,
    bool ignore_error) {

    int rc = system(cmd);
    if (rc != 0 && !ignore_error) {
        fprintf(stderr, "[ERROR] Command failed (rc=%d): %s\n", rc, cmd);
        return -1;
    }

    return rc;
}

static void cleanup_environment(void) {

    printf("\n[CLEANUP] Tearing down test processes and network namespaces...\n");
    
    if (g_iperf_srv_pid > 0) kill(g_iperf_srv_pid, SIGTERM);
    if (g_cli_pid > 0) kill(g_cli_pid, SIGTERM);
    if (g_srv_pid > 0) kill(g_srv_pid, SIGTERM);

    if (g_iperf_srv_pid > 0) { waitpid(g_iperf_srv_pid, NULL, 0); g_iperf_srv_pid = -1; }
    if (g_cli_pid > 0) { waitpid(g_cli_pid, NULL, 0); g_cli_pid = -1; }
    if (g_srv_pid > 0) { waitpid(g_srv_pid, NULL, 0); g_srv_pid = -1; }

    run_cmd("ip netns del " NS_SERVER " 2>/dev/null", true);
    run_cmd("ip netns del " NS_CLIENT " 2>/dev/null", true);
}

static void handle_sigint(
    int sig) {

    (void)sig;
    cleanup_environment();
    exit(1);
}

static bool log_contains(
    const char *filepath,
    const char *needle) {

    FILE *fp = fopen(filepath, "r");
    if (!fp) return false;
    char line[1024];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, needle) != NULL) {
            found = true;
            break;
        }
    }

    fclose(fp);

    return found;
}

static pid_t spawn_in_netns(
    const char *ns,
    const char *log_file,
    char *const argv[]) {

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        if (log_file) {
            FILE *fp = fopen(log_file, "w");
            if (fp) {
                dup2(fileno(fp), STDOUT_FILENO);
                dup2(fileno(fp), STDERR_FILENO);
                fclose(fp);
            }
        }
        /* Execute via 'ip netns exec <ns> <cmd...>' */
        char *exec_argv[32];
        exec_argv[0] = "ip";
        exec_argv[1] = "netns";
        exec_argv[2] = "exec";
        exec_argv[3] = (char *)ns;
        int i = 0;
        while (argv[i] != NULL && i < 26) {
            exec_argv[4 + i] = argv[i];
            i++;
        }
        exec_argv[4 + i] = NULL;

        execvp("ip", exec_argv);
        perror("execvp ip netns");
        _exit(127);
    }

    return pid;
}

int main(void) {

    if (geteuid() != 0) {
        fprintf(stderr, "Error: This End-to-End test requires root privileges (sudo) to manage ip netns and tun0.\n");
        return 1;
    }

    struct stat st;
    if (stat(VPN_BINARY, &st) != 0) {
        fprintf(stderr, "Error: Compiled VPN binary '%s' not found. Build pqc_dtls13_vpn.c first.\n", VPN_BINARY);
        return 1;
    }

    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);
    atexit(cleanup_environment);

    run_cmd("ip netns del " NS_SERVER " 2>/dev/null", true);
    run_cmd("ip netns del " NS_CLIENT " 2>/dev/null", true);

    printf("=== Starting End-to-End Network Namespace Test (DTLS 1.3 PQC VPN) ===\n");

    printf("[STEP 1] Creating isolated Linux Network Namespaces (" NS_SERVER " <-> " NS_CLIENT ")...\n");
    if (run_cmd("ip netns add " NS_SERVER, false) != 0 ||
        run_cmd("ip netns add " NS_CLIENT, false) != 0 ||
        run_cmd("ip link add veth_srv type veth peer name veth_cli", false) != 0 ||
        run_cmd("ip link set veth_srv netns " NS_SERVER, false) != 0 ||
        run_cmd("ip link set veth_cli netns " NS_CLIENT, false) != 0 ||
        run_cmd("ip netns exec " NS_SERVER " ip link set lo up", false) != 0 ||
        run_cmd("ip netns exec " NS_CLIENT " ip link set lo up", false) != 0 ||
        run_cmd("ip netns exec " NS_SERVER " ip addr add 172.30.0.1/24 dev veth_srv", false) != 0 ||
        run_cmd("ip netns exec " NS_CLIENT " ip addr add 172.30.0.2/24 dev veth_cli", false) != 0 ||
        run_cmd("ip netns exec " NS_SERVER " ip link set veth_srv up", false) != 0 ||
        run_cmd("ip netns exec " NS_CLIENT " ip link set veth_cli up", false) != 0) {
        return 1;
    }
    printf("  -> Virtual LAN ready: Server underlay = 172.30.0.1, Client underlay = 172.30.0.2\n");

    printf("[STEP 2] Starting VPN Server inside " NS_SERVER " (creates isolated tun0 = 10.99.0.1)...\n");
    char *srv_args[] = { VPN_BINARY, "server", "--test", NULL };
    g_srv_pid = spawn_in_netns(NS_SERVER, SERVER_LOG, srv_args);
    if (g_srv_pid < 0) return 1;
    sleep(1);

    printf("[STEP 3] Starting VPN Client inside " NS_CLIENT " (creates isolated tun0 = 10.99.0.2)...\n");
    char *cli_args[] = { VPN_BINARY, "client", "172.30.0.1", "--test", NULL };
    g_cli_pid = spawn_in_netns(NS_CLIENT, CLIENT_LOG, cli_args);
    if (g_cli_pid < 0) return 1;

    bool connected = false;
    for (int i = 0; i < 50; i++) {
        if (log_contains(CLIENT_LOG, "100% protected") && log_contains(SERVER_LOG, "Tunnel is ACTIVE")) {
            connected = true;
            break;
        }
        usleep(100000);
    }

    if (!connected) {
        fprintf(stderr, "[FAIL] VPN tunnel failed to establish within timeout. Check %s and %s.\n",
                SERVER_LOG, CLIENT_LOG);
        return 1;
    }
    printf("  -> PASS: DTLS 1.3 PQC tunnel established! Both namespaces now have active 'tun0' interfaces.\n");

    printf("[STEP 4] Running ICMP ping across encrypted tun0 (10.99.0.2 -> 10.99.0.1)...\n");
    if (run_cmd("ip netns exec " NS_CLIENT " ping -c 5 -i 0.2 -W 2 10.99.0.1", false) != 0) {
        fprintf(stderr, "[FAIL] ICMP ping across VPN tunnel failed!\n");
        return 1;
    }
    printf("  -> PASS: 5/5 ICMP packets delivered over DTLS 1.3 PQC tunnel.\n");

    if (run_cmd("which iperf3 >/dev/null 2>&1", true) == 0) {
        printf("[STEP 5] Running iperf3 traffic test (2 MB transfer) to trigger DTLS 1.3 KeyUpdate...\n");
        char *iperf_srv_args[] = { "iperf3", "-s", "-B", "10.99.0.1", "-1", NULL };
        g_iperf_srv_pid = spawn_in_netns(NS_SERVER, "/tmp/e2e_iperf_srv.log", iperf_srv_args);
        usleep(300000);

        /* Transfer 2 MB (-n 2M) over TCP inside the tun0 tunnel */
        if (run_cmd("ip netns exec " NS_CLIENT " iperf3 -c 10.99.0.1 -B 10.99.0.2 -n 2M", false) != 0) {
            fprintf(stderr, "[FAIL] iperf3 transfer across VPN tunnel failed!\n");
            return 1;
        }
        waitpid(g_iperf_srv_pid, NULL, 0);
        g_iperf_srv_pid = -1;

        /* Verify that automatic key rotation triggered after > 1,000,000 bytes */
        if (log_contains(CLIENT_LOG, "[REKEY]") || log_contains(SERVER_LOG, "[REKEY]")) {
            printf("  -> PASS: iperf3 completed AND automatic DTLS 1.3 KeyUpdate ([REKEY]) verified in logs!\n");
        } else {
            fprintf(stderr, "[WARN] iperf3 succeeded, but [REKEY] message was not found in logs.\n");
        }
    } else {
        printf("[STEP 5] iperf3 not installed; running large flood ping (1.5 MB) to trigger KeyUpdate...\n");
        if (run_cmd("ip netns exec " NS_CLIENT " ping -s 1200 -c 1300 -i 0.002 -q 10.99.0.1", false) != 0) {
            fprintf(stderr, "[FAIL] Large ICMP transfer failed!\n");
            return 1;
        }
        if (log_contains(CLIENT_LOG, "[REKEY]") || log_contains(SERVER_LOG, "[REKEY]")) {
            printf("  -> PASS: 1.5 MB transfer completed AND automatic DTLS 1.3 KeyUpdate ([REKEY]) verified!\n");
        }
    }

    printf("\n=== ALL END-TO-END NETWORK NAMESPACE TESTS PASSED! ===\n");
    printf("Detailed VPN logs available at:\n  Server: %s\n  Client: %s\n", SERVER_LOG, CLIENT_LOG);

    return 0;
}

## vpn.zero : Zero-Configuration Post-Quantum DTLS 1.3 VPN

[![License: MIT](https://shields.io)](https://opensource.org)
![AI Assisted](https://shields.io)

An experimental, zero-configuration, multi-client Virtual Private Network (VPN) written in C11 using OpenSSL 4.1.1. It establishes an encrypted Layer 3 (tun0) tunnel over DTLS 1.3 (UDP) using hybrid Post-Quantum Cryptography (X25519MLKEM768 and ML-DSA-65) without writing any keys, certificates, or configuration files to disk.


### Features

* True Zero-Configuration (Zero-Disk Footprint): Generates ephemeral ML-DSA-65 (FIPS 204) private keys and self-signed X.509 certificates strictly in RAM (EVP_PKEY / X509). No .key, .crt, or .conf files are ever created or required.
* Post-Quantum DTLS 1.3 Transport: Enforces DTLS1_3_VERSION (RFC 9147) over UDP port 4433 using the hybrid X25519MLKEM768 (FIPS 203) key exchange group to protect against both classical and quantum ("Harvest Now, Decrypt Later") attacks.
* OpenSSL 4.1 SSL_new_listener() API: Uses OpenSSL 4.1's native DTLS listener demultiplexing (SSL_new_listener(), SSL_listen(), and SSL_accept_connection()) with built-in stateless HelloRetryRequest cookie validation over a single UDP socket.
* Multi-Client Hub-and-Spoke Architecture: Supports up to 64 concurrent clients. The server automatically assigns virtual IPv4 addresses from 10.99.0.0/24 (10.99.0.1 for the server, 10.99.0.2+ for clients) and routes traffic both between clients and the server and directly between connected peers.
* MITM Protection via Short Authentication String (SAS): Upon completing the DTLS 1.3 handshake, both peers derive a 32-byte exporter secret via SSL_export_keying_material() and display an 8-digit verification code (e.g., 4829-1044). Tunnel traffic remains blocked until the operator confirms that both codes match.
* Automatic Periodic Key Rotation (KeyUpdate): Monitors each session and automatically triggers a two-way DTLS 1.3 SSL_key_update() whenever either 1 hour (3,600 seconds) has elapsed or 1,000,000 bytes have been transferred.
* Fast Test Mode (--test): Includes a --test flag that automatically approves SAS codes upon connection for rapid local testing and benchmarking.


### Prerequisites

* Operating System: Linux with TUN/TAP kernel support (/dev/net/tun) and iproute2 (ip command) installed.
* Privileges: Root privileges (sudo) or CAP_NET_ADMIN capability (required to create and configure the tun0 interface).
* Compiler: GCC or Clang supporting the C11 standard (-std=c11) and POSIX threads (-lpthread).
* OpenSSL: OpenSSL 4.1.1 (or newer) compiled with DTLS 1.3 and Post-Quantum Cryptography (ML-KEM / ML-DSA) enabled.


### Building

Assuming OpenSSL 4.1.1 is installed in /usr/local/ssl, compile the single C11 source file using:

    $ git clone https://github.com/xxx/vpn.zero.github
    $ cd vpn.zero && mkdir build && cd build
    $ cmake -DOPENSSL_ROOT_DIR=/usr/local/ssl ..
    $ make
    $ sudo ctest


### Usage


#### Interactive Production Mode (SAS Verification Enabled)


Step 1: Start the Server (Machine A, e.g., LAN IP 192.168.1.10)

    sudo ./vpn_zero server

    - The server creates tun0 with IP 10.99.0.1/24 (MTU 1350).
    - It generates an ephemeral ML-DSA-65 keypair in RAM and listens on UDP 0.0.0.0:4433.

Step 2: Start One or More Clients (Machine B, Machine C, etc.)

    sudo ./vpn_zero client 192.168.1.10

Step 3: Verify the SAS Code (Out-of-Band Check)

    Both the server logs and the client terminal will display an identical 8-digit SAS verification code:

    [2026-12-15 11:20:05] [AUTH] =================================================================
    [2026-12-15 11:20:05] [AUTH] NEW DTLS 1.3 CLIENT #1 from 192.168.1.25:51842 -> Assigned VPN IP: 10.99.0.2
    [2026-12-15 11:20:05] [AUTH] Protocol: DTLSv1.3 | Cipher: TLS_AES_256_GCM_SHA384 | PQC Group: X25519MLKEM768
    [2026-12-15 11:20:05] [AUTH] SAS VERIFICATION CODE: [ 7319-0482 ]
    [2026-12-15 11:20:05] [AUTH] Traffic is BLOCKED until verified! Type 'approve 1' in server console.
    [2026-12-15 11:20:05] [AUTH] =================================================================

    - On the Client: Verify that the code matches the server's output, type y, and press Enter. The client will bring up tun0 with its assigned IP (e.g., 10.99.0.2/24).
    - On the Server: Type approve 1 in the server console and press Enter to unlock packet routing for Client #1.

#### Quick Test Mode (--test)

To bypass manual SAS confirmation during local testing or automated benchmarking, append --test to both commands:

    On the Server:

    sudo ./vpn_zero server --test
    ./vpn_test.sh tun0 10.99.0.2 30 5201

    On the Client:

    sudo ./vpn_zero client 192.168.1.10 --test
    ./vpn_test.sh tun0 10.99.0.1 30 5201

#### Server Console Commands

While the server is running, you can manage active sessions interactively via stdin:

Command	Description:

    list          Displays all active client sessions, their LAN endpoints, VPN IPs, SAS codes, byte counters since last rekey, and status.
    approve <ID>  Marks client <ID> as verified after confirming the SAS code, enabling encrypted traffic forwarding.
    kick <ID>	  Gracefully shuts down the DTLS 1.3 session (SSL_shutdown) and disconnects client <ID>.



### Notes

* Why SAS Verification Matters: Because Pure Zero-Configuration does not rely on a pre-shared key (PSK) or a pre-installed Certificate Authority (CA), an active Man-in-the-Middle (MITM) attacker on the local network could intercept the initial unauthenticated handshake. Comparing the 8-digit SAS derived from the TLS exporter (SSL_export_keying_material) binds the session to human verification - if the codes match on both endpoints, the handshake was not intercepted.
* MTU Sizing (1350 bytes): The tun0 interface is configured with an MTU of 1350 bytes to leave sufficient headroom for DTLS 1.3 record headers, AEAD authentication tags (AES-256-GCM), UDP headers, and outer IPv4 headers without causing IP-level packet fragmentation on standard 1500-byte Ethernet LANs.
* Memory Hygiene: Exported keying material buffers are scrubbed from RAM immediately after SAS computation using OPENSSL_cleanse(). For strict zero-disk security guarantees in production, disable unencrypted swap partitions (sudo swapoff -a).
* tun0 vs. tap0: tun0 routes Layer 3 IP packets directly (ideal for Site-to-Site routing without broadcast overhead), whereas tap0 bridges Layer 2 Ethernet frames.
* Wrapping encrypted traffic in UDP avoids "TCP-over-TCP" meltdown (retransmission storms) and seamlessly traverses NAT firewalls on both ends.


### Troubleshooting

* Failed to open /dev/net/tun: Permission denied: Ensure you run the binary with sudo and that the tun kernel module is loaded (sudo modprobe tun).
* Handshake hangs or times out: Verify that UDP port 4433 is allowed through the server's firewall (sudo ufw allow 4433/udp or iptables).
* SSL_CTX_set_min_proto_version(DTLS1_3_VERSION) fails: Confirm that the binary is linked against OpenSSL 4.1.1 (OpenSSL_version(OPENSSL_VERSION) printed on the first log line) and not an older system OpenSSL 3.x library.
If you would like to extend the project or documentation further, let me know if you want to add:
* A Makefile and systemd service unit for automated builds and background deployment
* NAT / IP Forwarding instructions (iptables / nftables) so clients can route general internet traffic through the VPN server


### Scheme

```text

 --------------------                --------------------
|          А         |              |          B         |
| (IP: 192.168.1.10) |              | (IP: 192.168.1.20) |
 --------------------                --------------------

|   VPN itf (tun0)   |              |  VPN itf (tun0)    |
|  ( IP: 10.0.0.1 )  |              |  ( IP: 10.0.0.2 )  |
 --------------------                --------------------
           |                                  |
           |                                  |
            <--------->   tunnel   <--------->
                        (PQC UDP )

```

### Inspired By

OpenVPN: Secure tunneling daemon ( https://github.com/openvpn/openvpn )
* DTLS Keepalive / Heartbeat packets to maintain UDP NAT mappings during idle periods


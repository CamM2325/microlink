/**
 * @file ml_net_io.c
 * @brief UDP Network I/O Task
 *
 * select() loop for UDP sockets (DISCO, STUN).
 * DERP TLS is handled by the dedicated DERP I/O task (ml_derp.c).
 *
 * Classifies received UDP packets and routes to appropriate queues:
 * - DISCO magic prefix -> disco_rx_queue -> wg_mgr task
 * - STUN response -> stun_rx_queue -> coord task
 * - WireGuard packet -> wg_rx_queue -> wg_mgr task
 *
 * Reference: tailscale/wgengine/magicsock/magicsock.go (receiveIPv4)
 */

#include "microlink_internal.h"
#include "ml_peer_relay.h"
#include "esp_log.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include <string.h>
#include <errno.h>

static const char *TAG = "ml_net_io";

/* DISCO magic bytes: "TS" + sparkles emoji UTF-8 */
static const uint8_t DISCO_MAGIC[6] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

/* Packet classification */
typedef enum {
    PKT_DISCO,
    PKT_STUN,
    PKT_WIREGUARD,
    PKT_UNKNOWN,
} pkt_type_t;

static pkt_type_t classify_packet(const uint8_t *data, size_t len) {
    /* STUN: starts with 0x00 0x01 (binding request) or 0x01 0x01 (binding response) */
    if (len >= 20 && (data[0] == 0x00 || data[0] == 0x01) && data[1] == 0x01) {
        return PKT_STUN;
    }
    /* DISCO: starts with 6-byte magic */
    if (len >= 62 && memcmp(data, DISCO_MAGIC, 6) == 0) {
        return PKT_DISCO;
    }
    ml_relay_frame_t relay = ml_relay_decode_header(data, len, NULL);
    if (relay == ML_RELAY_FRAME_CONTROL || relay == ML_RELAY_FRAME_DISCO) return PKT_DISCO;

    /* Everything else is WireGuard, including Geneve-encapsulated traffic. */
    if (len >= 4) {
        return PKT_WIREGUARD;
    }
    return PKT_UNKNOWN;
}

static void route_udp_packet(microlink_t *ml, uint8_t *data, size_t len,
                              uint32_t src_ip, uint16_t src_port) {
    pkt_type_t type = classify_packet(data, len);

    /* Per-packet trace, kept at DEBUG. At INFO this line is emitted for every
     * tunnelled packet, and the UART write blocks the receive task for roughly
     * 6 ms per packet at 115200 baud — on its own that caps the datapath at
     * ~165 pps and backs the lwIP UDP mailbox up behind it. */
    ESP_LOGD(TAG, "UDP RX: %d bytes from %d.%d.%d.%d:%d type=%s hdr=%02x",
             (int)len,
             (int)((src_ip >> 24) & 0xFF), (int)((src_ip >> 16) & 0xFF),
             (int)((src_ip >> 8) & 0xFF), (int)(src_ip & 0xFF),
             (int)src_port,
             type == PKT_DISCO ? "DISCO" : type == PKT_STUN ? "STUN" :
             type == PKT_WIREGUARD ? "WG" : "UNK",
             len > 0 ? data[0] : 0xFF);

    ml_rx_packet_t pkt = {
        .data = data,
        .len = len,
        .src_ip = src_ip,
        .src_port = src_port,
        .via_derp = false,
    };

    switch (type) {
    case PKT_STUN:
        if (xQueueSend(ml->stun_rx_queue, &pkt, 0) != pdTRUE) {
            free(data);  /* Queue full, drop */
        }
        break;
    case PKT_DISCO:
        if (xQueueSend(ml->disco_rx_queue, &pkt, 0) != pdTRUE) {
            free(data);
        } else {
            ml_wg_mgr_wake(ml);
        }
        break;
    case PKT_WIREGUARD:
        if (xQueueSend(ml->wg_rx_queue, &pkt, 0) != pdTRUE) {
            free(data);
        } else {
            ml_wg_mgr_wake(ml);
        }
        break;
    default:
        free(data);
        break;
    }
}

void ml_net_io_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    ESP_LOGI(TAG, "Net I/O task started (Core %d)", xPortGetCoreID());

    uint8_t udp_buf[ML_MAX_PACKET_SIZE + 64];

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {

        /* ---- UDP sockets via select() ---- */
        fd_set read_fds;
        /* Data wakes select() immediately; the timeout only bounds how
         * quickly a stop request or a newly created socket is noticed. */
        struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };
        int max_fd = -1;

        FD_ZERO(&read_fds);

        /* Add DISCO UDP socket */
        if (ml->disco_sock4 >= 0) {
            FD_SET(ml->disco_sock4, &read_fds);
            if (ml->disco_sock4 > max_fd) max_fd = ml->disco_sock4;
        }

        /* Add STUN socket (IPv4) */
        if (ml->stun_sock >= 0) {
            FD_SET(ml->stun_sock, &read_fds);
            if (ml->stun_sock > max_fd) max_fd = ml->stun_sock;
        }

        /* Add STUN socket (IPv6) */
        if (ml->stun_sock6 >= 0) {
            FD_SET(ml->stun_sock6, &read_fds);
            if (ml->stun_sock6 > max_fd) max_fd = ml->stun_sock6;
        }

        if (max_fd < 0) {
            /* No UDP sockets yet, just yield */
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }

        int sel = ml_select_fds(max_fd + 1, &read_fds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno != EINTR) {
                ESP_LOGW(TAG, "select error: %d", errno);
                vTaskDelay(pdMS_TO_TICKS(100));
            }
            continue;
        }
        if (sel == 0) continue;  /* Timeout */

        /* Process DISCO UDP socket. This socket carries every tunnelled
         * packet, so drain it rather than taking one datagram per select()
         * round: that put a full select() and a scheduler round trip in front
         * of each packet. Bounded so one busy socket cannot starve the rest
         * of the loop. */
        if (ml->disco_sock4 >= 0 && FD_ISSET(ml->disco_sock4, &read_fds)) {
            for (int drained = 0; drained < 32; drained++) {
                struct sockaddr_in src_addr;
                socklen_t addr_len = sizeof(src_addr);
                int n = ml_recvfrom(ml->disco_sock4, udp_buf, sizeof(udp_buf),
                                    MSG_DONTWAIT,
                                    (struct sockaddr *)&src_addr, &addr_len);
                if (n <= 0) break;
                uint8_t *pkt_data = malloc(n);
                if (!pkt_data) break;
                memcpy(pkt_data, udp_buf, n);
                uint32_t src_ip = ntohl(src_addr.sin_addr.s_addr);
                uint16_t src_port = ntohs(src_addr.sin_port);
                route_udp_packet(ml, pkt_data, n, src_ip, src_port);
            }
        }

        /* Process STUN socket (IPv4) */
        if (ml->stun_sock >= 0 && FD_ISSET(ml->stun_sock, &read_fds)) {
            struct sockaddr_in src_addr;
            socklen_t addr_len = sizeof(src_addr);
            int n = ml_recvfrom(ml->stun_sock, udp_buf, sizeof(udp_buf), 0,
                             (struct sockaddr *)&src_addr, &addr_len);
            if (n > 0) {
                uint8_t *pkt_data = malloc(n);
                if (pkt_data) {
                    memcpy(pkt_data, udp_buf, n);
                    ml_rx_packet_t pkt = {
                        .data = pkt_data,
                        .len = n,
                        .src_ip = ntohl(src_addr.sin_addr.s_addr),
                        .src_port = ntohs(src_addr.sin_port),
                        .via_derp = false,
                    };
                    if (xQueueSend(ml->stun_rx_queue, &pkt, 0) != pdTRUE) {
                        free(pkt_data);
                    }
                }
            }
        }

        /* Process STUN socket (IPv6) */
        if (ml->stun_sock6 >= 0 && FD_ISSET(ml->stun_sock6, &read_fds)) {
            struct sockaddr_in6 src_addr6;
            socklen_t addr_len = sizeof(src_addr6);
            int n = ml_recvfrom(ml->stun_sock6, udp_buf, sizeof(udp_buf), 0,
                             (struct sockaddr *)&src_addr6, &addr_len);
            if (n > 0) {
                uint8_t *pkt_data = malloc(n);
                if (pkt_data) {
                    memcpy(pkt_data, udp_buf, n);
                    ml_rx_packet_t pkt = {
                        .data = pkt_data,
                        .len = n,
                        .src_ip = 0,  /* IPv6 — use parse_response_ipv6 */
                        .src_port = ntohs(src_addr6.sin6_port),
                        .via_derp = false,
                    };
                    if (xQueueSend(ml->stun_rx_queue, &pkt, 0) != pdTRUE) {
                        free(pkt_data);
                    }
                }
            }
        }
    }

    ESP_LOGI(TAG, "Net I/O task exiting");
    ml_task_exit(ml, ML_TASK_BIT_NET_IO);
}

/**
 * @file ml_netcheck.c
 * @brief Picks the home DERP region by latency (one STUN probe per region)
 *
 * Runs on the coord task once the DERPMap is known. Uses its own socket: the
 * answers only give the round-trip time, not our public endpoint.
 */

#include "microlink_internal.h"
#include "ml_region_pick.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include <stdio.h>
#include <string.h>

static const char *TAG = "ml_netcheck";

#define NVS_KEY_DERP_REGION "derp_region"
/* lwIP queues only a few datagrams per socket, so replies are read between
 * the probes instead of after all of them */
#define PROBE_GAP_MS        15
#define PROBE_WAIT_MS       1000    /* after the last probe; less if all have answered */
#define SECOND_ROUND        4       /* fastest regions measured again */

typedef struct {
    struct sockaddr_in addr;        /* sin_port == 0: region not probed */
    uint8_t txid[12];
    int64_t sent_us;
    bool pending;
} probe_t;

typedef struct {
    probe_t probe[ML_MAX_DERP_REGIONS];
    ml_region_rtt_t rtt[ML_MAX_DERP_REGIONS];
} netcheck_t;

/* The first node that does both DERP and STUN over IPv4 */
static bool region_addr(const ml_derp_region_t *region, struct sockaddr_in *addr) {
    if (region->avoid) return false;
    for (int i = 0; i < region->node_count; i++) {
        const ml_derp_node_t *node = &region->nodes[i];
        if (node->stun_only || node->stun_port == UINT16_MAX) continue;   /* -1 = no STUN */
        memset(addr, 0, sizeof(*addr));
        if (inet_pton(AF_INET, node->ipv4, &addr->sin_addr) != 1) continue;
        addr->sin_family = AF_INET;
        addr->sin_port = htons(node->stun_port ? node->stun_port : 3478);
        return true;
    }
    return false;
}

/* Reads replies for up to wait_ms, or until no probe is pending */
static void read_replies(netcheck_t *nc, int n, int sock, uint32_t wait_ms) {
    int64_t end_us = esp_timer_get_time() + (int64_t)wait_ms * 1000;
    for (;;) {
        bool pending = false;
        for (int i = 0; i < n; i++) pending |= nc->probe[i].pending;
        int64_t left_us = end_us - esp_timer_get_time();
        if (!pending || left_us <= 0) return;

        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sock, &fds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = (suseconds_t)left_us };
        if (select(sock + 1, &fds, NULL, NULL, &tv) <= 0) return;

        uint8_t buf[128];
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        int len = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
        int64_t now_us = esp_timer_get_time();
        static const uint8_t head[2] = { 0x01, 0x01 }, cookie[4] = { 0x21, 0x12, 0xA4, 0x42 };
        if (len < 20 || memcmp(buf, head, 2) != 0 || memcmp(buf + 4, cookie, 4) != 0) continue;
        for (int i = 0; i < n; i++) {
            probe_t *p = &nc->probe[i];
            if (!p->pending || memcmp(buf + 8, p->txid, sizeof(p->txid)) != 0 ||
                from.sin_addr.s_addr != p->addr.sin_addr.s_addr) continue;
            uint32_t rtt = (uint32_t)(now_us - p->sent_us);
            if (rtt == 0) rtt = 1;
            if (nc->rtt[i].rtt_us == 0 || rtt < nc->rtt[i].rtt_us) nc->rtt[i].rtt_us = rtt;
            p->pending = false;
            break;
        }
    }
}

static void send_probe(netcheck_t *nc, int n, int i, int sock) {
    probe_t *p = &nc->probe[i];
    uint8_t req[ML_STUN_REQUEST_MAX];
    size_t len = ml_stun_build_request(req, p->txid);
    p->sent_us = esp_timer_get_time();
    p->pending = sendto(sock, req, len, 0, (struct sockaddr *)&p->addr, sizeof(p->addr)) == (ssize_t)len;
    read_replies(nc, n, sock, PROBE_GAP_MS);
}

static uint16_t measure(microlink_t *ml, uint16_t current) {
    netcheck_t *nc = ml_psram_calloc(1, sizeof(*nc));
    if (!nc) return 0;
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        free(nc);
        return 0;
    }

    int n = ml->derp_region_count, probed = 0, answered = 0;
    for (int i = 0; i < n && !ml_shutdown_requested(ml); i++) {
        nc->rtt[i].region_id = ml->derp_regions[i].region_id;
        if (!region_addr(&ml->derp_regions[i], &nc->probe[i].addr)) continue;
        probed++;
        send_probe(nc, n, i, sock);
    }
    read_replies(nc, n, sock, PROBE_WAIT_MS);

    /* A single sample is noisy: measure the leaders and the current region
     * again and keep the lower value */
    uint32_t limit = 0;
    for (int k = 0; k < SECOND_ROUND && !ml_shutdown_requested(ml); k++) {
        int next = -1;
        for (int i = 0; i < n; i++) {
            uint32_t rtt = nc->rtt[i].rtt_us;
            if (rtt > limit && (next < 0 || rtt < nc->rtt[next].rtt_us)) next = i;
        }
        if (next < 0) break;
        limit = nc->rtt[next].rtt_us;
        send_probe(nc, n, next, sock);
    }
    for (int i = 0; i < n; i++) {
        if (nc->rtt[i].rtt_us == 0) continue;
        answered++;
        if (nc->rtt[i].region_id == current) send_probe(nc, n, i, sock);
    }
    read_replies(nc, n, sock, PROBE_WAIT_MS / 2);
    close(sock);

    char line[ML_MAX_DERP_REGIONS * 14];
    size_t pos = 0;
    line[0] = '\0';
    for (int i = 0; i < n && pos < sizeof(line); i++) {
        if (nc->rtt[i].rtt_us == 0) continue;
        pos += snprintf(line + pos, sizeof(line) - pos, " %s=%lu", ml->derp_regions[i].code,
                        (unsigned long)(nc->rtt[i].rtt_us / 1000));
    }
    ESP_LOGI(TAG, "DERP latency in ms (%d of %d regions answered):%s", answered, probed, line);

    uint16_t region = ml_region_pick(nc->rtt, n, current);
    for (int i = 0; i < n; i++) {
        if (region && nc->rtt[i].region_id == region) {
            ESP_LOGI(TAG, "Home DERP region %u (%s), measured %lu ms", region, ml->derp_regions[i].code,
                     (unsigned long)(nc->rtt[i].rtt_us / 1000));
        }
    }
    free(nc);
    return region;
}

void ml_netcheck_init(microlink_t *ml) {
    ml->derp_pref_region = ml->config.derp_region;
#if CONFIG_ML_DERP_AUTO_REGION
    nvs_handle_t nvs;
    if (ml->derp_pref_region == 0 && nvs_open(ML_NVS_NAMESPACE, NVS_READONLY, &nvs) == ESP_OK) {
        nvs_get_u16(nvs, NVS_KEY_DERP_REGION, &ml->derp_pref_region);
        nvs_close(nvs);
    }
#endif
}

uint16_t ml_derp_preferred_region(const microlink_t *ml) {
    return ml->derp_pref_region ? ml->derp_pref_region : ML_DERP_REGION;
}

bool ml_netcheck_run(microlink_t *ml) {
    uint16_t before = ml_derp_preferred_region(ml);
#if CONFIG_ML_DERP_AUTO_REGION
    /* The AT socket bridge has no UDP */
    if (ml->config.derp_region == 0 && !ml->derp_measured && ml->derp_region_count > 0 &&
        !ml_at_socket_is_ready()) {
        uint16_t region = measure(ml, ml->derp_pref_region);
        if (region == 0) {
            ESP_LOGW(TAG, "No DERP region answered; keeping region %u", before);
        } else {
            ml->derp_measured = true;
            nvs_handle_t nvs;
            if (region != ml->derp_pref_region && nvs_open(ML_NVS_NAMESPACE, NVS_READWRITE, &nvs) == ESP_OK) {
                nvs_set_u16(nvs, NVS_KEY_DERP_REGION, region);
                nvs_commit(nvs);
                nvs_close(nvs);
            }
            ml->derp_pref_region = region;
        }
    }
#endif
    /* The server only echoes the region we reported last */
    if (ml->derp_pref_region) ml->derp_home_region = ml->derp_pref_region;
    return ml_derp_preferred_region(ml) != before;
}

#include "ml_peer_relay.h"
#include "wireguard-filter.h"
#include <string.h>

#define OFFER_FIXED_LEN       126
#define OFFER_ADDR_LEN        18
#define RELAY_MAX_VNI         0xffffffu
#define RELAY_MAX_BIND_MS     30000u
#define RELAY_MAX_IDLE_MS     300000u

static uint32_t read_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint64_t read_be64(const uint8_t *p) {
    return (uint64_t)read_be32(p) << 32 | read_be32(p + 4);
}

static void write_be32(uint8_t *p, uint32_t value) {
    p[0] = value >> 24;
    p[1] = value >> 16;
    p[2] = value >> 8;
    p[3] = value;
}

static uint32_t duration_ms(const uint8_t *p, uint32_t max_ms) {
    /* Go time.Duration is signed nanoseconds. */
    uint64_t ns = read_be64(p);
    if (ns > INT64_MAX) return 0;
    uint64_t ms = ns / 1000000;
    return ms > max_ms ? max_ms : (uint32_t)ms;
}

bool ml_relay_parse_offer(const uint8_t *msg, size_t len, const uint8_t local_key[32],
                          const uint8_t peer_key[32], ml_relay_offer_t *offer) {
    if (len < OFFER_FIXED_LEN + OFFER_ADDR_LEN || (len - OFFER_FIXED_LEN) % OFFER_ADDR_LEN ||
        msg[0] != ML_RELAY_CALL_ME_MAYBE_VIA || msg[1] != 0) return false;

    const uint8_t *first = msg + 34;
    const uint8_t *second = msg + 66;
    bool matching_pair = (memcmp(first, local_key, 32) == 0 && memcmp(second, peer_key, 32) == 0) ||
                         (memcmp(first, peer_key, 32) == 0 && memcmp(second, local_key, 32) == 0);
    static const uint8_t zero_key[32] = {0};
    if (!matching_pair || memcmp(msg + 2, zero_key, 32) == 0) return false;

    *offer = (ml_relay_offer_t) {
        .lamport_id = read_be64(msg + 98),
        .vni = read_be32(msg + 106),
        .bind_ms = duration_ms(msg + 110, RELAY_MAX_BIND_MS),
        .idle_ms = duration_ms(msg + 118, RELAY_MAX_IDLE_MS),
    };
    if (offer->vni > RELAY_MAX_VNI || !offer->bind_ms || !offer->idle_ms) return false;
    memcpy(offer->server_key, msg + 2, 32);

    static const uint8_t mapped_v4_prefix[12] = { [10] = 0xff, [11] = 0xff };
    for (size_t i = OFFER_FIXED_LEN; i < len && offer->addr_count < ML_RELAY_MAX_ADDRS; i += OFFER_ADDR_LEN) {
        const uint8_t *addr = msg + i;
        if (memcmp(addr, mapped_v4_prefix, sizeof(mapped_v4_prefix)) != 0) continue;
        uint32_t ip = read_be32(addr + 12);
        uint16_t port = (uint16_t)addr[16] << 8 | addr[17];
        if (port && wg_endpoint_ip4_is_valid_underlay(ip)) {
            offer->addrs[offer->addr_count++] = (ml_relay_addr_t){ .ip = ip, .port = port };
        }
    }
    return offer->addr_count > 0;
}

void ml_relay_build_bind(uint8_t msg[ML_RELAY_BIND_LEN], uint32_t vni, uint32_t generation,
                         const uint8_t peer_key[32]) {
    memset(msg, 0, ML_RELAY_BIND_LEN);
    msg[0] = ML_RELAY_BIND;
    write_be32(msg + 2, vni);
    write_be32(msg + 6, generation);
    memcpy(msg + 10, peer_key, 32);
}

bool ml_relay_make_answer(uint8_t answer[ML_RELAY_BIND_LEN], const uint8_t *challenge,
                          size_t len, uint32_t vni, uint32_t generation, const uint8_t peer_key[32]) {
    if (len < ML_RELAY_BIND_LEN || challenge[0] != ML_RELAY_CHALLENGE || challenge[1] != 0 ||
        read_be32(challenge + 2) != vni || read_be32(challenge + 6) != generation ||
        memcmp(challenge + 10, peer_key, 32) != 0) return false;

    memcpy(answer, challenge, ML_RELAY_BIND_LEN);
    answer[0] = ML_RELAY_ANSWER;
    return true;
}

void ml_relay_encode_header(uint8_t header[ML_RELAY_GENEVE_LEN], ml_relay_frame_t type, uint32_t vni) {
    header[0] = 0;
    header[1] = type == ML_RELAY_FRAME_CONTROL ? 0x80 : 0;
    header[2] = 0x7a;
    header[3] = type == ML_RELAY_FRAME_WIREGUARD ? 0x12 : 0x11;
    write_be32(header + 4, vni << 8);
}

ml_relay_frame_t ml_relay_decode_header(const uint8_t *header, size_t len, uint32_t *vni) {
    if (len < ML_RELAY_GENEVE_LEN || header[0] != 0 || header[2] != 0x7a) return ML_RELAY_FRAME_NONE;
    ml_relay_frame_t type = ML_RELAY_FRAME_NONE;
    if (header[3] == 0x11 && (header[1] == 0 || header[1] == 0x80)) {
        type = header[1] == 0x80 ? ML_RELAY_FRAME_CONTROL : ML_RELAY_FRAME_DISCO;
    } else if (header[3] == 0x12 && header[1] == 0) {
        type = ML_RELAY_FRAME_WIREGUARD;
    }
    if (type != ML_RELAY_FRAME_NONE && vni) *vni = read_be32(header + 4) >> 8;
    return type;
}

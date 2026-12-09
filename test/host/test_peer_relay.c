#include "ml_peer_relay.h"
#include "wireguard.h"
#include <assert.h>
#include <string.h>

/* The endpoint filter shares a compilation unit with WireGuard session checks. */
bool wireguard_expired(uint32_t created_millis, uint32_t valid_seconds) {
    assert(false);
    return true;
}

/* A v0 offer with a native IPv6 endpoint before a usable IPv4-mapped one. */
static const uint8_t offer_wire[162] = {
    [0] = 0x07,
    [2] = 0x31, [33] = 0x32,
    [34] = 0x41, [65] = 0x42,
    [66] = 0x51, [97] = 0x52,
    [98] = 0x01, [105] = 0x02,
    [107] = 0x12, [108] = 0x34, [109] = 0x56,
    [113] = 0x06, [114] = 0xfc, [115] = 0x23, [116] = 0xac, /* 30 s */
    [121] = 0x45, [122] = 0xd9, [123] = 0x64, [124] = 0xb8, /* 300 s */
    [126] = 0x20, [127] = 0x01, [142] = 0x12, [143] = 0x34,
    [154] = 0xff, [155] = 0xff, [156] = 192, [157] = 0, [158] = 2, [159] = 1,
    [160] = 0xab, [161] = 0xcd,
};

static void test_offer(void) {
    uint8_t msg[sizeof(offer_wire)];
    memcpy(msg, offer_wire, sizeof(msg));
    const uint8_t *local = offer_wire + 34;
    const uint8_t *peer = offer_wire + 66;
    ml_relay_offer_t offer;
    assert(ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    assert(ml_relay_parse_offer(msg, sizeof(msg), peer, local, &offer));
    assert(offer.vni == 0x123456 && offer.lamport_id == UINT64_C(0x0100000000000002));
    assert(memcmp(offer.server_key, offer_wire + 2, 32) == 0);
    assert(offer.bind_ms == 30000 && offer.idle_ms == 300000);
    assert(offer.addr_count == 1);
    assert(offer.addrs[0].ip == UINT32_C(0xc0000201) && offer.addrs[0].port == 0xabcd);

    for (size_t len = 0; len < sizeof(msg); len++) {
        assert(!ml_relay_parse_offer(msg, len, local, peer, &offer));
    }
    msg[1] = 1;
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    msg[1] = 0;
    msg[34] ^= 1;
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    msg[34] ^= 1;
    msg[106] = 1;
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    msg[106] = 0;
    msg[110] = 0x80; /* negative Go duration */
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    msg[110] = 0;
    msg[156] = 127; /* loopback */
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    msg[156] = 100;
    msg[157] = 64; /* tailnet address */
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
    msg[156] = 192;
    msg[157] = 0;
    msg[160] = msg[161] = 0;
    assert(!ml_relay_parse_offer(msg, sizeof(msg), local, peer, &offer));
}

static void test_bind_exchange(void) {
    const uint8_t *peer = offer_wire + 66;
    const uint8_t bind_wire[ML_RELAY_BIND_LEN] = {
        0x04, 0, 0, 0x12, 0x34, 0x56, 0xde, 0xad, 0xbe, 0xef,
        [10] = 0x51, [41] = 0x52,
    };
    uint8_t bind[ML_RELAY_BIND_LEN];
    ml_relay_build_bind(bind, 0x123456, 0xdeadbeef, peer);
    assert(memcmp(bind, bind_wire, sizeof(bind)) == 0);

    uint8_t challenge[ML_RELAY_BIND_LEN];
    memcpy(challenge, bind_wire, sizeof(challenge));
    challenge[0] = 0x05;
    for (size_t i = 42; i < sizeof(challenge); i++) challenge[i] = (uint8_t)i;
    uint8_t answer[ML_RELAY_BIND_LEN];
    assert(ml_relay_make_answer(answer, challenge, sizeof(challenge), 0x123456, 0xdeadbeef, peer));
    assert(answer[0] == 0x06 && memcmp(answer + 1, challenge + 1, sizeof(answer) - 1) == 0);
    assert(!ml_relay_make_answer(answer, challenge, sizeof(challenge) - 1, 0x123456, 0xdeadbeef, peer));
    assert(!ml_relay_make_answer(answer, challenge, sizeof(challenge), 0x123457, 0xdeadbeef, peer));
    assert(!ml_relay_make_answer(answer, challenge, sizeof(challenge), 0x123456, 0xdeadcafe, peer));
    assert(!ml_relay_make_answer(answer, challenge, sizeof(challenge), 0x123456, 0xdeadbeef, offer_wire + 34));
}

static void test_geneve(void) {
    uint8_t header[ML_RELAY_GENEVE_LEN];
    uint32_t vni;
    const uint8_t control_wire[] = { 0, 0x80, 0x7a, 0x11, 0x12, 0x34, 0x56, 0 };
    ml_relay_encode_header(header, ML_RELAY_FRAME_CONTROL, 0x123456);
    assert(memcmp(header, control_wire, sizeof(header)) == 0);
    assert(ml_relay_decode_header(header, sizeof(header), &vni) == ML_RELAY_FRAME_CONTROL && vni == 0x123456);
    header[1] = 0;
    assert(ml_relay_decode_header(header, sizeof(header), &vni) == ML_RELAY_FRAME_DISCO && vni == 0x123456);

    const uint8_t wg_wire[] = { 0, 0, 0x7a, 0x12, 0, 0, 0, 0 };
    ml_relay_encode_header(header, ML_RELAY_FRAME_WIREGUARD, 0);
    assert(memcmp(header, wg_wire, sizeof(header)) == 0);
    assert(ml_relay_decode_header(header, sizeof(header), &vni) == ML_RELAY_FRAME_WIREGUARD && vni == 0);
    assert(ml_relay_decode_header(header, sizeof(header) - 1, &vni) == ML_RELAY_FRAME_NONE);
    header[1] = 0x80;
    assert(ml_relay_decode_header(header, sizeof(header), &vni) == ML_RELAY_FRAME_NONE);
    header[1] = 0;
    header[0] = 1; /* options present */
    assert(ml_relay_decode_header(header, sizeof(header), &vni) == ML_RELAY_FRAME_NONE);
    header[0] = 1 << 6; /* unknown version */
    assert(ml_relay_decode_header(header, sizeof(header), &vni) == ML_RELAY_FRAME_NONE);
}

int main(void) {
    test_offer();
    test_bind_exchange();
    test_geneve();
    return 0;
}

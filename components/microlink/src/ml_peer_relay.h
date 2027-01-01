#ifndef ML_PEER_RELAY_H
#define ML_PEER_RELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Tailscale UDP peer-relay wire format (disco/disco.go, net/packet/geneve.go). */
#define ML_RELAY_BIND             0x04
#define ML_RELAY_CHALLENGE        0x05
#define ML_RELAY_ANSWER           0x06
#define ML_RELAY_CALL_ME_MAYBE_VIA 0x07
#define ML_RELAY_BIND_LEN         74
#define ML_RELAY_GENEVE_LEN       8
#define ML_RELAY_MAX_ADDRS        4

typedef struct {
    uint32_t ip;  /* Host byte order */
    uint16_t port;
} ml_relay_addr_t;

typedef struct {
    uint8_t server_key[32];
    uint64_t lamport_id;
    uint32_t vni;
    uint32_t bind_ms;
    uint32_t idle_ms;
    ml_relay_addr_t addrs[ML_RELAY_MAX_ADDRS];
    size_t addr_count;
} ml_relay_offer_t;

typedef enum {
    ML_RELAY_FRAME_NONE,
    ML_RELAY_FRAME_CONTROL,
    ML_RELAY_FRAME_DISCO,
    ML_RELAY_FRAME_WIREGUARD,
} ml_relay_frame_t;

bool ml_relay_parse_offer(const uint8_t *msg, size_t len, const uint8_t local_key[32],
                          const uint8_t peer_key[32], ml_relay_offer_t *offer);
void ml_relay_build_bind(uint8_t msg[ML_RELAY_BIND_LEN], uint32_t vni, uint32_t generation,
                         const uint8_t peer_key[32]);
bool ml_relay_make_answer(uint8_t answer[ML_RELAY_BIND_LEN], const uint8_t *challenge,
                          size_t len, uint32_t vni, uint32_t generation, const uint8_t peer_key[32]);

void ml_relay_encode_header(uint8_t header[ML_RELAY_GENEVE_LEN], ml_relay_frame_t type, uint32_t vni);
ml_relay_frame_t ml_relay_decode_header(const uint8_t *header, size_t len, uint32_t *vni);

#endif

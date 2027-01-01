#ifndef ML_REGION_PICK_H
#define ML_REGION_PICK_H

#include <stddef.h>
#include <stdint.h>

/* Latency of one DERP region; rtt_us == 0 means it did not answer */
typedef struct {
    uint16_t region_id;
    uint32_t rtt_us;
} ml_region_rtt_t;

/* The home region to use: the fastest one, but only leave the current region
 * if the gain is at least 10 ms and a third, so that two similar regions don't
 * alternate (same rule as tailscaled's netcheck). Returns 0 if none answered. */
static inline uint16_t ml_region_pick(const ml_region_rtt_t *r, size_t n, uint16_t current) {
    uint16_t best = 0;
    uint32_t best_us = 0, current_us = 0;
    for (size_t i = 0; i < n; i++) {
        if (r[i].rtt_us == 0) continue;
        if (best == 0 || r[i].rtt_us < best_us) {
            best = r[i].region_id;
            best_us = r[i].rtt_us;
        }
        if (r[i].region_id == current) current_us = r[i].rtt_us;
    }
    if (current_us != 0 && best != current &&
        (current_us - best_us < 10000 || best_us > current_us / 3 * 2)) {
        return current;
    }
    return best;
}

#endif

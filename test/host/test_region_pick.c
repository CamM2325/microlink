/* Home DERP region choice (ml_region_pick.h) */
#include <stdio.h>
#include "ml_region_pick.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void) {
    const ml_region_rtt_t none[] = { {1, 0}, {2, 0} };
    CHECK(ml_region_pick(none, 2, 0) == 0);
    CHECK(ml_region_pick(none, 2, 1) == 0);

    const ml_region_rtt_t r[] = { {1, 90000}, {4, 20000}, {9, 140000}, {14, 26000}, {18, 0} };
    CHECK(ml_region_pick(r, 5, 0) == 4);     /* nothing chosen yet: fastest */
    CHECK(ml_region_pick(r, 5, 9) == 4);     /* clearly faster */
    CHECK(ml_region_pick(r, 5, 14) == 14);   /* 6 ms is not worth a change */
    CHECK(ml_region_pick(r, 5, 18) == 4);    /* current region does not answer */
    CHECK(ml_region_pick(r, 5, 77) == 4);    /* current region no longer exists */
    CHECK(ml_region_pick(r, 5, 4) == 4);

    const ml_region_rtt_t far[] = { {1, 200000}, {2, 150000} };
    CHECK(ml_region_pick(far, 2, 1) == 1);   /* 50 ms, but less than a third */

    if (failures) return 1;
    printf("region pick tests passed\n");
    return 0;
}

// The clock the app's frames are drawn by. A page says "2m ago" and "the last
// day" by the time it is drawn at, so frames.sh draws them at one time: the
// moment DEMO_NOW names (seconds since 1970), wherever the day has got to.
// From then the clock runs as it does.
//
// Loaded into the harness and the `tangent` it asks (DYLD_INSERT_LIBRARIES);
// nothing else reads it.
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>

#define INTERPOSE(new, old) \
    __attribute__((used)) static const struct { const void *n, *o; } interpose_##old \
        __attribute__((section("__DATA,__interpose"))) = { (const void *)(new), (const void *)(old) }

// How far back the clock is set: what it read at the first asking, less DEMO_NOW.
static long back(void) {
    static long by = 0;
    static int known = 0;
    if (!known) {
        const char *now = getenv("DEMO_NOW");
        struct timeval tv;
        gettimeofday(&tv, NULL);
        by = now ? tv.tv_sec - atol(now) : 0;
        known = 1;
    }
    return by;
}

static int demo_gettimeofday(struct timeval *tv, void *tz) {
    int r = gettimeofday(tv, tz);
    if (tv) tv->tv_sec -= back();
    return r;
}

static int demo_clock_gettime(clockid_t id, struct timespec *ts) {
    int r = clock_gettime(id, ts);
    if (id == CLOCK_REALTIME && ts) ts->tv_sec -= back();
    return r;
}

static __uint64_t demo_clock_gettime_nsec_np(clockid_t id) {
    __uint64_t ns = clock_gettime_nsec_np(id);
    return id == CLOCK_REALTIME ? ns - (__uint64_t)back() * 1000000000ULL : ns;
}

INTERPOSE(demo_gettimeofday, gettimeofday);
INTERPOSE(demo_clock_gettime, clock_gettime);
INTERPOSE(demo_clock_gettime_nsec_np, clock_gettime_nsec_np);

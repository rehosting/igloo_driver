#ifndef IGLOO_RING_H
#define IGLOO_RING_H
/*
 * The log ring: per-CPU buffers of log records (format: syscalls_hc.h) that
 * the host reads in batches, so a logging hook costs no exit. See igloo_ring.c.
 */
#include <linux/types.h>
#include <linux/atomic.h>

/*
 * One per possible CPU, in one physically contiguous array that the host
 * reads (and writes tail in) in both ring modes. Native byte order;
 * each field has one writer. Counters are byte offsets mod 2^32.
 */
struct igloo_ring_ctl {
    u32 head;           /* bytes committed (guest) */
    u32 tail;           /* bytes consumed (the consumer: see enum igloo_ring_mode) */
    atomic_t dropped;   /* records dropped because the ring was full (guest) */
    u32 size;           /* data bytes, a power of two */
    u64 data_pa;        /* guest-physical address of the data */
    u64 data_va;        /* and its kernel virtual address */
    u32 doorbells;      /* doorbells rung (guest) */
    u32 max_used;       /* most bytes ever waiting (guest) */
    u32 nested;         /* appends made inside another append on this CPU (guest) */
    u32 drains;         /* reserved; legacy mode 1 guest drains */
    u32 pad[4];
};

enum igloo_ring_mode {
    IGLOO_RING_OFF = 0,     /* each record is one IGLOO_HYP_LOG_RECORDS hypercall */
    /* 1 was guest-owned tail; reject it to avoid double consumption. */
    IGLOO_RING_HOST = 2,    /* host drains on exits and a host timer */
    IGLOO_RING_GUEST = 3,   /* guest triggers host drains via doorbells */
};

enum igloo_ring_test {
    IGLOO_RING_TEST_NEST = 1,   /* every append makes one nested TEST append
                                 * between its reserve and commit */
    IGLOO_RING_TEST_TICK = 2,   /* an hrtimer appends TEST records from
                                 * hardirq context */
};

enum igloo_ring_doorbell_reason {
    IGLOO_RING_DB_WATERMARK = 1,
    IGLOO_RING_DB_PANIC,
    IGLOO_RING_DB_REBOOT,
    IGLOO_RING_DB_EXIT,
    IGLOO_RING_DB_TIMER,
    IGLOO_RING_DB_FLUSH,
};

/* HYPER_OP_LOG_RING_CONFIG's data, request and reply (native byte order).
 * One activation only: subsequent configs fail with WRITE_FAIL. */
struct igloo_ring_config {
    u32 mode;           /* in: enum igloo_ring_mode */
    u32 size;           /* in: bytes per CPU, a power of two, 4 KiB..1 MiB
                         * (0: 64 KiB); fixed once the rings exist */
    u32 doorbell_pct;   /* in: ring this full -> doorbell (0: 75; >100: never) */
    u32 timer_ms;       /* in: IGLOO_RING_GUEST drain period (0: none) */
    u32 test_flags;     /* in: enum igloo_ring_test */
    u32 tick_us;        /* in: IGLOO_RING_TEST_TICK period */
    u32 ncpus;          /* out: entries in the ctl array */
    u32 ctl_stride;     /* out: sizeof(struct igloo_ring_ctl) */
    u64 ctl_pa;         /* out */
    u64 ctl_va;         /* out */
    u32 size_out;       /* out: bytes per CPU */
    u32 pad;
};

/* Optional streams enabled only after host consumers are installed. */
struct signal_event;
bool igloo_ring_signal(const struct signal_event *event);
bool igloo_ring_socket(bool release, bool stream, u16 port, const void *ip, bool ipv6);
u64 igloo_rec_next_seq(void);
/* Wire values for syscall_hook.delivery, strongest last. */
enum igloo_delivery {
    IGLOO_DELIVERY_RING = 0,
    IGLOO_DELIVERY_FLUSH = 1,
    IGLOO_DELIVERY_SYNC = 2,
};
void igloo_rec_emit(const void *rec, u32 len, enum igloo_delivery delivery);
void igloo_rec_emit_snapshot(const void *rec, u32 len, enum igloo_delivery delivery);
/* IGLOO_RING_GUEST: synchronously ring once for all committed records
 * before a portal exit. Never waits for uncommitted reservations. */
void igloo_ring_flush(void);
void igloo_ring_exit(void);
void igloo_ring_mid_append(void);

struct syscall_log_row;
void syscall_log_rec_finish(struct syscall_log_row *row, u64 subscription_id, bool is_entry);

#endif

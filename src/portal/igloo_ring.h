#ifndef IGLOO_RING_H
#define IGLOO_RING_H
/*
 * The log ring: per-CPU buffers of log records (format: syscalls_hc.h) that
 * the host reads in batches, so a logging hook costs no exit. See igloo_ring.c.
 */
#include <linux/types.h>
#include <linux/atomic.h>

/*
 * One per CPU id below the config reply's ncpus (the highest CPU present at
 * activation + 1), in one physically contiguous array that the host reads
 * (and writes tail in) in both ring modes. An id without a ring (not present)
 * stays all zero. Native byte order; each field has one writer. Counters are
 * byte offsets mod 2^32. On each CPU, records are in seq order (the seq is
 * taken when the space is reserved).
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
    u32 ncpus;          /* out: entries in the ctl array (highest present
                         * CPU + 1) */
    u32 ctl_stride;     /* out: sizeof(struct igloo_ring_ctl) */
    u64 ctl_pa;         /* out */
    u64 ctl_va;         /* out */
    u32 size_out;       /* out: bytes per CPU (may be below size: total ring
                         * memory is capped) */
    u32 flags;          /* out: IGLOO_RING_F_* */
};

/* struct igloo_ring_config.flags (out). A host that does not know a flag
 * can ignore it, except IGLOO_RING_F_COMMIT: it changes the ring framing. */
#define IGLOO_RING_F_SEQ_AT_RESERVE 1u  /* per CPU, in-ring order is seq order */
#define IGLOO_RING_F_SIZE_REDUCED   2u  /* size_out < the size asked for */
#define IGLOO_RING_F_ALLOC_FAILED   4u  /* no rings (mode OFF): records stay
                                         * direct; a later config may retry */
#define IGLOO_RING_F_COMMIT         8u  /* each record in a ring is followed by
                                         * a commit word (below) */

/*
 * The commit word: IGLOO_RING_COMMIT_LEN bytes that follow each record in a
 * ring (not in the record's len, and never sent with a direct record), so a
 * ring slot is len + IGLOO_RING_COMMIT_LEN bytes:
 *
 *   le32 crc   CRC-32 (IEEE 802.3, as zlib's crc32()) of le32(pos) followed
 *              by the record's len bytes, where pos is the record's offset
 *              in the ring's byte count (the counter head and tail use)
 *   le32 nseq  ~(low 32 bits of the record's seq)
 *
 * The producer computes it from the record it copies in and stores it after
 * the record bytes, behind a write barrier. The host accepts a record only if
 * both match what it read: bytes from a previous lap (another pos, another
 * seq) or a mix of a new header and old bytes fail, even where the guest's
 * barriers do not order its stores for the host's reading thread.
 */
#define IGLOO_RING_COMMIT_LEN 8

/* Optional streams enabled only after host consumers are installed. */
struct signal_event;
bool igloo_ring_signal(const struct signal_event *event);
bool igloo_ring_socket(bool release, bool stream, u16 port, const void *ip, bool ipv6);
u64 igloo_rec_next_seq(void);
/* Write a fresh seq into a record's header (bytes 8..15). */
void igloo_rec_stamp_seq(void *rec);
/* Wire values for syscall_hook.delivery, strongest last. */
enum igloo_delivery {
    IGLOO_DELIVERY_RING = 0,
    IGLOO_DELIVERY_FLUSH = 1,
    IGLOO_DELIVERY_SYNC = 2,
};
/* Both stamp the record's seq (header bytes 8..15) themselves, when it is
 * reserved in the ring or sent directly. */
void igloo_rec_emit(void *rec, u32 len, enum igloo_delivery delivery);
void igloo_rec_emit_snapshot(void *rec, u32 len, enum igloo_delivery delivery);
/* IGLOO_RING_GUEST: synchronously ring once for all committed records
 * before a portal exit. Never waits for uncommitted reservations. */
void igloo_ring_flush(void);
void igloo_ring_exit(void);
void igloo_ring_mid_append(void);

struct syscall_log_row;
void syscall_log_rec_finish(struct syscall_log_row *row, u64 subscription_id, bool is_entry);

#endif

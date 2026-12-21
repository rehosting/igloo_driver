/*
 * The log ring: per-CPU buffers of log records, so a logging hook (a
 * read_only syscall hook with log_row) costs no exit.
 *
 * Each possible CPU has a ring of ring_size bytes (a power of two) and an
 * entry in one control array (struct igloo_ring_ctl), both linear-map memory
 * with a fixed guest-physical address, allocated once when the host first
 * enables the ring (HYPER_OP_LOG_RING_CONFIG), which also tells it where they
 * are. Records (format: syscalls_hc.h) are appended whole and may wrap.
 *
 * Append (ring_append) is reserve-then-commit with preemption off, safe
 * against an append that nests inside it on the same CPU (an interrupt, an
 * NMI-free probe handler): space is reserved with cmpxchg on the CPU's
 * reserve offset, the record is copied, and only the outermost append on the
 * CPU publishes head, as the reserve offset at that moment, so head never
 * covers a record that is still being written. If the ring is full the record
 * is dropped and ctl->dropped counts it; its seq is gone too, so the host
 * sees the gap. Records that cannot be reconstructed later (socket and
 * signal observations, exec snapshots) go directly to the host instead.
 *
 * The host always reads [tail, head) from guest-physical memory and
 * advances tail. In both modes it drains all CPUs by seq at shutdown, on
 * direct LOG_RECORDS and on synchronous IGLOO_HYP_RING_DOORBELL (watermark,
 * explicit flush, panic, reboot). IGLOO_RING_HOST additionally drains on
 * other exits and a host timer. IGLOO_RING_GUEST instead rings before portal
 * calls and on a guest timer. No guest lock spans an exit.
 */
#include "portal_internal.h"
#include "igloo_ring.h"
#include "signal_hc.h"
#include <linux/hrtimer.h>
#include <linux/math64.h>
#include <linux/timer.h>
#include <linux/rcupdate.h>
#include <linux/notifier.h>
#include <linux/reboot.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/version.h>
#include <asm/io.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/clock.h>
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <linux/panic_notifier.h>
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

static atomic64_t igloo_rec_seq = ATOMIC64_INIT(0);

u64 igloo_rec_next_seq(void)
{
    return atomic64_inc_return(&igloo_rec_seq);
}

/* Guest-only state per CPU. */
struct ring_cpu {
    struct igloo_ring_ctl *ctl;
    u8 *data;
    u32 mask;
    u32 reserve;            /* bytes reserved, mod 2^32: >= ctl->head */
    u32 nest;               /* appends in progress on this CPU */
    bool flush_pending;     /* nested request, consumed at publication */
};
static DEFINE_PER_CPU(struct ring_cpu, ring_cpus);

static struct igloo_ring_ctl *ring_ctl;     /* published last, with ring_mode */
static size_t ring_ctl_bytes;
static u32 ring_size;
static int ring_mode;                       /* enum igloo_ring_mode */
static u32 ring_doorbell_at = U32_MAX;      /* bytes waiting */
static u32 ring_test_flags;
static DEFINE_MUTEX(ring_config_lock);
static bool ring_stopping;
static DEFINE_SPINLOCK(ring_timer_lock);

static struct timer_list ring_timer;
static u32 ring_timer_ms;
static bool ring_timer_set;

static DEFINE_PER_CPU(struct hrtimer, ring_tick);
static ktime_t ring_tick_period;
static bool ring_tick_on;
static bool ring_notifiers_on;

static atomic_long_t ring_records = ATOMIC_LONG_INIT(0);

/* A probe point between an append's reserve and its commit (ring tests put
 * a kprobe here, so an exit happens with a record half written). */
noinline void igloo_ring_mid_append(void)
{
    barrier();
}

static void ring_copy_in(struct ring_cpu *rc, u32 at, const void *rec, u32 len)
{
    u32 off = at & rc->mask, first = min_t(u32, len, rc->mask + 1 - off);

    memcpy(rc->data + off, rec, first);
    if (len > first)
        memcpy(rc->data, (const u8 *)rec + first, len - first);
}

static void ring_doorbell(int cpu, int reason);
static void ring_test_record(u32 nest);

/* Append one record to this CPU's ring. Any context. */
static bool ring_append(const void *rec, u32 len, bool flush, bool direct_on_full)
{
    struct ring_cpu *rc;
    struct igloo_ring_ctl *ctl;
    u32 res, used, h;
    unsigned long flags;
    bool ok = false, notify = false;
    int cpu;

    preempt_disable();
    cpu = smp_processor_id();
    rc = this_cpu_ptr(&ring_cpus);
    ctl = rc->ctl;
    rc->nest++;
    barrier();
    if (rc->nest > 1)
        ctl->nested++;
    if (len > ctl->size)
        goto drop;
    do {
        res = READ_ONCE(rc->reserve);
        used = res - READ_ONCE(ctl->tail);
        if (used > ctl->size || len > ctl->size - used)
            goto drop;
    } while (cmpxchg(&rc->reserve, res, res + len) != res);
    ring_copy_in(rc, res, rec, len);
    igloo_ring_mid_append();
    if (unlikely(READ_ONCE(ring_test_flags) & IGLOO_RING_TEST_NEST) && rc->nest == 1)
        ring_test_record(rc->nest);
    ok = true;
    atomic_long_inc(&ring_records);
    goto commit;
drop:
    if (!direct_on_full)
        atomic_inc(&ctl->dropped);
    else
        flush = false;
commit:
    /* Do not let an IRQ publish a newer head between sampling reserve and
     * storing head, even transiently (the host can read at any time). Keep
     * the potentially expensive copy and notification outside this section.
     * NMI writers are not supported. */
    local_irq_save(flags);
    if (flush)
        rc->flush_pending = true;
    if (--rc->nest == 0) {
        h = READ_ONCE(rc->reserve);
        /* The host reads the ring from another thread, also when the guest
         * is UP, where smp_*() barriers are only compiler barriers. Order
         * the record bytes before head for it (paired with the host's
         * acquire fence between reading head and reading the data). */
        virt_store_release(&ctl->head, h);
        flush = rc->flush_pending;
        rc->flush_pending = false;
        used = h - READ_ONCE(ctl->tail);
        if (used <= ctl->size) {
            if (used > ctl->max_used)
                ctl->max_used = used;
            notify = flush || used >= READ_ONCE(ring_doorbell_at);
            if (notify)
                ctl->doorbells++;
        }
    }
    local_irq_restore(flags);
    if (notify)
        ring_doorbell(cpu, flush ? IGLOO_RING_DB_FLUSH : IGLOO_RING_DB_WATERMARK);
    preempt_enable();
    return ok;
}

static void rec_emit(const void *rec, u32 len, enum igloo_delivery delivery, bool direct_on_full)
{
    int mode;
    bool queued;

    /* Exit waits for admitted producers before the final kick. Further
     * records take the direct path without touching the rings. */
    rcu_read_lock();
    mode = READ_ONCE(ring_stopping) ? IGLOO_RING_OFF : smp_load_acquire(&ring_mode);

    /* A valid record may exceed the entire ring (8 KiB row, 4 KiB
     * configuration). Only transient lack of space is a ring drop. */
    if (delivery == IGLOO_DELIVERY_SYNC || mode == IGLOO_RING_OFF || len > ring_size) {
        /* In both ring modes the host drains committed predecessors under
         * its delivery lock before dispatching this synchronous record. */
        rcu_read_unlock();
        igloo_hypercall4(IGLOO_HYP_LOG_RECORDS, (unsigned long)rec, len, 0, 0);
        return;
    }
    queued = ring_append(rec, len, delivery == IGLOO_DELIVERY_FLUSH, direct_on_full);
    rcu_read_unlock();
    /* The very same record, seq included, as if it had been synchronous. */
    if (!queued && direct_on_full)
        igloo_hypercall4(IGLOO_HYP_LOG_RECORDS, (unsigned long)rec, len, 0, 0);
}

void igloo_rec_emit(const void *rec, u32 len, enum igloo_delivery delivery)
{
    rec_emit(rec, len, delivery, false);
}

/* A snapshot that cannot be reconstructed later (an exec entry): on a full
 * ring deliver it directly instead of dropping it. */
void igloo_rec_emit_snapshot(const void *rec, u32 len, enum igloo_delivery delivery)
{
    rec_emit(rec, len, delivery, true);
}

/* HYPER_OP_LOG_RING_OBSERVE: one activation, after the host has mapped
 * the ring. No mask from older hosts means the original live callbacks. */
#define OBSERVE_SOCKET 1
#define OBSERVE_SIGNAL 2
static u32 observe_mask;

void handle_op_log_ring_observe(portal_region *mem_region)
{
    u64 mask = mem_region->header.addr;

    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
    mutex_lock(&ring_config_lock);
    if (ring_ctl && !ring_stopping && !observe_mask && mask &&
        !(mask & ~(u64)(OBSERVE_SOCKET | OBSERVE_SIGNAL))) {
        smp_store_release(&observe_mask, (u32)mask);
        mem_region->header.op = HYPER_RESP_WRITE_OK;
    }
    mutex_unlock(&ring_config_lock);
}

static bool emit_observation(u8 *buf, u32 len, u16 type, u32 tgid, u32 tid)
{
    bool queued;

    rcu_read_lock();
    if (READ_ONCE(ring_stopping)) {
        rcu_read_unlock();
        return false;
    }
    put_unaligned_le16(IGLOO_REC_MAGIC_VER, buf);
    put_unaligned_le16(type, buf + 2);
    put_unaligned_le32(len, buf + 4);
    put_unaligned_le64(igloo_rec_next_seq(), buf + 8);
    put_unaligned_le64(local_clock(), buf + 16);
    put_unaligned_le32(tgid, buf + 24);
    put_unaligned_le32(tid, buf + 28);
    queued = ring_append(buf, len, true, true);
    rcu_read_unlock();
    /* A lost close or crash cannot be reconstructed. On pressure deliver
     * the very same sequence directly, not a drop plus a legacy replay. */
    if (!queued)
        igloo_hypercall4(IGLOO_HYP_LOG_RECORDS, (unsigned long)buf, len, 0, 0);
    return true;
}

bool igloo_ring_socket(bool release, bool stream, u16 port, const void *ip, bool ipv6)
{
    u8 buf[IGLOO_REC_HDR_LEN + 40] = {0};
    u8 *body = buf + IGLOO_REC_HDR_LEN;

    if (!(smp_load_acquire(&observe_mask) & OBSERVE_SOCKET))
        return false;
    body[0] = ipv6 ? 6 : 4;
    body[1] = stream;
    body[2] = release;
    put_unaligned_le16(port, body + 4);
    memcpy(body + 8, ip, ipv6 ? 16 : 4); /* network bytes */
    if (!release)
        memcpy(body + 24, current->comm, 16);
    return emit_observation(buf, sizeof(buf), IGLOO_REC_SOCKET, current->tgid, current->pid);
}

bool igloo_ring_signal(const struct signal_event *event)
{
    u8 buf[IGLOO_REC_HDR_LEN + 32] = {0};
    u8 *body = buf + IGLOO_REC_HDR_LEN;

    /* A zero PC may require the live register wrapper. */
    if (!event->pc || !(smp_load_acquire(&observe_mask) & OBSERVE_SIGNAL))
        return false;
    put_unaligned_le64(event->pc, body);
    put_unaligned_le32(event->sig, body + 8);
    memcpy(body + 16, event->comm, 16);
    /* Global IDs, like every other record type (the legacy hypercall's
     * pid was namespace-relative). */
    return emit_observation(buf, sizeof(buf), IGLOO_REC_SIGNAL, event->task->tgid,
                            event->task->pid);
}

/* ---- consumers ---- */

static void ring_doorbell(int cpu, int reason)
{
    igloo_hypercall2(IGLOO_HYP_RING_DOORBELL, cpu, reason);
}

static bool ring_pending(int cpu)
{
    struct igloo_ring_ctl *ctl = per_cpu_ptr(&ring_cpus, cpu)->ctl;

    return ctl && READ_ONCE(ctl->head) != READ_ONCE(ctl->tail);
}

void igloo_ring_flush(void)
{
    int cpu;

    rcu_read_lock();
    if (!READ_ONCE(ring_stopping) && smp_load_acquire(&ring_mode) == IGLOO_RING_GUEST) {
        for_each_possible_cpu(cpu) {
            if (ring_pending(cpu)) {
                /* One synchronous doorbell snapshots every CPU. */
                ring_doorbell(raw_smp_processor_id(), IGLOO_RING_DB_FLUSH);
                break;
            }
        }
    }
    rcu_read_unlock();
}

/* Hand everything over now, in whichever mode. */
static void ring_kick(int reason)
{
    int cpu, mode = smp_load_acquire(&ring_mode);
    bool any = false;

    if (mode == IGLOO_RING_OFF)
        return;
    for_each_possible_cpu(cpu)
        any |= ring_pending(cpu);
    if (any || reason != IGLOO_RING_DB_TIMER)
        ring_doorbell(raw_smp_processor_id(), reason);
}

static int ring_panic_event(struct notifier_block *nb, unsigned long ev, void *p)
{
    ring_kick(IGLOO_RING_DB_PANIC);
    return NOTIFY_DONE;
}

static struct notifier_block ring_panic_nb = {
    .notifier_call = ring_panic_event,
    .priority = INT_MAX,
};

static int ring_reboot_event(struct notifier_block *nb, unsigned long ev, void *p)
{
    ring_kick(IGLOO_RING_DB_REBOOT);
    return NOTIFY_DONE;
}

static struct notifier_block ring_reboot_nb = {
    .notifier_call = ring_reboot_event,
    .priority = INT_MAX,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 15, 0)
static void ring_timer_fn(struct timer_list *t)
#else
static void ring_timer_fn(unsigned long data)
#endif
{
    ring_kick(IGLOO_RING_DB_TIMER);
    spin_lock(&ring_timer_lock);
    if (ring_timer_ms)
        mod_timer(&ring_timer, jiffies + msecs_to_jiffies(ring_timer_ms));
    spin_unlock(&ring_timer_lock);
}

/* ---- tests ---- */

/*
 * A TEST record: header (tid = the CPU), then u32 cpu, u32 nest, u32 n,
 * u32 csum, u32 words[n] with words[i] = seq_lo ^ (i * 0x9e3779b9) and
 * csum = seq_lo + sum(words). The host checks every one: a torn or
 * misplaced record fails the check.
 */
#define RING_TEST_MAX_WORDS 32
static void ring_test_record(u32 nest)
{
    u8 buf[IGLOO_REC_HDR_LEN + 16 + 4 * RING_TEST_MAX_WORDS];
    u64 seq = igloo_rec_next_seq();
    u32 n = 2 * (1 + (u32)(seq % (RING_TEST_MAX_WORDS / 2)));
    u32 len = IGLOO_REC_HDR_LEN + 16 + 4 * n, csum = (u32)seq, i, w;
    u8 *b = buf + IGLOO_REC_HDR_LEN;

    put_unaligned_le16(IGLOO_REC_MAGIC_VER, buf);
    put_unaligned_le16(IGLOO_REC_TEST, buf + 2);
    put_unaligned_le32(len, buf + 4);
    put_unaligned_le64(seq, buf + 8);
    put_unaligned_le64(local_clock(), buf + 16);
    put_unaligned_le32(0, buf + 24);
    put_unaligned_le32(raw_smp_processor_id(), buf + 28);
    for (i = 0; i < n; i++) {
        w = (u32)seq ^ (i * 0x9e3779b9u);
        csum += w;
        put_unaligned_le32(w, b + 16 + 4 * i);
    }
    put_unaligned_le32(raw_smp_processor_id(), b);
    put_unaligned_le32(nest, b + 4);
    put_unaligned_le32(n, b + 8);
    put_unaligned_le32(csum, b + 12);
    ring_append(buf, len, false, false);
}

static enum hrtimer_restart ring_tick_fn(struct hrtimer *t)
{
    ring_test_record(this_cpu_ptr(&ring_cpus)->nest + 1);
    hrtimer_forward_now(t, ring_tick_period);
    return HRTIMER_RESTART;
}

static void ring_tick_start_here(void *unused)
{
    struct hrtimer *t = this_cpu_ptr(&ring_tick);

    hrtimer_start(t, ring_tick_period, HRTIMER_MODE_REL_PINNED);
}

static void ring_tick_stop(void)
{
    int cpu;

    if (!ring_tick_on)
        return;
    for_each_possible_cpu(cpu)
        hrtimer_cancel(per_cpu_ptr(&ring_tick, cpu));
    ring_tick_on = false;
}

static void ring_tick_start(u32 us)
{
    int cpu;

    ring_tick_stop();
    ring_tick_period = ns_to_ktime((u64)(us ? us : 500) * 1000);
    for_each_possible_cpu(cpu) {
        struct hrtimer *t = per_cpu_ptr(&ring_tick, cpu);

        hrtimer_init(t, CLOCK_MONOTONIC, HRTIMER_MODE_REL_PINNED);
        t->function = ring_tick_fn;
    }
    on_each_cpu(ring_tick_start_here, NULL, 1);
    ring_tick_on = true;
}

#ifdef IGLOO_TEST_KNOBS
/*
 * ring_test_crash: write "panic" to panic the guest, or "hang" to spin this
 * CPU with interrupts off, for the tests of what happens to records still in
 * the ring.
 */
static int ring_test_crash_set(const char *val, const struct kernel_param *kp)
{
    if (sysfs_streq(val, "panic"))
        panic("igloo: ring test panic");
    if (sysfs_streq(val, "hang")) {
        local_irq_disable();
        for (;;)
            cpu_relax();
    }
    return -EINVAL;
}

static const struct kernel_param_ops ring_test_crash_ops = {
    .set = ring_test_crash_set,
};
module_param_cb(ring_test_crash, &ring_test_crash_ops, NULL, 0200);
MODULE_PARM_DESC(ring_test_crash, "ring tests: \"panic\" or \"hang\"");
#endif

static int ring_records_get(char *buffer, const struct kernel_param *kp)
{
    return sprintf(buffer, "%ld\n", atomic_long_read(&ring_records));
}

static const struct kernel_param_ops ring_records_ops = {
    .get = ring_records_get,
};
module_param_cb(ring_records, &ring_records_ops, NULL, 0444);
MODULE_PARM_DESC(ring_records, "records appended to the log ring");

/* ---- setup ---- */

static void ring_free(void)
{
    int cpu;

    for_each_possible_cpu(cpu) {
        struct ring_cpu *rc = per_cpu_ptr(&ring_cpus, cpu);

        if (rc->data)
            free_pages_exact(rc->data, ring_size);
        rc->data = NULL;
        rc->ctl = NULL;
    }
    if (ring_ctl)
        free_pages_exact(ring_ctl, ring_ctl_bytes);
    ring_ctl = NULL;
}

static int ring_alloc(u32 size)
{
    struct igloo_ring_ctl *ctl;
    int cpu;

    if (size < 4096 || size > (1u << 20) || (size & (size - 1)))
        return -EINVAL;
    ring_ctl_bytes = PAGE_ALIGN(nr_cpu_ids * sizeof(*ctl));
    ctl = alloc_pages_exact(ring_ctl_bytes, GFP_KERNEL | __GFP_ZERO);
    if (!ctl)
        return -ENOMEM;
    ring_size = size;
    for_each_possible_cpu(cpu) {
        struct ring_cpu *rc = per_cpu_ptr(&ring_cpus, cpu);
        u8 *data = alloc_pages_exact(size, GFP_KERNEL | __GFP_ZERO);

        if (!data) {
            ring_ctl = ctl;
            ring_free();
            return -ENOMEM;
        }
        rc->data = data;
        rc->mask = size - 1;
        rc->reserve = 0;
        rc->nest = 0;
        rc->ctl = &ctl[cpu];
        ctl[cpu].size = size;
        ctl[cpu].data_pa = virt_to_phys(data);
        ctl[cpu].data_va = (unsigned long)data;
    }
    smp_wmb();
    ring_ctl = ctl;
    return 0;
}

/*
 * HYPER_OP_LOG_RING_CONFIG: the data is a struct igloo_ring_config. Allocates
 * the rings the first time a ring mode is asked for, then sets the mode and
 * knobs; replies READ_OK with the config, outputs filled in, or WRITE_FAIL.
 */
void handle_op_log_ring_config(portal_region *mem_region)
{
    struct igloo_ring_config *c = (void *)PORTAL_DATA(mem_region);
    struct igloo_ring_config in;

    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
    if (mem_region->header.size < sizeof(in))
        return;
    memcpy(&in, c, sizeof(in));
    /* Never negotiate legacy mode 1 (guest-owned tail). */
    if (in.mode != IGLOO_RING_OFF && in.mode != IGLOO_RING_HOST && in.mode != IGLOO_RING_GUEST)
        return;

    mutex_lock(&ring_config_lock);
    /* Configuration and timer setup are one-shot. */
    if (ring_ctl || ring_stopping) {
        pr_warn_ratelimited("igloo: log ring configuration refused after activation or shutdown\n");
        goto out;
    }
    if (in.mode != IGLOO_RING_OFF && ring_alloc(in.size ? in.size : 65536))
        goto out;
    if (ring_size) {
        u32 pct = in.doorbell_pct ? in.doorbell_pct : 75;

        WRITE_ONCE(ring_doorbell_at, pct > 100 ? U32_MAX : (u32)div_u64((u64)ring_size * pct, 100));
    }
    WRITE_ONCE(ring_test_flags, in.test_flags);
    smp_store_release(&ring_mode, ring_ctl ? (int)in.mode : IGLOO_RING_OFF);

    if (ring_ctl && !ring_notifiers_on) {
        atomic_notifier_chain_register(&panic_notifier_list, &ring_panic_nb);
        register_reboot_notifier(&ring_reboot_nb);
        ring_notifiers_on = true;
    }
    if (in.mode != IGLOO_RING_OFF && in.timer_ms) {
        WRITE_ONCE(ring_timer_ms, in.timer_ms);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 15, 0)
        timer_setup(&ring_timer, ring_timer_fn, 0);
#else
        setup_timer(&ring_timer, ring_timer_fn, 0);
#endif
        mod_timer(&ring_timer, jiffies + msecs_to_jiffies(in.timer_ms));
        ring_timer_set = true;
    }
    if (in.mode != IGLOO_RING_OFF && (in.test_flags & IGLOO_RING_TEST_TICK))
        ring_tick_start(in.tick_us);

    in.ncpus = ring_ctl ? nr_cpu_ids : 0;
    in.ctl_stride = sizeof(struct igloo_ring_ctl);
    in.ctl_pa = ring_ctl ? virt_to_phys(ring_ctl) : 0;
    in.ctl_va = (unsigned long)ring_ctl;
    in.size_out = ring_size;
    memcpy(c, &in, sizeof(in));
    mem_region->header.size = sizeof(in);
    mem_region->header.op = HYPER_RESP_READ_OK;
out:
    mutex_unlock(&ring_config_lock);
}

/* Process context. Keep the allocation and tail ownership intact for the
 * host's final read, but quiesce every guest producer and timer first. */
void igloo_ring_exit(void)
{
    mutex_lock(&ring_config_lock);
    if (ring_stopping) {
        mutex_unlock(&ring_config_lock);
        return;
    }
    WRITE_ONCE(ring_stopping, true);
    mutex_unlock(&ring_config_lock);

    ring_tick_stop();
    if (ring_timer_set) {
        /* Serialize the rearm decision, not the synchronous cancellation,
         * with the callback (also on kernels without timer_shutdown_sync). */
        spin_lock_bh(&ring_timer_lock);
        ring_timer_ms = 0;
        spin_unlock_bh(&ring_timer_lock);
        del_timer_sync(&ring_timer);
        ring_timer_set = false;
    }
    if (ring_notifiers_on) {
        atomic_notifier_chain_unregister(&panic_notifier_list, &ring_panic_nb);
        unregister_reboot_notifier(&ring_reboot_nb);
    }
    synchronize_rcu();
    ring_kick(IGLOO_RING_DB_EXIT);
}

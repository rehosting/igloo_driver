#include <linux/gfp.h>
#include <linux/mm.h>
#include "portal_internal.h"
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/rcupdate.h>
#include <linux/moduleparam.h>
#include <linux/uaccess.h>
#include "portal_op_list.h"
#include "portal_tramp.h"
#include "igloo_ring.h"
#include <linux/netdevice.h>
#include <net/net_namespace.h>

/*
 * Two words, one writer each, so neither side ever read-modify-writes memory
 * the other side writes (on SMP that loses wakeups: a 64-bit RMW is two
 * accesses on 32-bit guests, and the host can't do atomics on guest memory).
 *
 * portal_interrupt: written only by the host (PENDING to ask for a window, 0
 *   when the window starts). The guest only reads it.
 * portal_events: written only by the guest, with atomic bit ops. The guest
 *   takes the bits with xchg() when it opens a window and passes them to the
 *   host as the hypercall's second argument, so the host never writes them.
 */
uint64_t portal_interrupt = 0;
static unsigned long portal_events;
struct portal_bounce *portal_bounce;

void portal_raise_event(enum portal_event_bit bit)
{
    set_bit(bit, &portal_events);
}

/*
 * Tell the host when an interface appears in init_net, so pseudofiles it
 * deferred because their /sys/class/net/<if> (or .../net/<if>) parent did not
 * exist yet (-EAGAIN from portal_sysfs) can be retried. Only sets a bit: the
 * notifier runs under rtnl, and the retry happens at the next syscall.
 */
static int portal_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
    struct net_device *dev = netdev_notifier_info_to_dev(ptr);

    if ((event == NETDEV_REGISTER || event == NETDEV_CHANGENAME) &&
        dev && net_eq(dev_net(dev), &init_net))
        portal_raise_event(PORTAL_EVENT_NETDEV_BIT);
    return NOTIFY_DONE;
}

static struct notifier_block portal_netdev_nb = {
    .notifier_call = portal_netdev_event,
};

/*
 * Every portal call needs a region page: the buffer the host sends portal ops
 * through (memory reads, osi, kffi calls) while the guest waits. The event's
 * payload is passed by pointer in arg1/arg2.
 *
 * A call from a probe handler (kprobe, kretprobe, ftrace, fprobe) can't sleep.
 * It takes its page from the first of these that works:
 *
 *   1. a free per-CPU reserved slot (calls nest on one CPU: a probe, then
 *      an interrupt that hits another probe, ...);
 *   2. GFP_ATOMIC, if this CPU's slots are all in use.
 *
 * Calls that may sleep allocate with GFP_KERNEL. A trampoline call on a kernel
 * that can't tell whether it may sleep tries GFP_ATOMIC first. If no page can
 * be had, the call is dropped: no hypercall is made, so the host never sees the
 * event. portal_dropped counts these and a ratelimited warning names each call;
 * nothing else records them.
 */
#define PORTAL_SLOTS 4

/*
 * busy: which page[] a call holds. depth: atomic calls in progress that
 * entered on this CPU. Both are atomic and are released through the pointer
 * saved at entry, not this_cpu: on kernels without CONFIG_PREEMPT_COUNT,
 * preempt_disable() doesn't stop an op that sleeps by mistake from moving
 * the task to another CPU, and the call must still give back what it took on
 * the CPU it took it from, in whatever order calls end there.
 */
struct portal_cpu_slots {
    unsigned long page[PORTAL_SLOTS];
    unsigned long busy;
    atomic_t depth;
};
static DEFINE_PER_CPU(struct portal_cpu_slots, portal_slots);

static atomic_long_t portal_dropped = ATOMIC_LONG_INIT(0);
static atomic_long_t portal_slot_overflow = ATOMIC_LONG_INIT(0);
static atomic_long_t portal_atomic_slept = ATOMIC_LONG_INIT(0);
static atomic_long_t portal_atomic_refused = ATOMIC_LONG_INIT(0);
static atomic_long_t portal_write_last_failed = ATOMIC_LONG_INIT(0);
static unsigned long portal_max_depth;
static unsigned long portal_reserve_pages;

static int portal_counter_get(char *buffer, const struct kernel_param *kp)
{
    unsigned long v = atomic_long_read((atomic_long_t *)kp->arg);
    struct kernel_param p = *kp;

    p.arg = &v;
    return param_get_ulong(buffer, &p);
}

static const struct kernel_param_ops portal_counter_ops = {
    .get = portal_counter_get,
};
module_param_cb(portal_dropped, &portal_counter_ops, &portal_dropped, 0444);
MODULE_PARM_DESC(portal_dropped, "portal calls dropped because no region page could be had");
module_param_cb(portal_slot_overflow, &portal_counter_ops, &portal_slot_overflow, 0444);
MODULE_PARM_DESC(portal_slot_overflow, "atomic portal calls that found every per-CPU slot in use and fell back to GFP_ATOMIC");
module_param_cb(portal_atomic_slept, &portal_counter_ops, &portal_atomic_slept, 0444);
MODULE_PARM_DESC(portal_atomic_slept, "portal ops that scheduled while handling a probe-context call (a driver bug)");
module_param_cb(portal_atomic_refused, &portal_counter_ops, &portal_atomic_refused, 0444);
MODULE_PARM_DESC(portal_atomic_refused, "portal ops refused because they may sleep and the call came from a probe handler");
module_param_cb(portal_write_last_failed, &portal_counter_ops, &portal_write_last_failed, 0444);
MODULE_PARM_DESC(portal_write_last_failed, "WRITE_LAST writes that failed; WRITE_LAST has no reply, so the host is not told");
module_param(portal_max_depth, ulong, 0444);
MODULE_PARM_DESC(portal_max_depth, "deepest nesting of atomic portal calls seen on one CPU");
module_param(portal_reserve_pages, ulong, 0444);
MODULE_PARM_DESC(portal_reserve_pages, "region pages reserved for atomic portal calls, all CPUs");

/*
 * Test-only knobs that force the fallbacks, so tests can show where events go:
 * shrink the usable slots, and make the GFP_ATOMIC fallback fail. They exist
 * only in builds made with IGLOO_TEST_KNOBS=1 (the flake's kernels-test-knobs
 * outputs). Release builds use the constants.
 */
#ifdef IGLOO_TEST_KNOBS
static unsigned int portal_atomic_slots = PORTAL_SLOTS;
module_param(portal_atomic_slots, uint, 0644);
MODULE_PARM_DESC(portal_atomic_slots, "test only: per-CPU slots atomic calls may use (0-4)");
static bool portal_fail_atomic_alloc;
module_param(portal_fail_atomic_alloc, bool, 0644);
MODULE_PARM_DESC(portal_fail_atomic_alloc, "test only: make the GFP_ATOMIC fallback fail");
#define portal_usable_slots() min_t(unsigned int, READ_ONCE(portal_atomic_slots), PORTAL_SLOTS)
#define portal_atomic_alloc_fails() READ_ONCE(portal_fail_atomic_alloc)
#else
#define portal_usable_slots() PORTAL_SLOTS
#define portal_atomic_alloc_fails() false
#endif

static void portal_slots_init(void)
{
    int cpu, i;

    for_each_possible_cpu(cpu) {
        struct portal_cpu_slots *slots = per_cpu_ptr(&portal_slots, cpu);

        for (i = 0; i < PORTAL_SLOTS; i++) {
            slots->page[i] = __get_free_page(GFP_KERNEL);
            if (slots->page[i])
                portal_reserve_pages++;
        }
    }
}

/* High-water mark; only written when a deeper nesting is seen. */
static void portal_note_depth(unsigned long depth)
{
    unsigned long old = READ_ONCE(portal_max_depth), prev;

    while (depth > old) {
        prev = cmpxchg(&portal_max_depth, old, depth);
        if (prev == old)
            break;
        old = prev;
    }
}

static const char *portal_call_name(unsigned long num)
{
    switch (num) {
    case IGLOO_HYP_KPROBE_ENTER:    return "kprobe_enter";
    case IGLOO_HYP_KPROBE_RETURN:   return "kprobe_return";
    case IGLOO_HYP_SIGNAL_DELIVER:  return "signal_deliver";
    case IGLOO_HYP_PROC_EXIT:       return "proc_exit";
    case IGLOO_HYP_TRAMP_HIT:       return "tramp_hit";
    case IGLOO_HYP_SYSCALL_ENTER:   return "syscall_enter";
    case IGLOO_HYP_SYSCALL_RETURN:  return "syscall_return";
    case IGLOO_HYP_UPROBE_ENTER:    return "uprobe_enter";
    case IGLOO_HYP_UPROBE_RETURN:   return "uprobe_return";
    case IGLOO_HYPER_PORTAL_INTERRUPT: return "portal_interrupt";
    case IGLOO_INIT_MODULE:         return "init_module";
    default:                        return "unknown";
    }
}

// Operation handler table
static const portal_op_handler op_handlers[] = {
    [HYPER_OP_NONE] = NULL,
#define X(lower, upper) [HYPER_OP_##upper] = handle_op_##lower,
    PORTAL_OP_LIST
#undef X
};

static const char *const op_names[] = {
#define X(lower, upper) [HYPER_OP_##upper] = #upper,
    PORTAL_OP_LIST
#undef X
};

static const char *portal_op_name(int op)
{
    if (op > HYPER_OP_NONE && op < ARRAY_SIZE(op_names) && op_names[op])
        return op_names[op];
    return "unknown";
}

/*
 * Ops a probe-context (atomic) call may run: they don't allocate with
 * GFP_KERNEL, take a sleeping lock, call into the VFS or reach a
 * might_sleep(), and any spinlock they take on another task's behalf is only
 * tried. Every other op is refused: see portal_op_would_block().
 *
 * They run with page faults disabled, so a user access to a page that isn't
 * present, or a write to a copy-on-write or zero page, fails instead of
 * sleeping in the fault handler: READ answers PARTIAL or FAIL, READ_STR and
 * READ_PTR_ARRAY stop short, WRITE answers WRITE_FAIL, and a failed
 * WRITE_LAST, which has no reply, is counted in portal_write_last_failed. On
 * kernels with CONFIG_PREEMPT_COUNT this was already the case inside a probe
 * handler.
 *
 * FFI_EXEC is the exception to "doesn't sleep": it calls whatever kernel
 * function the host names, and that function must not sleep;
 * portal_check_slept() reports it if it does. igloo_kzalloc(), which the
 * host calls for kffi arguments, allocates atomically inside an atomic call.
 *
 * Some of these refuse part of their work themselves, with
 * portal_op_would_block(): OSI_PROC for another task whose task_lock is
 * held (portal_task_mm_peek()), READ_PROCARGS/ARGV/ENV for any task but
 * current, OSI_PROC_EXE and READ_FDS when a lock they need is busy or a
 * seqlock d_path() would spin on is being written (portal_d_path_ok()).
 */
static bool portal_op_atomic_ok(int op)
{
    switch (op) {
    case HYPER_OP_READ:
    case HYPER_OP_WRITE:
    case HYPER_OP_READ_STR:
    case HYPER_OP_READ_PTR_ARRAY:
    case HYPER_OP_OSI_PROC:
    case HYPER_OP_OSI_PROC_HANDLES:
    case HYPER_OP_OSI_PROC_ALL:
    case HYPER_OP_KALLSYMS_LOOKUP:
    case HYPER_OP_FFI_EXEC:
    case HYPER_OP_WRITE_LAST:
    /* RCU lookup and a per-CPU reference count */
    case HYPER_OP_LOOKUP_NETDEV:
    case HYPER_OP_GET_NETDEV_STATE:
    /* a WRITE_ONCE */
    case HYPER_OP_SET_SCOPE_ENABLED:
    case HYPER_OP_SET_PORTALCALL_FASTPATH:
    /* GFP_ATOMIC inside an atomic call */
    case HYPER_OP_COPY_BUF_GUEST:
    /*
     * No mm or path references (mmput() and dput() may sleep), only tried
     * locks, and d_path() only when the seqlocks it spins on aren't being
     * written; the handlers refuse the rest themselves.
     */
    case HYPER_OP_OSI_PROC_EXE:
    case HYPER_OP_READ_FDS:
    /* current only; the handler refuses other tasks */
    case HYPER_OP_READ_PROCARGS:
    case HYPER_OP_READ_PROCARGV:
    case HYPER_OP_READ_PROCENV:
        return true;
    case HYPER_OP_TRAMP_GENERATE:
        /* an atomic counter: the trampolines are direct stubs */
        return true;
    default:
        return false;
    }
}

/*
 * Whether the host that sent the op being handled on this CPU understands
 * HYPER_RESP_WOULDBLOCK. Only meaningful inside an atomic call, which runs
 * with preemption off; handle_post_memregion() saves and restores it around
 * each op, so a nested call on this CPU can't leave it wrong.
 */
static DEFINE_PER_CPU(bool, portal_host_wouldblock);

/*
 * Don't run (the rest of) an op because the call came from a probe handler.
 * The host gets HYPER_RESP_WOULDBLOCK if it said it understands it and
 * HYPER_RESP_READ_FAIL otherwise; portal_atomic_refused counts it either way,
 * and a ratelimited message names the op.
 */
void portal_op_would_block(portal_region *mem_region, int op)
{
    long n = atomic_long_inc_return(&portal_atomic_refused);

    pr_err_ratelimited("igloo: portal op %s (%d) refused: it may sleep and the call came from a probe handler; %ld refused so far\n",
                       portal_op_name(op), op, n);
    mem_region->header.size = 0;
    mem_region->header.op = this_cpu_read(portal_host_wouldblock) ?
                            HYPER_RESP_WOULDBLOCK : HYPER_RESP_READ_FAIL;
}

// bool -> was any work done?
static bool handle_post_memregion(portal_region *mem_region, bool atomic){
    int op;
    bool host_wb, saved_wb = false, more = true;
    portal_op_handler handler;
    // Get the operation code, without the host's capability flag
    op = mem_region->header.op;
    host_wb = op & HYPER_OPF_WOULDBLOCK_OK;
    op &= ~HYPER_OPF_WOULDBLOCK_OK;
    mem_region->header.op = op;
    if (op == HYPER_OP_NONE) {
	    return false;
    }

    if (op <= HYPER_OP_NONE || op >= HYPER_OP_MAX) {
        igloo_pr_debug( "igloo: Invalid operation code: %d", op);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return false;
    }

    // Check if operation is within valid range
    if (op < 0 || op >= ARRAY_SIZE(op_handlers)) {
        igloo_pr_debug( "igloo: No handler for %d", op);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return false;
    }
    

    // Get the handler for this operation
    handler = op_handlers[op];

    if (atomic) {
        saved_wb = this_cpu_read(portal_host_wouldblock);
        this_cpu_write(portal_host_wouldblock, host_wb);
    }

    // Execute the handler if it exists
    igloo_pr_debug( "igloo: Handling operation: %d\n", op);
    if (handler && atomic && !portal_op_atomic_ok(op)) {
        portal_op_would_block(mem_region, op);
    } else if (handler) {
        bool no_fault = atomic || portal_mmap_lock_is_ours();

        if (no_fault)
            pagefault_disable();
        handler(mem_region);
        if (no_fault)
            pagefault_enable();
        /*
         * WRITE_LAST is the host's last op: no reply, end the loop. So the
         * host never hears that it failed (from a probe handler: any page
         * that needs a fault); count it and say so here instead.
         */
        if (op == HYPER_OP_WRITE_LAST) {
            more = false;
            if (mem_region->header.op == HYPER_RESP_WRITE_FAIL) {
                long n = atomic_long_inc_return(&portal_write_last_failed);

                pr_warn_ratelimited("igloo: portal WRITE_LAST of %llu bytes at %#llx failed%s; the host is not told; %ld so far\n",
                                    (unsigned long long)mem_region->header.size,
                                    (unsigned long long)mem_region->header.addr,
                                    atomic ? " in a probe-context call (page faults disabled)" : "",
                                    n);
            }
        }
    } else {
        igloo_pr_debug( "igloo: No handler for operation: %d\n", op);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
    }
    if (atomic)
        this_cpu_write(portal_host_wouldblock, saved_wb);
    if (!more)
        return false;
    igloo_pr_debug( "igloo: Operation %d handled, result: %d\n", op, mem_region->header.op);
    return true;
}

static int __igloo_portal(unsigned long num, unsigned long arg1,
                          unsigned long arg2, bool atomic, bool may_resched,
                          bool *user_write_fault);

/* The write op just handled targeted user memory and failed. */
static bool user_write_failed(const portal_region *region)
{
    return region->header.op == HYPER_RESP_WRITE_FAIL &&
           !igloo_is_kernel_addr(region->header.addr);
}

/*
 * Context switches of the current task, voluntary or not. Probe handlers run
 * with preemption off, so for an atomic call this only moves if an op handler
 * slept, called cond_resched(), or, on CONFIG_PREEMPT_VOLUNTARY kernels
 * without CONFIG_PREEMPT_COUNT (the powerpc64 6.13 cells), reached a
 * might_sleep(), which is a cond_resched() there.
 */
static inline unsigned long portal_switch_count(void)
{
    return current->nvcsw + current->nivcsw;
}

/*
 * An op that schedules from a probe handler leaves this CPU's current_kprobe
 * set while other tasks run. They then see kprobe_running(), so their probe
 * hits are missed, which on powerpc64 can loop a task in the kretprobe
 * trampoline forever (igloo_driver#130). Kernels with CONFIG_PREEMPT_COUNT
 * report a real sleep under the call's preempt_disable() as "scheduling while
 * atomic"; without it (every 4.10 cell and most 6.13 release cells) nothing
 * does, and a cond_resched() isn't reported anywhere. So check here on every
 * kernel, name the op, and count it. The WARN's stack is this function's,
 * not the sleeper's; the op name says where to look.
 */
static void portal_check_slept(unsigned long num, int op, unsigned long before)
{
    long n;

    if (likely(portal_switch_count() == before))
        return;
    n = atomic_long_inc_return(&portal_atomic_slept);
    pr_err_ratelimited("igloo: portal op %s (%d) scheduled during probe-context call %s (%#lx); %ld so far\n",
                       portal_op_name(op), op, portal_call_name(num), num, n);
    WARN_ONCE(1, "igloo: portal op %s (%d) slept in probe context\n", portal_op_name(op), op);
}

/*
 * Run the host's queued work (probe and hook registrations, trampoline
 * generation). Those ops call register_kprobe() and friends, which sleep, so
 * this must only be called where sleeping is allowed. They also take locks
 * (rtnl, the mmap lock, kernfs and probe mutexes), so the caller must not hold
 * any: a task that holds rtnl and opens a window that registers a network
 * device waits for itself. That is why a trampoline never calls this, not even
 * one whose caller is known to be able to sleep: it can't tell what its caller
 * holds. The syscall hooks call it at entry and return, and igloo_portal()
 * before each call. Not every igloo_portal() caller is lock-free yet: on 4.10
 * the kernel holds the uprobe's register_rwsem around a uprobe handler.
 */
void check_portal_interrupt(void){
    unsigned long events, bit;

    if (likely(READ_ONCE(portal_interrupt) == 0 && READ_ONCE(portal_events) == 0))
        return;
    /* Window handlers sleep (GFP_KERNEL, mutexes, kernfs). Postpone the window
     * to a later call rather than open it from a probe handler running with
     * interrupts off; the next syscall gets it. */
    if (irqs_disabled() || in_interrupt())
        return;
    events = xchg(&portal_events, 0);
    /* may_resched: the window's ops sleep anyway (see above). */
    if (__igloo_portal(IGLOO_HYPER_PORTAL_INTERRUPT, (unsigned long) &portal_interrupt, events, false, true, NULL) == -ENOMEM) {
        /*
         * No region page, so no window. The host's request (portal_interrupt)
         * is still set; hand the event bits back so the next sleepable call
         * opens the window with them.
         */
        for_each_set_bit(bit, &events, BITS_PER_LONG)
            set_bit(bit, &portal_events);
    }
}

/*
 * atomic: the caller is a kprobe, kretprobe, ftrace or fprobe handler and may
 * not sleep. Everyone else (syscall hooks, uprobes, module init) may.
 *
 * may_resched: the caller is known to be able to sleep, so the loop may call
 * cond_resched() between the host's ops. A call runs one hypercall per op and
 * the host can send hundreds (a portal window installing a batch of /dev
 * nodes). Under TCG the guest's clock keeps running while the host works, so
 * without a quiescent state between ops a long call on a kernel without
 * preemption trips the RCU stall detector (rcu_sched detected stalls ...
 * igloo_portal) and starves everything else on the CPU. Never set for atomic
 * calls.
 *
 * If @user_write_fault is not NULL, set it when the call ended with
 * HYPER_OP_WRITE_LAST and a write to user memory in it failed (copy_to_user
 * faulted: a read-only mapping, an unmapped address). Ending with WRITE_LAST
 * is how the host says its user writes were the call's output (it defers them
 * and never looks at their replies), so a trampoline reports the fault to its
 * caller as -EFAULT, as the real fop would.
 */
static int __igloo_portal(unsigned long num, unsigned long arg1,
                          unsigned long arg2, bool atomic, bool may_resched,
                          bool *user_write_fault)
{
    unsigned long ret, page = 0;
    struct portal_cpu_slots *slots = NULL;
    int slot = -1;
    portal_region *region;
    bool write_failed = false;
    int op;
    igloo_pr_debug("IGLOO: igloo_portal entry num=%lu arg1=%lx arg2=%lx\n", num, arg1, arg2);

    /* The host must have every earlier log record before it handles this
     * call (a no-op unless the guest drains the log ring itself). */
    igloo_ring_flush();

    if (atomic) {
        unsigned int d, i;

        /*
         * Pin the CPU for the whole call (probe handlers already run with
         * preemption off). Slots are claimed with atomic bit ops, which are
         * safe against interrupts, so a nested call on this CPU always gets
         * a different slot. See struct portal_cpu_slots for why the release
         * goes through the saved pointer.
         */
        preempt_disable();
        slots = this_cpu_ptr(&portal_slots);
        d = atomic_inc_return(&slots->depth);
        if (unlikely(d > READ_ONCE(portal_max_depth)))
            portal_note_depth(d);
        for (i = 0; i < portal_usable_slots(); i++) {
            if (slots->page[i] && !test_and_set_bit(i, &slots->busy)) {
                slot = i;
                page = slots->page[i];
                break;
            }
        }
        if (slot < 0) {
            atomic_long_inc(&portal_slot_overflow);
            /* __GFP_NOWARN: the counter and warning below replace the
             * allocator's stack dump, which would come from a probe handler. */
            if (!portal_atomic_alloc_fails())
                page = __get_free_page(GFP_ATOMIC | __GFP_NOWARN);
        }
    } else {
        /*
         * Not known to be able to sleep (igloo_portal_fault()): GFP_KERNEL
         * can schedule even when memory is plentiful, so only fall back to it
         * when the call would otherwise be dropped.
         */
        if (!may_resched)
            page = __get_free_page(GFP_ATOMIC | __GFP_NOWARN);
        if (!page)
            page = __get_free_page(GFP_KERNEL | __GFP_NOWARN);
    }
    region = (portal_region *)page;

    if (!region) {
        if (num == IGLOO_HYPER_PORTAL_INTERRUPT) {
            /*
             * Not an event: the host's queued work stays queued and the next
             * sleepable call retries it (check_portal_interrupt()).
             */
            pr_warn_ratelimited("igloo: portal window deferred: no memory for the region page\n");
        } else {
            long n = atomic_long_inc_return(&portal_dropped);

            pr_err_ratelimited("igloo: portal call %s (%#lx) dropped: no region page (%s); %ld dropped so far\n",
                               portal_call_name(num), num,
                               atomic ? "per-CPU slots in use, GFP_ATOMIC failed" : "GFP_KERNEL failed",
                               n);
        }
        ret = -ENOMEM;
        goto out;
    }
    // Zero only the region_header
    memset(&region->header, 0, sizeof(region_header));

    for (;;) {
        unsigned long switches = 0;
        bool more;
        int op;

        // Make the hypercall to get the next operation from the hypervisor
        ret = igloo_hypercall4(num, arg1, arg2, (unsigned long) region, region->header.op);
        op = region->header.op & ~HYPER_OPF_WOULDBLOCK_OK;
        if (atomic)
            switches = portal_switch_count();
        more = handle_post_memregion(region, atomic);
        if (atomic)
            portal_check_slept(num, op, switches);
        // if no responses -> break
        if (!more) {
            if (op == HYPER_OP_WRITE_LAST && user_write_fault)
                *user_write_fault = write_failed || user_write_failed(region);
            break;
        }
        if (op == HYPER_OP_WRITE && user_write_failed(region))
            write_failed = true;
        /*
         * More ops follow. Report a quiescent state, and let anything that
         * became runnable while the host worked have the CPU, before asking
         * for the next one.
         */
        if (may_resched)
            cond_resched();
    }

    /* Never leave the bounce buffer claimed by a call that is over. */
    if (portal_bounce && READ_ONCE(portal_bounce->owner) == page)
        smp_store_release(&portal_bounce->owner, 0);

    igloo_pr_debug("IGLOO: igloo_portal exit ret=%lu\n", ret);
    if (slot < 0)
        free_page(page);
    else
        clear_bit(slot, &slots->busy);
out:
    if (atomic) {
        atomic_dec(&slots->depth);
        preempt_enable();
    }
    return ret;
}

/*
 * For callers that can run in either kind of context (direct trampolines run
 * in whatever context calls them): interrupts and softirqs, irqs off, a
 * preempt-disabled section where the kernel counts those, an RCU read section
 * under preemptible RCU, or the host's ops inside an atomic portal call on
 * this CPU (a kffi call that reaches a trampoline from a kprobe handler's
 * callback).
 */
bool igloo_portal_context_atomic(void)
{
    if (in_interrupt() || irqs_disabled())
        return true;
#ifdef CONFIG_PREEMPT_COUNT
    if (preempt_count())
        return true;
#endif
#ifdef CONFIG_PREEMPT_RCU
    /*
     * Preemptible RCU doesn't count rcu_read_lock() in preempt_count, so
     * without this a caller inside an RCU read section (where sleeping is
     * illegal) looks sleepable.
     */
    if (rcu_preempt_depth())
        return true;
#endif
    return atomic_read(&raw_cpu_ptr(&portal_slots)->depth) != 0;
}

/*
 * Syscall hooks, uprobe handlers and module init: always task context. The only
 * portal call that runs the host's queued work first; see
 * check_portal_interrupt() for why the others leave it for the next syscall.
 */
int igloo_portal(unsigned long num, unsigned long arg1, unsigned long arg2)
{
    if (num != IGLOO_HYPER_PORTAL_INTERRUPT)
        check_portal_interrupt();
    return __igloo_portal(num, arg1, arg2, false, true, NULL);
}

int igloo_portal_atomic(unsigned long num, unsigned long arg1, unsigned long arg2)
{
    return __igloo_portal(num, arg1, arg2, true, false, NULL);
}

/*
 * igloo_portal (or igloo_portal_atomic), reporting a user-memory output fault.
 * Its caller (a direct trampoline) picks @atomic with
 * igloo_portal_context_atomic(), which can't see a spinlock or
 * preempt_disable() section on a kernel without CONFIG_PREEMPT_COUNT. A
 * cond_resched() in such a section would sleep holding the lock, so only
 * reschedule between ops when that check is exact.
 */
int igloo_portal_fault(unsigned long num, unsigned long arg1, unsigned long arg2,
                       bool atomic, bool *user_write_fault)
{
    return __igloo_portal(num, arg1, arg2, atomic,
                          !atomic && IS_ENABLED(CONFIG_PREEMPT_COUNT),
                          user_write_fault);
}


int igloo_portal_init(void)
{
    portal_slots_init();
    portal_osi_init();
    /*
     * Linear-map memory, not vmalloc: the host writes it through whichever
     * page tables are current, and vmalloc mappings reach other tasks' page
     * tables lazily on some arches (32-bit ARM, older riscv). Physically
     * contiguous and page aligned; alloc_pages_exact gives back the pages
     * past PORTAL_BOUNCE_BYTES that __get_free_pages' power-of-two order
     * would keep.
     */
    portal_bounce = alloc_pages_exact(PORTAL_BOUNCE_BYTES, GFP_KERNEL);
    if (portal_bounce) {
        portal_bounce->owner = 0;
        portal_bounce->size = PORTAL_BOUNCE_BYTES - sizeof(*portal_bounce);
    }
    igloo_hypercall2(IGLOO_HYPER_REGISTER_MEM_REGION, (unsigned long) PAGE_SIZE - sizeof(region_header),
                     (unsigned long) portal_bounce);
    igloo_hypercall2(IGLOO_HYPER_ENABLE_PORTAL_INTERRUPT, (unsigned long) &portal_interrupt, 0);
    igloo_portal(IGLOO_HYPER_PORTAL_INTERRUPT, 1, 0);
    return 0;
}

static bool portal_netdev_nb_registered;

/*
 * Called last in init_module(), once nothing after it can fail: a notifier
 * left registered by a failed init would call into freed module text at the
 * next netdev event. Not fatal: without it, deferred pseudofiles are only
 * retried when the host has other work.
 */
void igloo_portal_netdev_init(void)
{
    if (register_netdevice_notifier(&portal_netdev_nb))
        pr_warn("igloo: portal netdev notifier not registered\n");
    else
        portal_netdev_nb_registered = true;
}

void igloo_portal_netdev_exit(void)
{
    if (portal_netdev_nb_registered)
        unregister_netdevice_notifier(&portal_netdev_nb);
    portal_netdev_nb_registered = false;
}

#include <linux/gfp.h>
#include <linux/mm.h>
#include "portal_internal.h"
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/moduleparam.h>
#include "portal_op_list.h"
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
 * Portal calls that never reached the host because the region page could not
 * be allocated. The host gets no hypercall for these, so this counter (and the
 * ratelimited warning) is the only record. Read it from
 * /sys/module/igloo/parameters/portal_dropped.
 */
static atomic_long_t portal_dropped = ATOMIC_LONG_INIT(0);

static int portal_dropped_get(char *buffer, const struct kernel_param *kp)
{
    unsigned long v = atomic_long_read(&portal_dropped);
    struct kernel_param p = *kp;

    p.arg = &v;
    return param_get_ulong(buffer, &p);
}

static const struct kernel_param_ops portal_dropped_ops = {
    .get = portal_dropped_get,
};
module_param_cb(portal_dropped, &portal_dropped_ops, NULL, 0444);
MODULE_PARM_DESC(portal_dropped, "portal calls dropped because the region page could not be allocated");

// Operation handler table
static const portal_op_handler op_handlers[] = {
    [HYPER_OP_NONE] = NULL,
#define X(lower, upper) [HYPER_OP_##upper] = handle_op_##lower,
    PORTAL_OP_LIST
#undef X
};

// bool -> was any work done?
static bool handle_post_memregion(portal_region *mem_region){
    int op;
    portal_op_handler handler;
    // Get the operation code
    op = mem_region->header.op;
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

    // Execute the handler if it exists
    igloo_pr_debug( "igloo: Handling operation: %d\n", op);
    if (handler) {
        handler(mem_region);
        /* WRITE_LAST is the host's last op: no reply, end the loop. */
        if (op == HYPER_OP_WRITE_LAST)
            return false;
    } else {
        igloo_pr_debug( "igloo: No handler for operation: %d\n", op);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
    }
    igloo_pr_debug( "igloo: Operation %d handled, result: %d\n", op, mem_region->header.op);
    return true;
}

static int __igloo_portal(unsigned long num, unsigned long arg1,
                          unsigned long arg2, gfp_t gfp);

/*
 * Run the host's queued work (probe and hook registrations, trampoline
 * generation). Those ops call register_kprobe() and friends, which sleep, so
 * this must only be called where sleeping is allowed: __igloo_portal() calls it
 * only for calls that may sleep.
 */
void check_portal_interrupt(void){
    unsigned long events;

    if (likely(READ_ONCE(portal_interrupt) == 0 && READ_ONCE(portal_events) == 0))
        return;
    /* Window handlers sleep (GFP_KERNEL, mutexes, kernfs). Postpone the window
     * to a later call rather than open it from a probe handler running with
     * interrupts off; the next syscall gets it. */
    if (irqs_disabled() || in_interrupt())
        return;
    events = xchg(&portal_events, 0);
    __igloo_portal(IGLOO_HYPER_PORTAL_INTERRUPT, (unsigned long) &portal_interrupt, events, GFP_KERNEL);
}

/*
 * gfp is for the region page. Callers in kprobe, kretprobe, ftrace and fprobe
 * handlers run with preemption (and on some arches interrupts) disabled, so
 * they come in through igloo_portal_atomic() and the page is GFP_ATOMIC.
 * Everyone else (syscall hooks, uprobes, module init) may sleep.
 */
static int __igloo_portal(unsigned long num, unsigned long arg1,
                          unsigned long arg2, gfp_t gfp)
{
    unsigned long ret, page;
    portal_region *region;
    igloo_pr_debug("IGLOO: igloo_portal entry num=%lu arg1=%lx arg2=%lx\n", num, arg1, arg2);
    
    /*
     * Atomic calls leave the queued work for the next sleepable call (every
     * syscall hook entry and return checks), instead of running it from a
     * probe handler.
     */
    if (num != IGLOO_HYPER_PORTAL_INTERRUPT && gfpflags_allow_blocking(gfp)){
        check_portal_interrupt();
    }

    /*
     * __GFP_NOWARN: a failed atomic allocation would otherwise dump a stack
     * from inside a probe handler. The counter and warning below replace it.
     */
    page = __get_free_page(gfp | __GFP_NOWARN);
    region = (portal_region *)page;

    // Debug: log allocation
    igloo_pr_debug("igloo: Allocated portal_region at %p in igloo_portal\n", region);

    // Check if memory allocation failed
    if (!region) {
        long n = atomic_long_inc_return(&portal_dropped);

        pr_err_ratelimited("igloo: portal call %lu dropped: no memory for the region page (%ld dropped so far)\n",
                           num, n);
        return -ENOMEM;
    }
    // Zero only the region_header
    memset(&region->header, 0, sizeof(region_header));

    for (;;) {
        // Make the hypercall to get the next operation from the hypervisor
        ret = igloo_hypercall4(num, arg1, arg2, (unsigned long) region, region->header.op);
        // if no responses -> break
        if (!handle_post_memregion(region)) {
            break;
        }
    }

    igloo_pr_debug("portal call exit: ret=%lu\n", ret);
    igloo_pr_debug("IGLOO: igloo_portal exit ret=%lu\n", ret);

    // Free the allocated memory before returning
    igloo_pr_debug("igloo: Freeing portal_region at %p in igloo_portal\n", region);
    free_page(page);

    return ret;
}

int igloo_portal(unsigned long num, unsigned long arg1, unsigned long arg2)
{
    return __igloo_portal(num, arg1, arg2, GFP_KERNEL);
}

int igloo_portal_atomic(unsigned long num, unsigned long arg1, unsigned long arg2)
{
    return __igloo_portal(num, arg1, arg2, GFP_ATOMIC);
}


int igloo_portal_init(void)
{
    igloo_hypercall2(IGLOO_HYPER_REGISTER_MEM_REGION, (unsigned long) PAGE_SIZE - sizeof(region_header), 0);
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

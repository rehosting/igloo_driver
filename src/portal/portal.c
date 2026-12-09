#include <linux/gfp.h>
#include <linux/mm.h>
#include "portal_internal.h"
#include <linux/wait.h>
#include <linux/sched.h>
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

/* The write op just handled targeted user memory and failed. */
static bool user_write_failed(const portal_region *region)
{
    return region->header.op == HYPER_RESP_WRITE_FAIL &&
           !igloo_is_kernel_addr(region->header.addr);
}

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
    igloo_portal(IGLOO_HYPER_PORTAL_INTERRUPT, (unsigned long) &portal_interrupt, events);
}

int igloo_portal(unsigned long num, unsigned long arg1, unsigned long arg2)
{
    return igloo_portal_fault(num, arg1, arg2, NULL);
}

/*
 * igloo_portal, and if @user_write_fault is not NULL, set it when the call
 * ended with HYPER_OP_WRITE_LAST and a write to user memory in it failed
 * (copy_to_user faulted: a read-only mapping, an unmapped address). Ending
 * with WRITE_LAST is how the host says its user writes were the call's
 * output (it defers them and never looks at their replies), so a trampoline
 * reports the fault to its caller as -EFAULT, as the real fop would.
 */
int igloo_portal_fault(unsigned long num, unsigned long arg1, unsigned long arg2,
                       bool *user_write_fault)
{
    unsigned long ret, page;
    portal_region *region;
    bool write_failed = false;
    int op;
    igloo_pr_debug("IGLOO: igloo_portal entry num=%lu arg1=%lx arg2=%lx\n", num, arg1, arg2);
    
    if (num != IGLOO_HYPER_PORTAL_INTERRUPT){
        check_portal_interrupt();
    }

    page = __get_free_page(GFP_KERNEL);
    region = (portal_region *)page;

    // Debug: log allocation
    igloo_pr_debug("igloo: Allocated portal_region at %p in igloo_portal\n", region);

    // Check if memory allocation failed
    if (!region) {
        pr_err("igloo: Failed to allocate memory for portal region\n");
        return -ENOMEM;
    }
    // Zero only the region_header
    memset(&region->header, 0, sizeof(region_header));

    for (;;) {
        // Make the hypercall to get the next operation from the hypervisor
        ret = igloo_hypercall4(num, arg1, arg2, (unsigned long) region, region->header.op);
        op = region->header.op;
        // if no responses -> break
        if (!handle_post_memregion(region)) {
            if (op == HYPER_OP_WRITE_LAST && user_write_fault)
                *user_write_fault = write_failed || user_write_failed(region);
            break;
        }
        if (op == HYPER_OP_WRITE && user_write_failed(region))
            write_failed = true;
    }

    /* Never leave the bounce buffer claimed by a call that is over. */
    if (portal_bounce && READ_ONCE(portal_bounce->owner) == page)
        smp_store_release(&portal_bounce->owner, 0);

    igloo_pr_debug("portal call exit: ret=%lu\n", ret);
    igloo_pr_debug("IGLOO: igloo_portal exit ret=%lu\n", ret);

    // Free the allocated memory before returning
    igloo_pr_debug("igloo: Freeing portal_region at %p in igloo_portal\n", region);
    free_page(page);

    return ret;
}


int igloo_portal_init(void)
{
    portal_bounce = (struct portal_bounce *)__get_free_pages(GFP_KERNEL,
                                                             get_order(PORTAL_BOUNCE_BYTES));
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

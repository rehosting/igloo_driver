#include <linux/gfp.h>
#include <linux/mm.h>
#include "portal_internal.h"
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include "portal_tramp.h"

#include "portal_tramp_regs.h"

/*
 * A trampoline is a kernel function address the host puts in a function
 * pointer slot (file operations, sysctl handlers, MTD ops, ...). A call to it
 * reaches the host as IGLOO_HYP_TRAMP_HIT(id, struct pt_regs *): the host
 * reads the call's arguments from the pt_regs and leaves its result there.
 */

/*
 * Direct trampolines: a stub in portal_tramp_stubs.S branches to
 * portal_tramp_common, which calls portal_tramp_hit() below with the saved
 * argument registers. portal_tramp_hit builds the pt_regs the host expects
 * (portal_tramp_regs.h) and makes the hypercall. Nothing is registered per
 * trampoline, so handing one out costs no kprobe and needs no CONFIG_KPROBES,
 * and a call runs in its caller's context instead of a probe handler's (so it
 * picks the portal path that context allows).
 *
 * All the C is shared: a trampoline costs PORTAL_TRAMP_STUB_SIZE bytes of
 * text and no unwind entry, patch site or (unless PORTAL_TRAMP_NAMED) symbol.
 *
 * notrace: nothing should ever trace this.
 */
extern char portal_tramp_stubs[];

static void *get_portal_tramp_fn(int id);

__visible portal_tramp_ret_t notrace
portal_tramp_hit(unsigned long token, const unsigned long *regargs,
                 const unsigned long *entry_sp, unsigned long ra);

__visible portal_tramp_ret_t notrace
portal_tramp_hit(unsigned long token, const unsigned long *regargs,
                 const unsigned long *entry_sp, unsigned long ra)
{
    struct pt_regs regs;
    long id = PORTAL_TRAMP_TOKEN_ID(token);
    bool fault = false;

    portal_tramp_fill_regs(&regs, regargs, entry_sp,
                           (unsigned long)get_portal_tramp_fn(id), ra);
    /*
     * The caller's context may not sleep: a timer or network callback, a
     * spinlock holder, or a kffi call the host made from a probe handler's
     * portal call. Those take the atomic path (a reserved region page). No
     * trampoline runs the host's queued work: see check_portal_interrupt().
     */
    igloo_portal_fault(IGLOO_HYP_TRAMP_HIT, id, (unsigned long)&regs,
                       igloo_portal_context_atomic(), &fault);
    if (fault)
        portal_tramp_regs_efault(&regs);
    return portal_tramp_regs_ret(&regs);
}


#include "portal_tramp_gen.h"

// API to get a trampoline function pointer by index
static void *get_portal_tramp_fn(int id)
{
    if (id < 0 || id >= PORTAL_TRAMPOLINE_COUNT)
        return NULL;
    return portal_tramp_stubs + (unsigned long)id * PORTAL_TRAMP_STUB_SIZE;
}

#if !PORTAL_TRAMP_NAMED
/*
 * The stubs have no symbols of their own (see portal_tramp_stub.h);
 * answer kallsyms lookups of the names the C trampolines had.
 */
unsigned long portal_tramp_lookup_name(const char *name)
{
    unsigned int id;

    if (strncmp(name, "portal_tramp_fn_", 16) || kstrtouint(name + 16, 16, &id) ||
        id >= PORTAL_TRAMPOLINE_COUNT)
        return 0;
    return (unsigned long)get_portal_tramp_fn(id);
}
#else
unsigned long portal_tramp_lookup_name(const char *name)
{
    return 0;
}
#endif

static atomic_t tramp_id_counter = ATOMIC_INIT(0);

// Returns trampoline id on success, <0 on error
int portal_tramp_generate(void)
{
    int id = atomic_inc_return(&tramp_id_counter) - 1;

    if (id >= PORTAL_TRAMPOLINE_COUNT) {
        printk(KERN_EMERG "portal_tramp_generate: failed, all %d trampolines in use\n",
               PORTAL_TRAMPOLINE_COUNT);
        return -ENOENT;
    }
    return id;
}


void handle_op_tramp_generate(portal_region *mem_region)
{
    struct portal_tramp_generate *tramp_data;
    int id;

    tramp_data = (struct portal_tramp_generate *)PORTAL_DATA(mem_region);
    id = portal_tramp_generate();

    if (id >= 0) {
        tramp_data->tramp_id = id;
        tramp_data->tramp_addr = (unsigned long)get_portal_tramp_fn(id);
        tramp_data->status = 0;
        mem_region->header.op = HYPER_RESP_READ_OK;
    } else {
        tramp_data->tramp_id = -1;
        tramp_data->tramp_addr = 0;
        tramp_data->status = id;
        mem_region->header.op = HYPER_RESP_READ_FAIL;
    }
    mem_region->header.size = sizeof(struct portal_tramp_generate);
}

int portal_tramp_generate(void);
void *get_portal_tramp_fn(int id);
void handle_op_tramp_generate(portal_region *mem_region);
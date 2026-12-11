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
#ifdef PORTAL_TRAMP_DIRECT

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
    unsigned long stk[PORTAL_TRAMP_STK_WORDS];
    unsigned long args[PORTAL_TRAMP_NARGS];
    long id = PORTAL_TRAMP_TOKEN_ID(token);
    int i;

    for (i = 0; i < PORTAL_TRAMP_NARGS; i++)
        args[i] = i < PORTAL_TRAMP_NREG ? regargs[i] :
                  entry_sp[PORTAL_TRAMP_STKOFF + i - PORTAL_TRAMP_NREG];

    portal_tramp_fill_regs(&regs, stk, args, (unsigned long)get_portal_tramp_fn(id), ra);
    /*
     * The caller's context may not sleep: a timer or network callback, a
     * spinlock holder, or a kffi call the host made from a probe handler's
     * portal call. Those take the atomic path (a reserved region page, no
     * queued host work).
     */
    if (igloo_portal_context_atomic())
        igloo_portal_atomic(IGLOO_HYP_TRAMP_HIT, id, (unsigned long)&regs);
    else
        igloo_portal(IGLOO_HYP_TRAMP_HIT, id, (unsigned long)&regs);
    return portal_tramp_regs_ret(&regs);
}

#else /* !PORTAL_TRAMP_DIRECT */

/*
 * Probed trampolines, for architectures portal_tramp_regs.h does not know: a
 * trampoline is an empty function, and the probe registered on it below is
 * what reaches the host. The asm keeps it a few instructions long (kprobes
 * must not land on a bare return or branch) and different from its
 * neighbours.
 */
#define PORTAL_TRAMP_FN(n) \
    void portal_tramp_fn_##n(void); \
    void portal_tramp_fn_##n(void) { asm volatile("nop\n\tnop\n\tnop\n\tnop" : : "i"(0x##n)); }

#endif /* PORTAL_TRAMP_DIRECT */

#include "portal_tramp_gen.h"

// API to get a trampoline function pointer by index
static void *get_portal_tramp_fn(int id)
{
    if (id < 0 || id >= PORTAL_TRAMPOLINE_COUNT)
        return NULL;
#ifdef PORTAL_TRAMP_DIRECT
    return portal_tramp_stubs + (unsigned long)id * PORTAL_TRAMP_STUB_SIZE;
#else
    return portal_tramp_table[id];
#endif
}

#if defined(PORTAL_TRAMP_DIRECT) && !PORTAL_TRAMP_NAMED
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

/*
 * Direct stubs only take an id from the counter; the fallback below
 * registers an fprobe, ftrace ops or a kprobe on the trampoline, which sleep.
 */
bool portal_tramp_generate_may_sleep(void)
{
#ifdef PORTAL_TRAMP_DIRECT
    return false;
#else
    return true;
#endif
}

#ifdef PORTAL_TRAMP_DIRECT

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

#else /* !PORTAL_TRAMP_DIRECT */

/* We ALWAYS include kprobes as the universal fallback */
#include <linux/kprobes.h>

/*
 * The Python trampoline path consumes the second hypercall argument as a real
 * struct pt_regs *. On riscv64, fprobe/ftrace on modern kernels passes an
 * ftrace_regs object through this callback path, which is not layout-compatible
 * with struct pt_regs and causes null/shifted callback arguments. Use kprobes
 * there until we add a native ftrace_regs payload decoder.
 */
#if defined(CONFIG_RISCV)
    #define USE_KPROBE_TRAMPOLINES
#endif

/* Try to include high-speed tracing mechanisms if the kernel version allows */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 18, 0) && !defined(USE_KPROBE_TRAMPOLINES)
    #define USE_FPROBE
    #include <linux/fprobe.h>
#elif defined(CONFIG_DYNAMIC_FTRACE_WITH_REGS) && !defined(USE_KPROBE_TRAMPOLINES)
    #define USE_FTRACE
    #include <linux/ftrace.h>
#endif

struct portal_tramp_entry {
    int tramp_id;
    int active_type; /* 1 = fprobe, 2 = ftrace, 3 = kprobe */
#ifdef USE_FPROBE
    struct fprobe fp;
#endif
#ifdef USE_FTRACE
    struct ftrace_ops fops;
#endif
    struct kprobe kp;
};

#define MAX_TRAMPOLINES 4096
static struct portal_tramp_entry *tramp_entries[MAX_TRAMPOLINES];

/* =====================================================================
 * 1. Fprobe Handler (6.13+)
 * ===================================================================== */
#ifdef USE_FPROBE
static int notrace portal_tramp_fprobe_handler(struct fprobe *fp, unsigned long entry_ip,
                                               unsigned long ret_ip, struct pt_regs *regs,
                                               void *entry_data)
{
    struct portal_tramp_entry *entry = container_of(fp, struct portal_tramp_entry, fp);
    if (regs) {
        igloo_portal_atomic(IGLOO_HYP_TRAMP_HIT, entry->tramp_id, (unsigned long)regs);
    }
    return 0;
}
#endif

/* =====================================================================
 * 2. Raw Ftrace Handler
 * ===================================================================== */
#ifdef USE_FTRACE
static void notrace portal_tramp_ftrace_handler(unsigned long ip, unsigned long parent_ip,
                                                struct ftrace_ops *op, struct pt_regs *regs)
{
    struct portal_tramp_entry *entry = container_of(op, struct portal_tramp_entry, fops);
    if (regs) {
        igloo_portal_atomic(IGLOO_HYP_TRAMP_HIT, entry->tramp_id, (unsigned long)regs);
    }
}
#endif

/* =====================================================================
 * 3. Kprobe Handler (Universal Fallback)
 * ===================================================================== */
static int portal_tramp_kprobe_handler(struct kprobe *p, struct pt_regs *regs)
{
    struct portal_tramp_entry *entry = container_of(p, struct portal_tramp_entry, kp);
    igloo_portal_atomic(IGLOO_HYP_TRAMP_HIT, entry->tramp_id, (unsigned long)regs);
    return 0;
}

// Returns trampoline id on success, <0 on error
int portal_tramp_generate(void)
{
    int id, ret;
    struct portal_tramp_entry *entry;
    unsigned long tramp_addr;

    id = atomic_inc_return(&tramp_id_counter) - 1;
    tramp_addr = (unsigned long)get_portal_tramp_fn(id);

    if (!tramp_addr || id >= MAX_TRAMPOLINES) {
        printk(KERN_EMERG "portal_tramp_generate: failed, id=%d addr=%p\n", id, (void *)tramp_addr);
        return -ENOENT;
    }

    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        return -ENOMEM;
    }
    
    entry->tramp_id = id;

#ifdef USE_FPROBE
    // Cast to void* suppresses signature warnings on 6.12+ where pt_regs became ftrace_regs
    entry->fp.entry_handler = (void *)portal_tramp_fprobe_handler; 
    ret = register_fprobe_ips(&entry->fp, &tramp_addr, 1);
    if (ret == 0) {
        entry->active_type = 1;
        goto success;
    }
    // If we reach here, fprobe returned an error (like -95 EOPNOTSUPP). Fall back automatically.
#elif defined(USE_FTRACE)
    entry->fops.func = portal_tramp_ftrace_handler;
    entry->fops.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_DYNAMIC;
    ret = ftrace_set_filter_ip(&entry->fops, tramp_addr, 0, 0);
    if (ret == 0) {
        ret = register_ftrace_function(&entry->fops);
        if (ret == 0) {
            entry->active_type = 2;
            goto success;
        }
    }
#endif

    // Universal Fallback: Use standard kprobes
    entry->kp.addr = (kprobe_opcode_t *)tramp_addr;
    entry->kp.pre_handler = portal_tramp_kprobe_handler;
    ret = register_kprobe(&entry->kp);
    if (ret == 0) {
        entry->active_type = 3;
        goto success;
    }

    pr_err("portal_tramp: Failed to register ALL tracing mechanisms for tramp %d (err %d)\n", id, ret);
    kfree(entry);
    return -EFAULT;

success:
    tramp_entries[id] = entry;
    return id;
}

#endif /* PORTAL_TRAMP_DIRECT */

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
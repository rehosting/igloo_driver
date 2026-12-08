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
 * Direct trampolines: each one is a real function that builds that pt_regs
 * itself (portal_tramp_regs.h) and makes the hypercall. Nothing is registered
 * per trampoline, so handing one out costs no kprobe and needs no
 * CONFIG_KPROBES, and a call runs in its caller's context instead of a probe
 * handler's.
 *
 * notrace: nothing should ever trace these, and 8192 ftrace call sites would
 * only add to module load. noinline: the pt_regs frame lives here once, not
 * in every trampoline.
 */
#define PORTAL_TRAMP_PARAMS \
    unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3, \
    unsigned long a4, unsigned long a5, unsigned long a6, unsigned long a7

static void *get_portal_tramp_fn(int id);

static noinline notrace portal_tramp_ret_t
portal_tramp_hit(int id, PORTAL_TRAMP_PARAMS)
{
    struct pt_regs regs;
    unsigned long stk[PORTAL_TRAMP_STK_WORDS];
    const unsigned long args[PORTAL_TRAMP_NARGS] = { a0, a1, a2, a3, a4, a5, a6, a7 };

    portal_tramp_fill_regs(&regs, stk, args, (unsigned long)get_portal_tramp_fn(id));
    igloo_portal(IGLOO_HYP_TRAMP_HIT, id, (unsigned long)&regs);
    return portal_tramp_regs_ret(&regs);
}

/*
 * Callers reach a trampoline through whatever pointer type the slot has --
 * file_operations, sysctl proc_handler, MTD ops, kffi -- mostly with fewer
 * than eight parameters. Calling an eight-parameter function through a
 * narrower pointer is undefined in C, and is safe here only because:
 *
 *   - every ABI involved is caller-cleans, so the callee never pops or
 *     resizes the caller's argument area; and
 *   - a trampoline only reads its incoming stack-argument slots (x86_64 a6,
 *     a7; arm a4-a7; mips o32 a4-a7), never writes them. When the caller
 *     passed fewer arguments those slots are the caller's own frame (its
 *     locals, its saved return address, o32's home area), which a read
 *     leaves intact.
 *
 * GCC may legally reuse incoming argument slots as spill space, which would
 * break the second point. The bodies stay a single call with the arguments
 * passed straight through so that it has no reason to; check the
 * disassembly of portal_tramp_fn_* for stores into the caller's frame when
 * changing them or the compiler flags.
 */
#define PORTAL_TRAMP_FN(n) \
    portal_tramp_ret_t notrace portal_tramp_fn_##n(PORTAL_TRAMP_PARAMS); \
    portal_tramp_ret_t notrace portal_tramp_fn_##n(PORTAL_TRAMP_PARAMS) \
    { return portal_tramp_hit(0x##n, a0, a1, a2, a3, a4, a5, a6, a7); }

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
    return portal_tramp_table[id];
}

static atomic_t tramp_id_counter = ATOMIC_INIT(0);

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
        igloo_portal(IGLOO_HYP_TRAMP_HIT, entry->tramp_id, (unsigned long)regs);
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
        igloo_portal(IGLOO_HYP_TRAMP_HIT, entry->tramp_id, (unsigned long)regs);
    }
}
#endif

/* =====================================================================
 * 3. Kprobe Handler (Universal Fallback)
 * ===================================================================== */
static int portal_tramp_kprobe_handler(struct kprobe *p, struct pt_regs *regs)
{
    struct portal_tramp_entry *entry = container_of(p, struct portal_tramp_entry, kp);
    igloo_portal(IGLOO_HYP_TRAMP_HIT, entry->tramp_id, (unsigned long)regs);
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
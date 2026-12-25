#ifndef __PORTAL_INTERNAL_H__
#define __PORTAL_INTERNAL_H__

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/hashtable.h> 
#include <linux/net.h>
#include <linux/inet.h>
#include <net/inet_sock.h>
#include <linux/binfmts.h>
#include <linux/ptrace.h>
#include <linux/syscalls.h>
#include <trace/syscall.h>
#include <asm/syscall.h>
#include <linux/printk.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/mm.h>     /* mmput */
#include <linux/sched/task.h>   /* task_lock */
#endif
#include "portal_abi.h"
#include "igloo_hypercall.h"
#include "igloo.h"
#include "syscalls_hc.h"
#include "igloo_debug.h"
#include "igloo_hypercall_consts.h"
#include "portal.h"
#include "portal_types.h"
#include "portal_op_list.h"

bool igloo_is_kernel_addr(unsigned long addr);
void portal_read_ptr_array(portal_region *mem_region, bool user_only);

// Always print debug messages with highest priority
#define igloo_pr_debug(fmt, ...) igloo_debug_portal(fmt, ##__VA_ARGS__)

// Need to define a way to access data since it's now part of the raw buffer
#define PORTAL_DATA_OFFSET (sizeof(region_header))
#define PORTAL_DATA(region) (&((region)->raw[PORTAL_DATA_OFFSET]))

#define CHUNK_SIZE (PAGE_SIZE - sizeof(region_header))

extern struct portal_bounce *portal_bounce;

// Define handler function type
typedef void (*portal_op_handler)(portal_region *mem_region);

/*
 * Refuse (the rest of) an op because the call came from a probe handler:
 * HYPER_RESP_WOULDBLOCK to a host that understands it, READ_FAIL otherwise.
 * Only for use while igloo_portal_context_atomic().
 */
void portal_op_would_block(portal_region *mem_region, int op);

/*
 * Whether current already holds its own mmap lock for writing, as in a model's
 * mmap(). Taking it again, for a page fault too, would hang the task forever.
 * 4.10 on MIPS doesn't record the owner. There only a model's read() during
 * the driver's own mmap() is known, because that runs with page faults off.
 */
static inline bool portal_mmap_lock_is_ours(void)
{
    struct mm_struct *mm = current->mm;

    if (!mm)
        return false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    // The low bits are flags: 1 means readers, and then the task is a guess
    return (atomic_long_read(&mm->mmap_lock.owner) & ~6UL) == (unsigned long)current;
#elif defined(CONFIG_RWSEM_SPIN_ON_OWNER)
    return READ_ONCE(mm->mmap_sem.owner) == current;
#else
    return false;
#endif
}

/*
 * The mm of @task, to read its fields (not its memory), without taking a
 * reference, which an atomic caller could end up dropping last (mmput()
 * sleeps). NULL for kernel threads and tasks past exit_mm().
 *  - current: read directly. Only current replaces or clears its own mm
 *    (exec, exit), and it drops the old one after clearing the pointer, so
 *    a non-NULL value stays live while we run on its behalf.
 *  - another task: under its task_lock, which exec and exit_mm() hold while
 *    they change task->mm. An atomic caller only tries the lock, and not at
 *    all from interrupt context; then this returns -EWOULDBLOCK.
 * Returns 0 with *locked set when the caller must portal_task_mm_unlock().
 */
int portal_task_mm_peek(struct task_struct *task, struct mm_struct **mm, bool *locked);
static inline void portal_task_mm_unlock(struct task_struct *task, bool locked)
{
    if (locked)
        task_unlock(task);
}

/* Looks up what the OSI ops need that isn't exported (portal_osi.c). */
void portal_osi_init(void);

/* Is this open file a procfs file Penguin models? (portal_procfs.c, 5.17+) */
bool portal_procfs_is_modelled(struct file *file);

// Generate handler prototypes
#define X(lower, upper) void handle_op_##lower(portal_region *mem_region);
PORTAL_OP_LIST
#undef X

/*
 * Refusals and errors for the pseudofile ops (sysfs today; procfs, devfs and
 * sysctl follow the same contract). The values, and what Penguin does with
 * each, are in portal_abi.h; the numbers are this guest's own, and Penguin
 * reads them from the ISF.
 */
static inline void portal_reply_errno(portal_region *mem_region, int err)
{
    if (err > 0)
        err = -err;
    if (err >= 0 || err < -PORTAL_MAX_ERRNO) {
        printk(KERN_INFO "igloo: portal error %d sent to the host as EIO\n", err);
        err = -PORTAL_EIO;
    }
    mem_region->header.size = (uint64_t)(int64_t)err;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

/*
 * Version handshake for the errno contract above. A host that decodes errnos
 * sets host_abi = PORTAL_PSEUDOFILE_ABI (portal_abi.h) in each pseudofile
 * request (Penguin finds the field and the value through the driver's DWARF).
 * A host that predates the contract does not know the field and leaves it 0;
 * it would read -errno as a huge positive id, cache it as a dir id and send it
 * back as a parent. For such a host every failure goes out as
 * HYPER_RESP_WRITE_FAIL, which it has always treated as "failed", and the
 * kernel log says once, loudly, that the pair is mismatched. The refusals
 * themselves still happen: they keep the kernel safe whatever the host is.
 */
static inline void portal_reply_pseudofile_error(portal_region *mem_region, int err,
                                                 int host_abi)
{
    if (host_abi >= PORTAL_PSEUDOFILE_ABI) {
        portal_reply_errno(mem_region, err);
        return;
    }
    mem_region->header.size = 0;
    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
}

/* Call once per request: logs the mismatch the first time (per op family). */
#define portal_check_host_abi(host_abi, family)                                  \
    do {                                                                         \
        static bool __portal_abi_warned;                                         \
        if ((host_abi) < PORTAL_PSEUDOFILE_ABI && !__portal_abi_warned) {        \
            __portal_abi_warned = true;                                          \
            pr_err("igloo: %s: the host did not declare pseudofile ABI %d "      \
                   "(host_abi=%d). Penguin is older than this igloo driver: "    \
                   "refusals are reported as plain failures and nothing is "     \
                   "deferred. Use the Penguin release that pins this driver.\n",\
                   family, PORTAL_PSEUDOFILE_ABI, (int)(host_abi));             \
        }                                                                        \
    } while (0)

/*
 * Portal interrupts (portal.c). The host writes portal_interrupt (non-zero:
 * open a window at the next syscall); the guest raises event bits
 * (enum portal_event_bit, portal_abi.h) in a word of its own and hands them
 * to the host as the second argument of IGLOO_HYPER_PORTAL_INTERRUPT.
 */
void portal_raise_event(enum portal_event_bit bit);

#endif /* __PORTAL_INTERNAL_H__ */
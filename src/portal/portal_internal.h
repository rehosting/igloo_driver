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
#include "igloo_hypercall.h"
#include "igloo.h"
#include "syscalls_hc.h"
#include "igloo_debug.h"
#include "igloo_hypercall_consts.h"
#include "portal.h"
#include "portal_types.h"
#include "portal_op_list.h"

bool igloo_is_kernel_addr(unsigned long addr);

// Always print debug messages with highest priority
#define igloo_pr_debug(fmt, ...) igloo_debug_portal(fmt, ##__VA_ARGS__)

// Need to define a way to access data since it's now part of the raw buffer
#define PORTAL_DATA_OFFSET (sizeof(region_header))
#define PORTAL_DATA(region) (&((region)->raw[PORTAL_DATA_OFFSET]))

#define CHUNK_SIZE (PAGE_SIZE - sizeof(region_header))

// Define handler function type
typedef void (*portal_op_handler)(portal_region *mem_region);

// Helper function to get task based on pid from mem_region
struct task_struct *get_target_task_by_id(portal_region *mem_region);

// Safely acquire the target task's mm for remote memory access. Looks up the
// task and pins its mm with get_task_mm() under rcu, so the returned mm stays
// live until mmput(). Returns NULL for no task / kernel thread / exiting task.
// When non-NULL and is_current is provided, *is_current reflects task==current.
struct mm_struct *get_target_task_mm(portal_region *mem_region, bool *is_current);

// Generate handler prototypes
#define X(lower, upper) void handle_op_##lower(portal_region *mem_region);
PORTAL_OP_LIST
#undef X

/*
 * Refusals and errors for the pseudofile ops (sysfs today; procfs, devfs and
 * sysctl follow the same contract). The reply is HYPER_RESP_READ_NUM with
 * header.size = (u64)(s64)-errno: success ids are positive ints, and Penguin
 * reads a value in the top 4095 of the u64 range (IS_ERR_VALUE) as -errno, the
 * same encoding handle_op_exec() uses.
 *
 * errno numbers above 34 differ between architectures (EOPNOTSUPP is 95 on
 * x86/arm and 122 on MIPS), so the wire carries asm-generic numbers: the
 * errno-base range (1..34) is the same everywhere and passes through,
 * EOPNOTSUPP and ENAMETOOLONG are translated, and anything else above 34
 * becomes EIO (the real value is printed). Meanings Penguin acts on:
 *   EOPNOTSUPP  refused by design (warn, skip)
 *   ENOTDIR     an existing file used as a dir (warn, skip)
 *   EEXIST      collides with a kernel object the portal must not replace
 *   EAGAIN      the parent does not exist yet; retry later
 */
#define PORTAL_WIRE_ENAMETOOLONG 36
#define PORTAL_WIRE_EOPNOTSUPP   95
#define PORTAL_WIRE_ERRNO_BASE_MAX 34

static inline void portal_reply_errno(portal_region *mem_region, int err)
{
    long wire;

    if (err > 0)
        err = -err;
    if (err == -EOPNOTSUPP) {
        wire = -PORTAL_WIRE_EOPNOTSUPP;
    } else if (err == -ENAMETOOLONG) {
        wire = -PORTAL_WIRE_ENAMETOOLONG;
    } else if (err < 0 && err >= -PORTAL_WIRE_ERRNO_BASE_MAX) {
        wire = err;
    } else {
        printk(KERN_INFO "igloo: portal error %d sent to the host as EIO\n", err);
        wire = -EIO;
    }
    mem_region->header.size = (uint64_t)(int64_t)wire;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

/*
 * Version handshake for the errno contract above. A host that decodes errnos
 * sets host_abi = PORTAL_PSEUDOFILE_ABI in each pseudofile request (Penguin
 * finds the field through the driver's DWARF). A host that predates the
 * contract does not know the field and leaves it 0; it would read -errno as a
 * huge positive id, cache it as a dir id and send it back as a parent. For
 * such a host every failure goes out as HYPER_RESP_WRITE_FAIL, which it has
 * always treated as "failed", and the kernel log says once, loudly, that the
 * pair is mismatched. The refusals themselves still happen: they keep the
 * kernel safe whatever the host is.
 */
#define PORTAL_PSEUDOFILE_ABI 1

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
 * Bits in the portal interrupt word (portal.c). The host sets
 * PORTAL_INTERRUPT_PENDING when it has queued work; the kernel ORs in event
 * bits so the host can react to things it can't see itself. Any non-zero
 * value makes the next syscall take a portal interrupt window.
 */
#define PORTAL_INTERRUPT_PENDING 0x1ULL
#define PORTAL_INTERRUPT_NETDEV  0x2ULL  /* a netdev was registered/renamed in init_net */
void portal_raise_interrupt(uint64_t bits);

#endif /* __PORTAL_INTERNAL_H__ */
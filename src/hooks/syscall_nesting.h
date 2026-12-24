#ifndef _SYSCALL_NESTING_H
#define _SYSCALL_NESTING_H

#include <linux/types.h>
#include <linux/hashtable.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/version.h>

/*
 * A hook is about the syscalls a program makes. Before 4.17 the kernel carries
 * out some of them by calling the function of another: access() is a call to
 * sys_faccessat(), a 32-bit program's wait4() one to the 64-bit sys_wait4().
 * Our hooks are in those functions, so they run for both calls. Only the outer
 * one is the program's; hooks don't see the inner one. Newer kernels don't
 * call these functions themselves.
 *
 * The outer call of a task is recorded on entry and forgotten on return. A call
 * is inside it if its argument array is further down the task's kernel stack.
 *
 * This needs a recorded call to return through its wrapper, or never to return
 * to the program. If one goes back to the program another way, its record stays,
 * and hooks miss the program's next calls until one sits as high on the stack.
 * Such calls must not be recorded: see syscall_not_recorded().
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)

/*
 * One per task_struct address. Only the task itself uses its entry, and it is
 * never freed: a task that exits does not return from its exit(), so the next
 * task at that address takes the entry over (it has another pid). There are
 * never more entries than there were places for a task_struct.
 */
struct syscall_task {
    struct hlist_node node;
    struct task_struct *task;
    u64 start_time;
    unsigned long outer;    /* argument array of the outer call, or 0 */
    pid_t pid;
};

static DEFINE_HASHTABLE(syscall_tasks, 8);
static DEFINE_SPINLOCK(syscall_tasks_lock);

/*
 * Calls that are not recorded, so hooks see a call made inside them too.
 *
 * Because the inner call says what the program asked for: socketcall() and
 * ipc() get the operation as a number and its arguments in memory. 32_* are
 * MIPS's entries for 32-bit programs, e.g. 32_pread for pread64(): the inner
 * call has the usual name and arguments.
 *
 * Because it may not return through its wrapper: MIPS's
 * sysmips(MIPS_ATOMIC_SET) jumps to syscall_exit. It makes no inner call. No
 * other hooked call in 4.10 does this on arm, arm64, mips or x86. MIPS's
 * sigreturn calls do, but have no hooks.
 */
static inline bool syscall_not_recorded(const char *name)
{
    return name && (!strcmp(name, "socketcall") || !strcmp(name, "ipc") ||
                    !strncmp(name, "32_", 3) || !strcmp(name, "sysmips"));
}

static inline struct syscall_task *syscall_task_find(void)
{
    struct syscall_task *t;

    /* No rcu_read_lock(): entries are never removed. */
    hash_for_each_possible_rcu(syscall_tasks, t, node, (unsigned long)current) {
        if (t->task == current)
            return t;
    }
    return NULL;
}

static inline bool syscall_task_is_current(const struct syscall_task *t)
{
    return t->pid == current->pid && t->start_time == current->start_time;
}

/* True if the kernel makes this call, not the program. Otherwise records it as
 * the task's outer call, unless not_recorded. May sleep. */
static bool syscall_nesting_enter(const unsigned long args[], bool not_recorded)
{
    struct syscall_task *t;

    /* A dying thread wakes the waiters on its tid with sys_futex(). */
    if (current->flags & PF_EXITING)
        return true;

    t = syscall_task_find();
    if (t && syscall_task_is_current(t) && (unsigned long)args < t->outer)
        return true;

    if (!t) {
        if (not_recorded)
            return false;
        t = kzalloc(sizeof(*t), GFP_KERNEL);
        if (!t)
            return false;   /* hooks see an inner call too, as without this */
        t->task = current;
        spin_lock(&syscall_tasks_lock);
        hash_add_rcu(syscall_tasks, &t->node, (unsigned long)current);
        spin_unlock(&syscall_tasks_lock);
    }
    t->pid = current->pid;
    t->start_time = current->start_time;
    t->outer = not_recorded ? 0 : (unsigned long)args;
    return false;
}

/* The same question on return. For the outer call, *outer is its record, to be
 * passed to syscall_nesting_leave() once its hooks have run. */
static bool syscall_nesting_return(const unsigned long args[], struct syscall_task **outer)
{
    struct syscall_task *t;

    *outer = NULL;
    if (current->flags & PF_EXITING)
        return true;
    t = syscall_task_find();
    if (!t || !syscall_task_is_current(t))
        return false;
    if ((unsigned long)args < t->outer)
        return true;
    *outer = t;
    return false;
}

static inline void syscall_nesting_leave(struct syscall_task *outer)
{
    if (outer)
        outer->outer = 0;
}

#else

struct syscall_task;

static inline bool syscall_not_recorded(const char *name)
{
    return false;
}

static inline bool syscall_nesting_enter(const unsigned long args[], bool not_recorded)
{
    return false;
}

static inline bool syscall_nesting_return(const unsigned long args[], struct syscall_task **outer)
{
    *outer = NULL;
    return false;
}

static inline void syscall_nesting_leave(struct syscall_task *outer)
{
}

#endif

#endif /* _SYSCALL_NESTING_H */

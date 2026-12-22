#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include "igloo_hypercall.h"
#include "igloo.h"
#include "signal_hc.h"
#include "portal/portal.h"
#include "portal/igloo_ring.h"
#include "portal/portal_internal.h"
#include "args.h"
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#include <linux/kallsyms.h>
#include <linux/sched/signal.h>
#include <linux/uprobes.h>
#endif

/* Global hash table for signal hooks */
static struct hlist_head signal_hook_table[64];
static struct hlist_head any_signal_hooks;
static DEFINE_SPINLOCK(signal_hook_lock);
static atomic_t global_signal_hook_count = ATOMIC_INIT(0);

struct signal_probe_data {
    struct task_struct *task;
};

static struct kretprobe signal_rp;

static void do_signal_hyp(struct signal_event *event) {
    /* kretprobe handler on dequeue_signal(): siglock held, irqs off */
    igloo_portal_atomic(IGLOO_HYP_SIGNAL_DELIVER, (unsigned long)event, 0);
}

static bool hook_matches_signal(struct kernel_signal_hook *hook, int sig, struct task_struct *t) {
    if (hook->hook.sig != 0 && hook->hook.sig != sig)
        return false;
    
    /* The same (global) pid the event reports. */
    if (hook->hook.pid_filter_enabled && hook->hook.filter_pid != t->tgid)
        return false;
    
    if (hook->hook.comm_filter_enabled && strcmp(hook->hook.comm_filter, t->comm) != 0)
        return false;
    
    return true;
}

static int handler_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct signal_probe_data *data = (struct signal_probe_data *)ri->data;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
    data->task = current;
#else
    data->task = (struct task_struct *)regs_get_argument(regs, 0);
    if (!data->task)
        data->task = current;
#endif

    return 0;
}

/*
 * Tell the host about signal sig, which task t is about to take, if a hook
 * wants it. Returns true if the host asked to drop it. Called with t's siglock
 * held and irqs off.
 */
static bool report_signal(int sig, struct task_struct *t) {
    struct kernel_signal_hook *hook;
    struct signal_event event;
    bool drop = false;
    bool needs_hyp = false;

    rcu_read_lock();
    
    /* Check specific signal hooks */
    hash_for_each_possible_rcu(signal_hook_table, hook, hlist, sig) {
        if (hook->hook.enabled && hook_matches_signal(hook, sig, t)) {
            needs_hyp = true;
            break;
        }
    }

    /* Check "any" (*) signal hooks */
    if (!needs_hyp) {
        hlist_for_each_entry_rcu(hook, &any_signal_hooks, hlist) {
            if (hook->hook.enabled && hook_matches_signal(hook, sig, t)) {
                needs_hyp = true;
                break;
            }
        }
    }

    if (needs_hyp) {
        memset(&event, 0, sizeof(event));
        event.sig = sig;
        event.hook = &hook->hook;
        event.task = t;
        event.regs = task_pt_regs(t);
        if (event.regs) {
            event.pc = instruction_pointer(event.regs);
        }
        /* Global tgid, as on the ring path (SIGNAL records). */
        event.pid = t->tgid;
        strncpy(event.comm, t->comm, TASK_COMM_LEN);
        event.drop = false;

        if (!igloo_ring_signal(&event))
            do_signal_hyp(&event);

        drop = event.drop;
    }
    rcu_read_unlock();

    return drop;
}

static int handler_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
    int sig;
    struct signal_probe_data *data = (struct signal_probe_data *)ri->data;

    if (atomic_read(&global_signal_hook_count) == 0)
        return 0;

    sig = (int)igloo_regs_get_return_value(regs);
    if (sig <= 0)
        return 0;

    if (report_signal(sig, data->task ? data->task : current))
        igloo_regs_set_return_value(regs, 0);

    return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
/*
 * Since 5.0, get_signal() takes the signals a thread's own fault raised (a bad
 * access, an illegal instruction) with dequeue_synchronous_signal(), before it
 * calls dequeue_signal(). That function is inlined, so it can't be probed.
 * Report these signals on entry to get_signal() instead, by looking at the
 * queue it is about to take them from. Only the thread itself takes signals
 * off this queue, so what is seen here is what get_signal() finds.
 *
 * Each queue entry is marked once reported: get_signal() may return with some
 * still queued (the first one has a handler), and is then called again.
 */
#define IGLOO_SYNC_MASK \
    (sigmask(SIGSEGV) | sigmask(SIGBUS) | sigmask(SIGILL) | \
     sigmask(SIGTRAP) | sigmask(SIGFPE) | sigmask(SIGSYS))
#define IGLOO_SIGQUEUE_REPORTED 0x40000000      /* sigqueue.flags */

static void (*flush_sigqueue_fn)(struct sigpending *queue);

/* The test dequeue_synchronous_signal() makes. */
static bool is_sync_signal(const struct sigqueue *q) {
    return q->info.si_code > SI_USER && (sigmask(q->info.si_signo) & IGLOO_SYNC_MASK);
}

/* get_signal() will return, or not get as far as taking a signal. */
static bool no_signal_taken(void) {
    if (!test_thread_flag(TIF_SIGPENDING))
        return true;
#ifdef CONFIG_UPROBES
    /* Stepping over a uprobe: uprobe_deny_signal() puts signals off. */
    if (current->utask && current->utask->active_uprobe)
        return true;
#endif
    if (current->signal->flags & SIGNAL_GROUP_EXIT)
        return true;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    if (current->signal->group_exec_task)
        return true;
#endif
    return false;
}

/* get_signal() does nothing with this signal and takes the next one. */
static bool signal_is_ignored(int sig) {
    __sighandler_t h = current->sighand->action[sig - 1].sa.sa_handler;

    return h == SIG_IGN ||
           (h == SIG_DFL && (current->signal->flags & SIGNAL_UNKILLABLE));
}

static void drop_queued_signal(struct sigqueue *q) {
    struct sigpending *pending = &current->pending;
    struct sigpending dropped;
    struct sigqueue *other;
    int sig = q->info.si_signo;

    init_sigpending(&dropped);
    list_move(&q->list, &dropped.list);
    flush_sigqueue_fn(&dropped);

    list_for_each_entry(other, &pending->list, list) {
        if (other->info.si_signo == sig)
            return;
    }
    sigdelset(&pending->signal, sig);
    recalc_sigpending();
}

static int get_signal_pre(struct kprobe *p, struct pt_regs *regs) {
    struct sigpending *pending = &current->pending;
    struct sigqueue *q, *next;
    unsigned long flags;

    if (atomic_read(&global_signal_hook_count) == 0)
        return 0;

    spin_lock_irqsave(&current->sighand->siglock, flags);
    if (no_signal_taken() ||
        !(pending->signal.sig[0] & ~current->blocked.sig[0] & IGLOO_SYNC_MASK))
        goto out;

    list_for_each_entry_safe(q, next, &pending->list, list) {
        if (!is_sync_signal(q))
            continue;
        if (!(q->flags & IGLOO_SIGQUEUE_REPORTED)) {
            q->flags |= IGLOO_SIGQUEUE_REPORTED;
            if (report_signal(q->info.si_signo, current)) {
                drop_queued_signal(q);
                continue;
            }
        }
        if (!signal_is_ignored(q->info.si_signo))
            break;
    }
out:
    spin_unlock_irqrestore(&current->sighand->siglock, flags);
    return 0;
}

static struct kprobe get_signal_kp = {
    .symbol_name = "get_signal",
    .pre_handler = get_signal_pre,
};

static void sync_signal_init(void) {
    int ret;

    flush_sigqueue_fn = (void *)kallsyms_lookup_name("flush_sigqueue");
    if (!flush_sigqueue_fn) {
        printk(KERN_ERR "IGLOO: flush_sigqueue not found: fault signals are not reported\n");
        return;
    }
    ret = register_kprobe(&get_signal_kp);
    if (ret < 0)
        printk(KERN_ERR "IGLOO: Failed to register kprobe on get_signal: %d\n", ret);
}
#else
static void sync_signal_init(void) { }
#endif

int signal_hc_init(void) {
    int ret;
    hash_init(signal_hook_table);
    INIT_HLIST_HEAD(&any_signal_hooks);

    memset(&signal_rp, 0, sizeof(signal_rp));
    signal_rp.kp.symbol_name = "dequeue_signal";
    signal_rp.entry_handler = handler_entry;
    signal_rp.handler = handler_ret;
    signal_rp.data_size = sizeof(struct signal_probe_data);
    signal_rp.maxactive = 64;

    ret = register_kretprobe(&signal_rp);
    if (ret < 0)
        printk(KERN_ERR "IGLOO: Failed to register kretprobe on dequeue_signal: %d\n", ret);
    else
        printk(KERN_INFO "IGLOO: Registered signal kretprobe on dequeue_signal\n");

    sync_signal_init();

    return 0;
}

void handle_op_register_signal_hook(portal_region *mem_region) {
    struct signal_hook *h = (struct signal_hook *)PORTAL_DATA(mem_region);
    struct kernel_signal_hook *kh;

    kh = kzalloc(sizeof(*kh), GFP_KERNEL);
    if (!kh) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    memcpy(&kh->hook, h, sizeof(*h));
    kh->in_use = true;

    spin_lock(&signal_hook_lock);
    if (kh->hook.sig == 0) {
        hlist_add_head_rcu(&kh->hlist, &any_signal_hooks);
    } else {
        hash_add_rcu(signal_hook_table, &kh->hlist, kh->hook.sig);
    }
    atomic_inc(&global_signal_hook_count);
    spin_unlock(&signal_hook_lock);

    mem_region->header.addr = (unsigned long)kh;
    mem_region->header.op = HYPER_RESP_WRITE_OK;
}

void handle_op_unregister_signal_hook(portal_region *mem_region) {
    struct kernel_signal_hook *kh = (struct kernel_signal_hook *)mem_region->header.addr;

    if (!kh || !kh->in_use) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    spin_lock(&signal_hook_lock);
    hash_del_rcu(&kh->hlist);
    atomic_dec(&global_signal_hook_count);
    kh->in_use = false;
    spin_unlock(&signal_hook_lock);

    kfree_rcu(kh, rcu);
    mem_region->header.op = HYPER_RESP_WRITE_OK;
}

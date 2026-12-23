#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/ftrace.h>
#include <asm/ftrace.h>
#include "igloo_hypercall.h" // Content is now included directly below
#include "igloo.h"
#include <linux/binfmts.h>
#include <linux/ptrace.h>
#include <linux/syscalls.h>
#include <linux/compat.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/clock.h>
#endif
#include <trace/syscall.h>
#include <asm/syscall.h>
#include "syscalls_hc.h"
#include "compat_syscalls.h"
#include "portal/igloo_ring.h"
#include "args.h"
#include "portal/portal.h"
#include "portal/scope.h"
#include "igloo_hypercall_consts.h"
#include <linux/kallsyms.h>
#include <linux/list.h>
#include <linux/workqueue.h>

/* [ADD] Global counter to allow early exit if no hooks exist */
atomic_t global_syscall_hook_count = ATOMIC_INIT(0);
atomic_t global_syscall_enter_hook_count = ATOMIC_INIT(0);
atomic_t global_syscall_return_hook_count = ATOMIC_INIT(0);
/* Hooks that have at least one string filter (see prefetch_user_strings()) */
atomic_t global_syscall_str_filter_hook_count = ATOMIC_INIT(0);

/* Global hash tables for organizing hooks */
struct hlist_head syscall_hook_table[1024];                /* Main table indexed by hook pointer */
struct hlist_head syscall_name_table[1024];                /* Table indexed by syscall name hash */
struct hlist_head syscall_all_hooks;                       /* Special list for "match all syscalls" hooks */
DEFINE_SPINLOCK(syscall_hook_lock);

/* Export symbols for use by other modules */
EXPORT_SYMBOL(syscall_hook_table);
EXPORT_SYMBOL(syscall_name_table);
EXPORT_SYMBOL(syscall_all_hooks);
EXPORT_SYMBOL(syscall_hook_lock);

// syscall_name_hash is now defined in syscalls_hc.h

// Define IGLOO_DEBUG=1 during compilation to enable debug prints
#ifdef IGLOO_DEBUG
#define DBG_PRINTK(fmt, ...) printk(KERN_EMERG "IGLOO_DBG: " fmt, ##__VA_ARGS__)
#else
#define DBG_PRINTK(fmt, ...) do {} while (0)
#endif

// Replace mutex with spinlock which is safe for atomic contexts
DEFINE_SPINLOCK(syscall_hc_lock); // Keep commented out unless hypercall needs external locking

struct syscall_name_cache_entry {
    const char *raw_name;
    const char *normalized_name;
    u32 normalized_hash;
    u16 normalized_len;
    bool is_sendto;
    bool wide_known;            /* wide_args is set */
    u8 wide_args;               /* see struct syscall_name_info */
    const struct compat_syscall *compat;
    struct hlist_node hlist;
};

struct syscall_name_info {
    const char *normalized_name;
    u32 normalized_hash;
    u16 normalized_len;
    bool is_sendto;
    u8 wide_args;               /* 32-bit kernels: bit i set if argument i
                                 * is 8 bytes (igloo_syscall_arg_value64()) */
    const struct compat_syscall *compat;    /* the kernel's name and arguments
                                 * differ; the fields above are the usual ones */
};

#define SYSCALL_NAME_PTR_CACHE_BITS 8
#define SYSCALL_NAME_PTR_CACHE_MAX 1024

static DEFINE_HASHTABLE(syscall_name_ptr_cache, SYSCALL_NAME_PTR_CACHE_BITS);
static DEFINE_SPINLOCK(syscall_name_ptr_cache_lock);
static atomic_t syscall_name_ptr_cache_count = ATOMIC_INIT(0);

/*
 * Which arguments of a syscall are 8 bytes on a 32-bit kernel. The kernel does
 * not say, but it passes the entry hook a setter that writes each argument at
 * its own size: let it write zeros over scratch, and see how much it wrote.
 */
#if BITS_PER_LONG == 32
static noinline u8 find_wide_args(igloo_syscall_setter_t setter, int argc)
{
    static const __le64 zeros[IGLOO_SYSCALL_MAXARGS];
    unsigned long slots[IGLOO_SYSCALL_MAXARGS];
    u64 scratch[IGLOO_SYSCALL_MAXARGS];
    u8 wide = 0;
    int i;

    memset(scratch, 0xff, sizeof(scratch));
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS; i++)
        slots[i] = (unsigned long)&scratch[i];
    setter(slots, zeros);
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS && i < argc; i++) {
        if (scratch[i] == 0)
            wide |= 1 << i;
    }
    return wide;
}
#else
static inline u8 find_wide_args(igloo_syscall_setter_t setter, int argc)
{
    return 0;
}
#endif

/* setter: from the entry hook; NULL at return, which finds wide_args in the
 * cache, where the entry of the same call left it. */
static inline struct syscall_name_info get_syscall_name_info(const char *syscall_name,
                                                             igloo_syscall_setter_t setter,
                                                             int argc)
{
    struct syscall_name_cache_entry *entry;
    struct syscall_name_cache_entry *existing;
    struct syscall_name_info info = {
        .normalized_name = NULL,
        .normalized_hash = 0,
        .normalized_len = 0,
        .is_sendto = false,
        .wide_args = 0,
        .compat = NULL,
    };
    const char *normalized_name;
    unsigned long key;

    if (!syscall_name) {
        return info;
    }

    key = (unsigned long)syscall_name;

    rcu_read_lock();
    hash_for_each_possible_rcu(syscall_name_ptr_cache, entry, hlist, key) {
        if (entry->raw_name == syscall_name) {
            info.normalized_name = entry->normalized_name;
            info.normalized_hash = entry->normalized_hash;
            info.normalized_len = entry->normalized_len;
            info.is_sendto = entry->is_sendto;
            info.compat = entry->compat;
            if (BITS_PER_LONG == 32) {
                if (setter && !smp_load_acquire(&entry->wide_known)) {
                    entry->wide_args = find_wide_args(setter, argc);
                    smp_store_release(&entry->wide_known, true);
                }
                info.wide_args = entry->wide_args;
            }
            rcu_read_unlock();
            return info;
        }
    }
    rcu_read_unlock();

    normalized_name = normalize_syscall_name(syscall_name);
    info.compat = find_compat_syscall(normalized_name);
    if (info.compat)
        normalized_name = info.compat->name;
    info.normalized_name = normalized_name;
    info.normalized_hash = syscall_normalized_name_hash(normalized_name);
    info.normalized_len = normalized_name ? strlen(normalized_name) : 0;
    info.is_sendto = normalized_name && strcmp(normalized_name, "sendto") == 0;
    if (info.compat)
        info.wide_args = compat_syscall_wide(info.compat);
    else if (setter)
        info.wide_args = find_wide_args(setter, argc);

    if (atomic_read(&syscall_name_ptr_cache_count) >= SYSCALL_NAME_PTR_CACHE_MAX) {
        return info;
    }

    entry = kzalloc(sizeof(*entry), GFP_ATOMIC);
    if (!entry) {
        return info;
    }

    entry->raw_name = syscall_name;
    entry->normalized_name = info.normalized_name;
    entry->normalized_hash = info.normalized_hash;
    entry->normalized_len = info.normalized_len;
    entry->is_sendto = info.is_sendto;
    entry->wide_args = info.wide_args;
    entry->wide_known = setter != NULL || info.compat;
    entry->compat = info.compat;

    spin_lock(&syscall_name_ptr_cache_lock);
    hash_for_each_possible(syscall_name_ptr_cache, existing, hlist, key) {
        if (existing->raw_name == syscall_name) {
            spin_unlock(&syscall_name_ptr_cache_lock);
            kfree(entry);
            return info;
        }
    }
    if (atomic_read(&syscall_name_ptr_cache_count) >= SYSCALL_NAME_PTR_CACHE_MAX) {
        spin_unlock(&syscall_name_ptr_cache_lock);
        kfree(entry);
        return info;
    }
    hash_add_rcu(syscall_name_ptr_cache, &entry->hlist, key);
    atomic_inc(&syscall_name_ptr_cache_count);
    spin_unlock(&syscall_name_ptr_cache_lock);

    return info;
}

/* Function to print syscall information */
void print_syscall_info(const struct syscall_event *sc, const char *prefix);
void print_syscall_info(const struct syscall_event *sc, const char *prefix) {
    int i;
    if (!sc) {
        DBG_PRINTK( "IGLOO: %s NULL syscall structure\n", prefix ? prefix : "");
        return;
    }

    printk(KERN_INFO "IGLOO: %s Syscall Info --------\n", prefix ? prefix : "");
    printk(KERN_INFO "  Hook Ptr: %p\n", sc->hook);
    printk(KERN_INFO "  Syscall Name: %s\n", sc->syscall_name);
    printk(KERN_INFO "  PC: 0x%llx\n", sc->pc);
    printk(KERN_INFO "  Return Val: %ld\n", sc->retval);
    printk(KERN_INFO "  Skip: %d\n", sc->skip_syscall);
    printk(KERN_INFO "  Task: %p\n", sc->task);
    printk(KERN_INFO "  Regs: %p\n", sc->regs);

    printk(KERN_INFO "  Arguments (%u):\n", sc->argc);
    for (i = 0; i < sc->argc && i < IGLOO_SYSCALL_MAXARGS; i++)
    {
        printk(KERN_INFO "    arg[%d]: 0x%llx\n", i, sc->args[i]);
    }
    printk(KERN_INFO "IGLOO: ------------------------\n");
}

static inline void fill_handler(struct syscall_event *args, int argc, const unsigned long args_ptrs[],
                                u8 wide_args, const char* syscall_name) {
    struct pt_regs *regs;
    int i;

    // Fill the syscall structure with arguments
    args->skip_syscall = false;
    args->argc = argc;

    // Copy the syscall name, zero-padded: the whole field goes to the host,
    // and strncpy() is not guaranteed to pad (32-bit MIPS's doesn't), which
    // would leave stack bytes after the NUL. strscpy_pad() is 5.2+.
    memset(args->syscall_name, 0, sizeof(args->syscall_name));
    if (syscall_name) {
        ssize_t _unused __attribute__((unused));

        _unused = strscpy(args->syscall_name, syscall_name, sizeof(args->syscall_name));
    }

    // Copy arguments safely - add proper NULL checks before dereferencing
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS; i++){
        if (i < argc && args_ptrs && args_ptrs[i]) {
            args->args[i] = igloo_syscall_arg_value64(args_ptrs, i, wide_args);
        } else {
            args->args[i] = 0; // Initialize unused args to 0
        }
    }

    args->task = current;
    // Denormalize identity so host-side hooks (e.g. process-tree exit tracking)
    // can attribute the event without a separate OSI_PROC portal round-trip.
    args->pid = task_pid_nr(current);
    args->create_time = current->start_time;
    args->tgid = task_tgid_nr(current);
    args->time_ns = local_clock();
    // current->comm can change under us (prctl/exec in another thread); a
    // torn copy is harmless, and the field stays NUL-terminated and padded.
    BUILD_BUG_ON(sizeof(args->comm) != TASK_COMM_LEN);
    memset(args->comm, 0, sizeof(args->comm));
    {
        ssize_t _unused __attribute__((unused));

        _unused = strscpy(args->comm, current->comm, sizeof(args->comm));
    }
    args->compat = in_compat_syscall();
    args->retval = 0; // Initialize to 0, will be set by hypercall
    args->log_row = NULL;
    args->log_row_len = 0;
    args->log_row_status = SYSCALL_LOG_ROW_NONE;

    regs = task_pt_regs(current);
    args->regs = regs;

    if (regs != NULL) {
        // Use safe way to get instruction pointer that works across architectures
        args->pc = instruction_pointer(regs);
    } else {
        DBG_PRINTK("IGLOO: Failed to get pt_regs\n");
        args->pc = 0;
    }
}

static inline void do_hyp(bool is_enter, struct syscall_event* args) {
    // Add the hook_id and metadata to the call so the hypervisor knows which hook was triggered
    // and has access to syscall metadata - pass the hook_id as third argument
    igloo_portal(is_enter ? IGLOO_HYP_SYSCALL_ENTER : IGLOO_HYP_SYSCALL_RETURN,
                (unsigned long)args, 0);
}

/* A filter's number, as wide as what it is compared with: a plugin may give
 * 0xffffff9c or -100 for the same 32-bit argument. */
static inline s64 filter_num(s64 n, bool wide)
{
    return wide ? n : (long)n;
}

/* Check if a value matches a filter that is assumed to be enabled. wide: the
 * value is a 64-bit one, on a 32-bit kernel too; otherwise it is a long. For
 * the string filters, ustr is the guest string copied before the RCU walk
 * (NULL or not copied: no match). Nothing here may fault or sleep: it runs
 * under rcu_read_lock(). */
static inline bool value_matches_filter(s64 value, bool wide, const struct value_filter *filter,
                                        const struct igloo_user_str *ustr)
{
    switch (filter->type) {
        case SYSCALLS_HC_FILTER_EXACT:
            return value == filter_num(filter->value, wide);

        case SYSCALLS_HC_FILTER_GREATER:
            return value > filter_num(filter->value, wide);

        case SYSCALLS_HC_FILTER_GREATER_EQUAL:
            return value >= filter_num(filter->value, wide);

        case SYSCALLS_HC_FILTER_LESS:
            return value < filter_num(filter->value, wide);

        case SYSCALLS_HC_FILTER_LESS_EQUAL:
            return value <= filter_num(filter->value, wide);

        case SYSCALLS_HC_FILTER_NOT_EQUAL:
            return value != filter_num(filter->value, wide);

        case SYSCALLS_HC_FILTER_RANGE:
            return value >= filter_num(filter->min_value, wide) &&
                   value <= filter_num(filter->max_value, wide);

        case SYSCALLS_HC_FILTER_SUCCESS:
            return value >= 0;

        case SYSCALLS_HC_FILTER_ERROR:
            return value < 0;

        case SYSCALLS_HC_FILTER_BITMASK_SET:
            return (value & filter_num(filter->bitmask, wide)) == filter_num(filter->bitmask, wide);

        case SYSCALLS_HC_FILTER_BITMASK_CLEAR:
            return (value & filter_num(filter->bitmask, wide)) == 0;
        case SYSCALLS_HC_FILTER_STR_EXACT:
            if (!value || !str_filter_valid(filter) || !ustr || !ustr->buf) return false;
            return check_str_exact(ustr, filter->pattern, filter->pattern_len);
            
        case SYSCALLS_HC_FILTER_STR_STARTSWITH:
            if (!value || !str_filter_valid(filter) || !ustr || !ustr->buf) return false;
            return check_str_startswith(ustr, filter->pattern, filter->pattern_len);
            
        case SYSCALLS_HC_FILTER_STR_ENDSWITH:
            if (!value || !str_filter_valid(filter) || !ustr || !ustr->buf) return false;
            return check_str_endswith(ustr, filter->pattern, filter->pattern_len);

        case SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH:
            /* Errs towards matching: a string that can't be read (or is
             * shorter than the prefix) does not start with it. A hook uses
             * this to send "everything else" to the host. So does a missing
             * copy (allocation failure, or a hook registered after the
             * prefetch walk of this syscall). */
            if (!value || !str_filter_valid(filter)) return false;
            if (!ustr || !ustr->buf) return true;
            return !check_str_startswith(ustr, filter->pattern, filter->pattern_len);
            
        case SYSCALLS_HC_FILTER_STR_CONTAINS:
            if (!value || !str_filter_valid(filter) || !ustr || !ustr->buf) return false;
            return check_str_contains(ustr, filter->pattern, filter->pattern_len);
        default:
            // Unknown filter type, assume no match
            return false;
    }
}

static inline bool arg_matches_filter(const struct value_filter *f, const unsigned long args[],
                                      int i, u8 wide_args, const struct igloo_user_strs *ustrs)
{
    bool wide = BITS_PER_LONG == 32 && (wide_args & (1 << i));
    u64 raw;

    if (!f->enabled)
        return true;
    raw = igloo_syscall_arg_value64(args, i, wide_args);
    return value_matches_filter(wide ? (s64)raw : (long)raw, wide, f,
                                ustrs ? &ustrs->s[i] : NULL);
}

// Change hook_matches_syscall and hook_matches_syscall_return to take struct kernel_syscall_hook *
static inline bool hook_matches_syscall(struct kernel_syscall_hook *hook,
                         const char *syscall_name, u32 syscall_name_hash,
                         u16 syscall_name_len,
                         int argc, const unsigned long args[], u8 wide_args,
                         const struct igloo_user_strs *ustrs)
{
    int i;

    if (!hook->hook.enabled){
        return false;
    }
    if (hook->match_all) {
        return true;
    }
    if (hook->hook.on_all) {
        /* any name; the filters below still apply */
    } else if (syscall_name && hook->hook.name[0] != '\0') {
        if (hook->normalized_name_hash != syscall_name_hash) {
            return false;
        }
        if (hook->normalized_name_len != syscall_name_len) {
            return false;
        }
        if (unlikely(strcmp(hook->normalized_name, syscall_name) != 0)) {
            return false;
        }
    } else if (hook->hook.name[0] != '\0') {
        return false;
    }
    if (hook->hook.pid_filter_enabled) {
        if (task_pid_nr(current) != hook->hook.filter_pid){
            return false;
        }
    }
    if (hook->hook.comm_filter_enabled) {
        if (strncmp(current->comm, hook->hook.comm_filter, TASK_COMM_LEN) != 0){
            return false;
        }
    }
    if (syscall_hook_scoped(&hook->hook) && !igloo_in_scope(current)) {
        return false;
    }
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS && i < argc; i++) {
        if (!arg_matches_filter(&hook->hook.arg_filters[i], args, i, wide_args, ustrs))
            return false;
    }
    return true;
}

/*
 * A numeric return-value filter is a register compare, while the argument
 * filters may need a copy of a guest string. True when the hook has a numeric
 * return-value filter that this return value fails, so the hook can't match
 * and its string filters need no copy. (A string return-value filter is left
 * to the full match.)
 */
static inline bool retval_num_filter_rejects(const struct kernel_syscall_hook *hook, long retval)
{
    const struct value_filter *f = &hook->hook.retval_filter;

    if (!f->enabled || str_filter_type(f->type))
        return false;
    return !value_matches_filter(retval, false, f, NULL);
}

static inline bool hook_matches_syscall_return(struct kernel_syscall_hook *hook, const char *syscall_name,
                                 u32 syscall_name_hash, u16 syscall_name_len, int argc,
                                 const unsigned long args[], u8 wide_args, long retval,
                                 const struct igloo_user_strs *ustrs)
{
    struct value_filter *f = &hook->hook.retval_filter;

    /* Numeric return-value filter first. Every filter is a pure predicate, so
     * the order does not change which hooks match. */
    if (retval_num_filter_rejects(hook, retval))
        return false;
    if (!hook_matches_syscall(hook, syscall_name, syscall_name_hash, syscall_name_len, argc, args, wide_args, ustrs)){
        return false;
    }
    if (!f->enabled || !str_filter_type(f->type)) {
        return true;
    }
    return value_matches_filter(retval, false, f, ustrs ? &ustrs->s[IGLOO_USTR_RETVAL_SLOT] : NULL);
}

// Unified syscall hook processing function
// Stack buffer size for the common case (fast path). An event is 192 bytes
// on a 32-bit kernel, where four of them plus the template push this frame
// past the 1 KiB warning limit (8 KiB stacks, under the portal's own frames).
// More matching hooks take the heap path below.
#if BITS_PER_LONG == 32
#define IGLOO_STACK_BATCH_SIZE 3
#else
#define IGLOO_STACK_BATCH_SIZE 4
#endif

// Helper to fill event data
static inline void capture_syscall_event(struct syscall_event *dest, 
                                         struct kernel_syscall_hook *hook,
                                         struct syscall_event *template,
                                         bool is_entry,
                                         long retval) 
{
    memcpy(dest, template, sizeof(struct syscall_event));
    dest->hook = &hook->hook;
    dest->subscription_id = hook->hook.subscription_id;
    if (!is_entry) dest->retval = retval;
    /* Only an observe-only hook may give up its live callback: a hook that
     * can affect execution keeps it, whatever its delivery. The record
     * carries the subscription ID, so it needs one. */
    if (is_entry && hook->hook.exec_event && hook->hook.read_only &&
        dest->subscription_id && hook->hook.delivery < IGLOO_DELIVERY_SYNC) {
        dest->log_row_status = hook->hook.delivery == IGLOO_DELIVERY_FLUSH ?
            EXEC_PENDING_FLUSH : EXEC_PENDING_RING;
    } else if (hook->hook.log_row) {
        /* Without a generation a record cannot be delivered (only a text
         * row, on the live callback: see the process loop). */
        dest->log_row_status = SYSCALL_LOG_ROW_PENDING;
        if (hook->hook.read_only && dest->subscription_id)
            dest->log_row_status = SYSCALL_LOG_ROW_PENDING_ASYNC +
                min_t(u8, hook->hook.delivery, IGLOO_DELIVERY_SYNC);
    }
}

/* Raise the copy size of each string slot to what this hook's filters need. */
static inline void note_str_needs(const struct kernel_syscall_hook *hook, bool is_entry,
                                  int argc, u32 need[IGLOO_USTR_SLOTS])
{
    const struct value_filter *f;
    int i;

    for (i = 0; i < IGLOO_SYSCALL_MAXARGS && i < argc; i++) {
        f = &hook->hook.arg_filters[i];
        if (str_filter_valid(f))
            need[i] = max(need[i], str_filter_need(f));
    }
    f = &hook->hook.retval_filter;
    if (!is_entry && str_filter_valid(f))
        need[IGLOO_USTR_RETVAL_SLOT] = max(need[IGLOO_USTR_RETVAL_SLOT], str_filter_need(f));
}

static inline bool hook_may_apply(const struct kernel_syscall_hook *hook, bool is_entry,
                                  const char *normsc, u32 name_hash, u16 name_len,
                                  long retval)
{
    if (!hook->hook.enabled || !(is_entry ? hook->hook.on_enter : hook->hook.on_return))
        return false;
    /* A return whose value the hook's numeric filter rejects needs no string
     * copy: e.g. "stat returning -ENOENT for a /dev/ path" copies the path
     * only on the failed stats, not on every stat. */
    if (!is_entry && retval_num_filter_rejects(hook, retval))
        return false;
    if (hook->hook.on_all)
        return true;
    return normsc && hook->normalized_name_hash == name_hash &&
           hook->normalized_name_len == name_len &&
           strcmp(hook->normalized_name, normsc) == 0;
}

/*
 * String filters compare against guest memory, and copying guest memory can
 * fault and sleep, which is not allowed under rcu_read_lock(). So before the
 * hook lists are walked under RCU, find out which arguments the candidate
 * hooks' string filters look at (and how many bytes of each), drop the lock,
 * and copy those strings once. The walk then matches against the copies.
 *
 * Returns NULL when no candidate hook has a string filter (the common case,
 * and always when no such hook is registered), or when allocation fails, in
 * which case string filters do not match (as before on allocation failure).
 * A hook registered between this walk and the matching walk finds no copy for
 * its slot and does not match this one in-flight syscall.
 */
static noinline struct igloo_user_strs *prefetch_user_strings(bool is_entry, const char *normsc,
                                                     u32 name_hash, u16 name_len,
                                                     int argc, const unsigned long args[],
                                                     long retval)
{
    struct kernel_syscall_hook *hook;
    struct igloo_user_strs *ustrs;
    u32 need[IGLOO_USTR_SLOTS] = { 0 };
    u32 total = 0;
    char *p;
    int i;

    if (atomic_read(&global_syscall_str_filter_hook_count) == 0)
        return NULL;

    rcu_read_lock();
    hlist_for_each_entry_rcu(hook, &syscall_all_hooks, name_hlist) {
        if (hook_may_apply(hook, is_entry, normsc, name_hash, name_len, retval))
            note_str_needs(hook, is_entry, argc, need);
    }
    if (normsc) {
        hash_for_each_possible_rcu(syscall_name_table, hook, name_hlist, name_hash) {
            if (hook_may_apply(hook, is_entry, normsc, name_hash, name_len, retval))
                note_str_needs(hook, is_entry, argc, need);
        }
    }
    rcu_read_unlock();

    /* need[i] is only set for i < argc (args[] past argc is not filled in) */
    for (i = 0; i < IGLOO_USTR_SLOTS; i++) {
        if (!need[i])
            continue;
        if (!(i == IGLOO_USTR_RETVAL_SLOT ? (unsigned long)retval :
              igloo_syscall_arg_value(args, i)))
            need[i] = 0;    /* a NULL pointer never matches a string filter */
        total += need[i];
    }
    if (!total)
        return NULL;

    ustrs = kzalloc(sizeof(*ustrs) + total, GFP_KERNEL);
    if (!ustrs)
        return NULL;
    p = (char *)(ustrs + 1);
    for (i = 0; i < IGLOO_USTR_SLOTS; i++) {
        unsigned long uptr;

        if (!need[i])
            continue;
        uptr = i == IGLOO_USTR_RETVAL_SLOT ? (unsigned long)retval :
               igloo_syscall_arg_value(args, i);
        ustrs->s[i].buf = p;
        ustrs->s[i].cap = need[i];
        igloo_user_str_fetch(&ustrs->s[i], uptr);
        p += need[i];
    }
    return ustrs;
}

static long process_syscall_hooks(
    bool is_entry,
    const char *syscall_name,
    const struct syscall_name_info *cached_name_info,
    int argc,
    const unsigned long args[],
    long *skip_ret_val, // Only used for entry
    long orig_ret // Only used for return
) {
    struct syscall_event stack_batch[IGLOO_STACK_BATCH_SIZE];
    struct syscall_event *batch = stack_batch;
    struct syscall_event template_event;
    struct igloo_user_strs *ustrs;
    struct syscall_log_row log_row = { 0 };

    struct kernel_syscall_hook *hook;
    enum igloo_delivery delivery = IGLOO_DELIVERY_RING;
    int match_count = 0;
    int capacity = IGLOO_STACK_BATCH_SIZE;
    bool template_initialized = false;
    bool using_heap = false;
    long modified_ret = orig_ret;
    long skip_ret_val_local = 0;
    bool skip_syscall = false;
    struct syscall_name_info name_info;
    const char *normsc;
    u32 name_hash;
    u16 name_len;
    u8 wide_args;
    int i;

    if (atomic_read(is_entry ? &global_syscall_enter_hook_count :
            &global_syscall_return_hook_count) == 0) {
        return is_entry ? 0 : orig_ret;
    }
    if (cached_name_info) {
        name_info = *cached_name_info;
    } else {
        name_info = get_syscall_name_info(syscall_name, NULL, argc);
    }
    normsc = name_info.normalized_name;
    name_hash = name_info.normalized_hash;
    name_len = name_info.normalized_len;
    wide_args = name_info.wide_args;
    /* Copy any guest strings the string filters need now, while we may still
     * sleep; nothing under the rcu_read_lock() below touches user memory. */
    ustrs = prefetch_user_strings(is_entry, normsc, name_hash, name_len, argc, args, orig_ret);
    rcu_read_lock();
    // 1. Check the "match all syscalls" list first
    if (!hlist_empty(&syscall_all_hooks)) {
        hlist_for_each_entry_rcu(hook, &syscall_all_hooks, name_hlist) {
             bool matches = is_entry ? 
                (hook->hook.on_enter && hook_matches_syscall(hook, normsc, name_hash, name_len, argc, args, wide_args, ustrs)) :
                (hook->hook.on_return && hook_matches_syscall_return(hook, normsc, name_hash, name_len, argc, args, wide_args, modified_ret, ustrs));
            if (matches) {
                if (match_count < IGLOO_STACK_BATCH_SIZE) {
                     if (unlikely(!template_initialized)) {
                        fill_handler(&template_event, argc, args, wide_args, normsc);
                        template_initialized = true;
                    }
                    capture_syscall_event(&batch[match_count], hook, &template_event, is_entry, modified_ret);
                }
                match_count++;
            }
        }
    }

    // Check named list
    if (normsc) {
        hash_for_each_possible_rcu(syscall_name_table, hook, name_hlist, name_hash) {
            bool matches = is_entry ? 
                        (hook->hook.on_enter && hook_matches_syscall(hook, normsc, name_hash, name_len, argc, args, wide_args, ustrs)) :
                        (hook->hook.on_return && hook_matches_syscall_return(hook, normsc, name_hash, name_len, argc, args, wide_args, modified_ret, ustrs));
            if (matches) {
                if (match_count < IGLOO_STACK_BATCH_SIZE) {
                     if (unlikely(!template_initialized)) {
                        fill_handler(&template_event, argc, args, wide_args, normsc);
                        template_initialized = true;
                    }
                    capture_syscall_event(&batch[match_count], hook, &template_event, is_entry, modified_ret);
                }
                match_count++;
            }
        }
    }
    rcu_read_unlock();

    // 3. Overflow Handling (Heap Allocation)
    // If we found more hooks than fit on the stack, we need to allocate and re-scan.
    if (unlikely(match_count > IGLOO_STACK_BATCH_SIZE)) {
        int total_matches = match_count;
        
        // Allocate exact size needed
        batch = kmalloc_array(total_matches, sizeof(struct syscall_event), GFP_KERNEL);
        if (!batch) {
            // Allocation failed: Fallback to processing just the stack batch
            // Log a warning that hooks are being dropped
            DBG_PRINTK("IGLOO: Failed to allocate batch for %d hooks, dropping %d\n", 
                       total_matches, total_matches - IGLOO_STACK_BATCH_SIZE);
            match_count = IGLOO_STACK_BATCH_SIZE;
            batch = stack_batch; // Point back to stack
        } else {
            using_heap = true;
            capacity = total_matches;
            
            // Re-acquire lock to populate the full heap buffer
            match_count = 0; // Reset count to fill buffer from scratch
            rcu_read_lock();
            
            // Re-scan "match all" list
            if (!hlist_empty(&syscall_all_hooks)) {
                hlist_for_each_entry_rcu(hook, &syscall_all_hooks, name_hlist) {
                    bool matches = is_entry ? 
                        (hook->hook.on_enter && hook_matches_syscall(hook, normsc, name_hash, name_len, argc, args, wide_args, ustrs)) :
                        (hook->hook.on_return && hook_matches_syscall_return(hook, normsc, name_hash, name_len, argc, args, wide_args, modified_ret, ustrs));
                    
                    if (matches && match_count < capacity) {
                        capture_syscall_event(&batch[match_count], hook, &template_event, is_entry, modified_ret);
                        match_count++;
                    }
                }
            }
            
            // Re-scan named list
            if (normsc) {
                hash_for_each_possible_rcu(syscall_name_table, hook, name_hlist, name_hash) {
                    bool matches = is_entry ? 
                        (hook->hook.on_enter && hook_matches_syscall(hook, normsc, name_hash, name_len, argc, args, wide_args, ustrs)) :
                        (hook->hook.on_return && hook_matches_syscall_return(hook, normsc, name_hash, name_len, argc, args, wide_args, modified_ret, ustrs));
                    
                    if (matches && match_count < capacity) {
                        capture_syscall_event(&batch[match_count], hook, &template_event, is_entry, modified_ret);
                        match_count++;
                    }
                }
            }
            rcu_read_unlock();
        }
    }

    kfree(ustrs);

    /* Resolve across actual matching record consumers (including all-name
     * hooks). Verification rows travel with synchronous events. Independent
     * intervention hooks keep their normal reply path. */
    for (i = 0; i < match_count; i++) {
        enum syscall_log_row_status status = batch[i].log_row_status;

        if ((status == SYSCALL_LOG_ROW_PENDING && batch[i].subscription_id) ||
            status == SYSCALL_LOG_ROW_PENDING_SYNC) {
            delivery = IGLOO_DELIVERY_SYNC;
            break;
        }
        if (status == SYSCALL_LOG_ROW_PENDING_FLUSH)
            delivery = IGLOO_DELIVERY_FLUSH;
    }

    // 4. Process Events
    for (i = 0; i < match_count; i++) {
        if (!is_entry) {
            batch[i].retval = modified_ret;
        }
        if (batch[i].log_row_status >= EXEC_PENDING_RING) {
            bool flush = batch[i].log_row_status == EXEC_PENDING_FLUSH;

            batch[i].log_row_status = SYSCALL_LOG_ROW_NONE;
            if (exec_record_emit(&batch[i], normsc, flush))
                continue;
            /* Cannot capture exactly: ordinary live callback, no seq spent. */
        } else if (batch[i].log_row_status >= SYSCALL_LOG_ROW_PENDING) {
            bool standalone = batch[i].log_row_status != SYSCALL_LOG_ROW_PENDING;

            /* one record per syscall, rebuilt only if an earlier hook
             * changed the return value */
            if (!log_row.built || log_row.retval != batch[i].retval)
                syscall_log_row_build(&log_row, normsc, name_hash, &batch[i]);
            if (log_row.status == SYSCALL_LOG_ROW_OK && log_row.text) {
                /* A text-row host (spec name_id 0): the row rides on the
                 * event, as before records, whatever the hook's delivery. */
                batch[i].log_row = log_row.buf;
                batch[i].log_row_len = log_row.len;
                batch[i].log_row_status = log_row.status;
            } else if (log_row.status == SYSCALL_LOG_ROW_OK && !batch[i].subscription_id) {
                /* A record needs the hook's subscription ID. */
                batch[i].log_row_status = SYSCALL_LOG_ROW_NONE;
            } else {
                if (log_row.status == SYSCALL_LOG_ROW_OK)
                    syscall_log_rec_finish(&log_row, batch[i].subscription_id, is_entry);
                if (standalone && log_row.status == SYSCALL_LOG_ROW_OK) {
                    igloo_rec_emit(log_row.buf, log_row.len, delivery);
                    continue;
                }
                /* Rides on this hook's own exit: a seq of its own now. */
                if (log_row.status == SYSCALL_LOG_ROW_OK)
                    igloo_rec_stamp_seq(log_row.buf);
                batch[i].log_row = log_row.buf;
                batch[i].log_row_len = log_row.len;
                batch[i].log_row_status = log_row.status;
            }
        }
        do_hyp(is_entry, &batch[i]);
        if (is_entry) {
            // Handle argument modifications: write back only what this hook
            // changed, each argument at its own size.
            int j;
            for (j = 0; j < IGLOO_SYSCALL_MAXARGS && j < argc; j++) {
                if (batch[i].args[j] != template_event.args[j])
                    igloo_syscall_arg_set(args, j, wide_args, batch[i].args[j]);
            }
            // Handle syscall skipping
            if (batch[i].skip_syscall) {
                skip_syscall = true;
                skip_ret_val_local = batch[i].retval;
                break;
            }
        } else {
            // Handle return value modifications
            long new_ret = batch[i].retval;
            if (new_ret != modified_ret) {
                modified_ret = new_ret;
                if (batch[i].retval != modified_ret) {
                    modified_ret = batch[i].retval;
                }
            }
        }
    }
    // 5. Cleanup
    syscall_log_row_free(&log_row);
    if (using_heap) {
        kfree(batch);
    }
    if (is_entry) {
        if (skip_syscall) {
            *skip_ret_val = skip_ret_val_local;
            return 1;
        }
        return 0;
    } else {
        return modified_ret;
    }
}

/* The name a hook is matched by, for the name it was registered with. */
const char *syscall_hook_name(const char *name)
{
    const char *normalized = normalize_syscall_name(name);
    const struct compat_syscall *cs = find_compat_syscall(normalized);

    return cs ? cs->name : normalized;
}

/* The arguments of the usual call, from those of the kernel's (raw). slots
 * gets their addresses, as the kernel passes its own. */
static void compat_args_load(const struct compat_syscall *cs, const unsigned long raw[],
                             u64 vals[], unsigned long slots[])
{
    int i;

    for (i = 0; i < cs->argc; i++) {
        u8 a = cs->arg[i];

        if (a & COMPAT_PAIR)
            vals[i] = (u64)(u32)igloo_syscall_arg_value(raw, COMPAT_HI(a)) << 32 |
                      (u32)igloo_syscall_arg_value(raw, COMPAT_LO(a));
        else
            *(unsigned long *)&vals[i] = igloo_syscall_arg_value(raw, a);
        slots[i] = (unsigned long)&vals[i];
    }
}

/* Put the arguments that a hook changed back into the kernel's. */
static void compat_args_store(const struct compat_syscall *cs, const unsigned long raw[],
                              const u64 old[], const u64 vals[])
{
    int i;

    for (i = 0; i < cs->argc; i++) {
        u8 a = cs->arg[i];

        if (vals[i] == old[i])
            continue;
        if (a & COMPAT_PAIR) {
            igloo_syscall_arg_set(raw, COMPAT_HI(a), 0, vals[i] >> 32);
            igloo_syscall_arg_set(raw, COMPAT_LO(a), 0, (u32)vals[i]);
        } else {
            igloo_syscall_arg_set(raw, a, 0, *(const unsigned long *)&vals[i]);
        }
    }
}

//Entry handler for system calls
static bool syscall_entry_handler(const char *syscall_name, long *skip_ret_val, int argc, const unsigned long args[], igloo_syscall_setter_t setter_func)
{
    int i;
    unsigned long safe_args[IGLOO_SYSCALL_MAXARGS];
    struct syscall_name_info name_info;
    check_portal_interrupt();
    if (!args || !skip_ret_val) {
        return 0;
    }
    if (current->flags & PF_KTHREAD) {
        return 0;
    }
    if (atomic_read(&global_syscall_enter_hook_count) == 0 &&
            !portalcall_fastpath_is_enabled()) {
        /* The return hooks need this call's argument sizes. */
        if (BITS_PER_LONG == 32 && setter_func &&
                atomic_read(&global_syscall_return_hook_count) != 0)
            get_syscall_name_info(syscall_name, setter_func, argc);
        return 0;
    }
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS && i < argc; i++) {
        safe_args[i] = args[i];
    }
    name_info = get_syscall_name_info(syscall_name, setter_func, argc);
    if (portalcall_fastpath_should_skip(name_info.is_sendto, argc, safe_args)) {
        *skip_ret_val = 0;
        return 1;
    }
    if (unlikely(name_info.compat)) {
        u64 vals[IGLOO_SYSCALL_MAXARGS] = { 0 }, old[IGLOO_SYSCALL_MAXARGS];
        unsigned long slots[IGLOO_SYSCALL_MAXARGS];
        bool skip;

        compat_args_load(name_info.compat, args, vals, slots);
        memcpy(old, vals, sizeof(old));
        skip = process_syscall_hooks(true, syscall_name, &name_info, name_info.compat->argc,
                                     slots, skip_ret_val, 0);
        compat_args_store(name_info.compat, args, old, vals);
        return skip;
    }
    return process_syscall_hooks(true, syscall_name, &name_info, argc, safe_args, skip_ret_val, 0);
}

// Return handler for system calls
static long syscall_ret_handler(const char *syscall_name, long orig_ret, int argc, const unsigned long args[]){
    struct syscall_name_info name_info;

    check_portal_interrupt();
    if (!args) {
        return orig_ret;
    }
    if (current->flags & PF_KTHREAD) {
        return orig_ret;
    }
    if (atomic_read(&global_syscall_return_hook_count) == 0) {
        return orig_ret;
    }
    name_info = get_syscall_name_info(syscall_name, NULL, argc);
    if (unlikely(name_info.compat)) {
        u64 vals[IGLOO_SYSCALL_MAXARGS] = { 0 };
        unsigned long slots[IGLOO_SYSCALL_MAXARGS];

        compat_args_load(name_info.compat, args, vals, slots);
        return process_syscall_hooks(false, syscall_name, &name_info, name_info.compat->argc,
                                     slots, NULL, orig_ret);
    }
    return process_syscall_hooks(false, syscall_name, &name_info, argc, args, NULL, orig_ret);
}

int syscalls_hc_init(void) {
    igloo_syscall_enter_t *enter_hook_ptr;
    igloo_syscall_return_t *ret_hook_ptr;
    // printk(KERN_EMERG "IGLOO: Initializing syscall hypercalls\n");
    // Dynamically look up and set igloo_syscall_enter_hook

    enter_hook_ptr = (igloo_syscall_enter_t *)kallsyms_lookup_name("igloo_syscall_enter_hook");
    if (enter_hook_ptr) {
        *enter_hook_ptr = syscall_entry_handler;
        // printk(KERN_INFO "IGLOO: Set igloo_syscall_enter_hook via kallsyms\n");
    } else {
        printk(KERN_ERR "IGLOO: Failed to find igloo_syscall_enter_hook symbol via kallsyms\n");
    }

    // Dynamically look up and set igloo_syscall_return_hook
    ret_hook_ptr = (igloo_syscall_return_t *)kallsyms_lookup_name("igloo_syscall_return_hook");
    if (ret_hook_ptr) {
        *ret_hook_ptr = syscall_ret_handler;
        // printk(KERN_INFO "IGLOO: Set igloo_syscall_return_hook via kallsyms\n");
    } else {
        printk(KERN_ERR "IGLOO: Failed to find igloo_syscall_return_hook symbol via kallsyms\n");
    }

    /* Initialize the hash table */
    hash_init(syscall_hook_table);
    return 0;
}

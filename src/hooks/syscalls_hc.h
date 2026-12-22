#ifndef _SYSCALLS_HC_H
#define _SYSCALLS_HC_H

#include <linux/types.h>
#include <linux/spinlock.h>
#include <linux/hashtable.h>
#include <linux/uaccess.h>
#include <linux/err.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "igloo_syscall_macros.h"

#define SYSCALL_NAME_MAX_LEN 48        // Maximum length for syscall name

/* Value comparison types for filtering */
enum value_filter_type {
    SYSCALLS_HC_FILTER_EXACT = 0,        /* Exact match */
    SYSCALLS_HC_FILTER_GREATER,          /* Greater than value */
    SYSCALLS_HC_FILTER_GREATER_EQUAL,    /* Greater than or equal to value */
    SYSCALLS_HC_FILTER_LESS,             /* Less than value */
    SYSCALLS_HC_FILTER_LESS_EQUAL,       /* Less than or equal to value */
    SYSCALLS_HC_FILTER_NOT_EQUAL,        /* Not equal to value */
    SYSCALLS_HC_FILTER_RANGE,            /* Within range [min, max] inclusive */
    SYSCALLS_HC_FILTER_SUCCESS,          /* >= 0 (success, for return values) */
    SYSCALLS_HC_FILTER_ERROR,            /* < 0 (error, for return values) */
    SYSCALLS_HC_FILTER_BITMASK_SET,      /* All specified bits are set */
    SYSCALLS_HC_FILTER_BITMASK_CLEAR,    /* All specified bits are clear */
    SYSCALLS_HC_FILTER_STR_EXACT,        /* Exact string match */
    SYSCALLS_HC_FILTER_STR_CONTAINS,     /* String contains substring */
    SYSCALLS_HC_FILTER_STR_STARTSWITH,   /* String starts with prefix */
    SYSCALLS_HC_FILTER_STR_ENDSWITH,     /* String ends with suffix */
    SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH, /* Non-NULL string that does not start with prefix
                                            * (an unreadable string counts as "does not") */
};

/* Value filter structure for complex comparisons. The numbers are 64-bit on
 * every guest: a 32-bit one has 64-bit syscall arguments too. */
struct value_filter {
    bool enabled;                    /* Is this filter enabled? */
    enum value_filter_type type;     /* Type of comparison */
    s64 value;                       /* Primary value for comparison */
    s64 min_value;                   /* Minimum value for range filter */
    s64 max_value;                   /* Maximum value for range filter */
    u64 bitmask;                     /* Bitmask for bit operations */
    char *pattern;                   /* String value for string comparisons */
    u32 pattern_len;                 /* Length of string pattern */
};

/*
 * Syscall log records.
 *
 * A logging hook (syscall_hook.log_row) has the guest capture, for each
 * matching syscall, what the host's syscall logger would otherwise collect
 * with several portal round trips: the process name, the strings, fd paths
 * and string arrays its arguments point at, and the task's identity. The
 * capture is a binary record (below); the host renders it into a row. What
 * to capture for each argument is the host's choice: it sends one
 * struct syscall_log_spec per syscall name (HYPER_OP_SYSCALL_LOG_SPEC), the
 * first time it sees an event for that name without one.
 *
 * The spec's name_id picks the format for that name. A host that sets it
 * (nonzero) gets binary records. A host that leaves it 0, as one written for
 * the text-row ABI does (it does not know the field and zero-fills the
 * spec), gets that ABI's text rows, built from the spec's pre and suf,
 * unchanged. A text row always rides on the hook's own event: it never goes
 * to the log ring, so the host sees no records it cannot parse.
 *
 * Text row layout: NUL-separated UTF-8 (always valid: see put_esc()):
 *   procname \0 arg0 \0 ... arg(nargs-1) \0 retval
 *
 * Every guest string in a row (procname, fd paths, string arguments, string
 * array elements) goes through the same escape: valid UTF-8 is kept; C0 and
 * C1 controls and DEL become \t, \n, \r or \xNN; a backslash is doubled;
 * the enclosing quote, if any, gets a backslash; and each byte that is not
 * part of valid UTF-8 becomes \xNN. A string array is
 * [<elem>, <elem>, ...] with each element quoted as Python's repr() would
 * ('...' unless it contains ' and no "), and ", ..." before the ] when the
 * array has more than SYSCALL_LOG_STRV_MAX entries. A compat task's array
 * holds 32-bit pointers.
 *
 * Record format (all fields little-endian, whatever the guest's byte order;
 * records are padded to a multiple of 8 bytes):
 *
 *   header   u16 magic_ver (IGLOO_REC_MAGIC_VER), u16 type (igloo_rec_type),
 *            u32 len (whole record, padded), u64 seq (global, from 1),
 *            u64 time_ns (local_clock()), u32 tgid, u32 tid        -- 32 bytes
 *   SYSCALL  u64 subscription_id (host generation), s64 ret,
 *            u16 name_id (from the spec), u8 nargs, u8 flags (igloo_rec_flags),
 *            u8 nblobs, u8 pad[3], u64 args[nargs],
 *            then nblobs x { u8 arg, u8 kind (igloo_rec_blob), u16 len, bytes }
 *   EXEC     u64 subscription_id, u16 len[5], then filename, argv, envp,
 *            proc and parent, len[i] bytes each (see exec_record_emit())
 *
 * In a log ring each record is followed by a commit word (igloo_ring.h,
 * IGLOO_RING_F_COMMIT) that is not part of the record or its len.
 *
 * Blobs hold raw guest bytes (no escaping: the host does it). arg is the
 * argument index, or IGLOO_BLOB_ARG_TASK for the process name and comm. An
 * argument with no blob is rendered from its value alone: an int, a pointer,
 * or a NULL string or string array.
 */
#define IGLOO_REC_MAGIC_VER 0xa501
#define IGLOO_REC_HDR_LEN 32
#define IGLOO_REC_SYSCALL_LEN 24        /* fixed part after the header */
#define IGLOO_REC_EXEC_LEN 18           /* fixed part after the header */
#define IGLOO_BLOB_ARG_TASK 0xff

enum igloo_rec_type {
    IGLOO_REC_SOCKET = 4,               /* bind/release, igloo_ring.c */
    IGLOO_REC_SIGNAL = 5,               /* signal observation, igloo_ring.c */
    IGLOO_REC_EXEC = 3,                 /* entry snapshot, portal_syscall_log.c */
    IGLOO_REC_SYSCALL = 1,
    IGLOO_REC_TEST = 2,                 /* ring tests: payload is a pattern */
};

enum igloo_rec_flags {
    IGLOO_REC_F_ENTER = 1,              /* logged at syscall entry */
    IGLOO_REC_F_COMPAT = 2,             /* compat (32-bit pointer) task */
};

enum igloo_rec_blob {
    IGLOO_BLOB_PROCNAME = 1,            /* argv[0], up to its NUL */
    IGLOO_BLOB_PROCNAME_NONE,           /* no argv area: "[none]" */
    IGLOO_BLOB_COMM,                    /* current->comm, up to its NUL */
    IGLOO_BLOB_STR,                     /* the string at a pointer argument */
    IGLOO_BLOB_FD,                      /* the path of an fd (or dirfd) arg */
    IGLOO_BLOB_FD_NONE,                 /* the fd has no path: "[???]" */
    IGLOO_BLOB_DFD_SKIP,                /* dirfd unused: its path is absolute */
    IGLOO_BLOB_STRV_ELEM,               /* one string of a string array, in order */
    IGLOO_BLOB_STRV_MORE,               /* the array goes on past SYSCALL_LOG_STRV_MAX */
};

/* Each kind: the record's capture, then the text row's rendering. */
enum syscall_log_kind {
    SYSCALL_LOG_INT = 0,        /* value only; "<pre>0x<hex>" */
    SYSCALL_LOG_FD,             /* FD or FD_NONE blob; "<pre>0x<hex>(<path>|[???])" */
    SYSCALL_LOG_STR,            /* STR blob unless NULL;
                                 * "<pre>[NULL]" or "<pre>0x<hex>(\"<escaped>\")" */
    SYSCALL_LOG_STRV,           /* STRV_ELEM blobs (+ STRV_MORE) unless NULL;
                                 * "<pre>[NULL]" or "<pre>0x<hex>([<quoted>, ...])" */
    SYSCALL_LOG_PTR,            /* value only; "<pre>[NULL]" or "<pre>0x<hex><suf>" */
    /* A directory fd of an *at syscall: DFD_SKIP if its path argument
     * (path_arg) is absolute, i.e. starts with '/'; otherwise (a NULL, empty
     * or unreadable path, or no path_arg) FD or FD_NONE. As text:
     * "<pre>AT_FDCWD" or "<pre>0x<hex>", then "(<path>|[???])" unless the
     * path is absolute. */
    SYSCALL_LOG_DFD,
    SYSCALL_LOG_UNSUPPORTED,    /* the host renders this syscall itself */
};

enum syscall_log_row_status {
    SYSCALL_LOG_ROW_NONE = 0,   /* not a logging hook (or old driver) */
    SYSCALL_LOG_ROW_OK,         /* log_row holds the record (or text row) */
    SYSCALL_LOG_ROW_NOSPEC,     /* no spec for this syscall name yet */
    SYSCALL_LOG_ROW_FALLBACK,   /* could not capture exactly; host does it */
    SYSCALL_LOG_ROW_PENDING,    /* internal: requested, not built yet */
    /* Ordered like igloo_delivery; snapshot under RCU, never dereference
     * a hook pointer after leaving the hook table. */
    SYSCALL_LOG_ROW_PENDING_ASYNC,
    SYSCALL_LOG_ROW_PENDING_FLUSH,
    SYSCALL_LOG_ROW_PENDING_SYNC,
    EXEC_PENDING_RING,
    EXEC_PENDING_FLUSH,
};

/* Syscall hook structure */
struct syscall_hook {
    bool enabled;                                   /* Is this hook enabled? */
    bool on_enter;                                  /* Hook on syscall entry */
    bool on_return;                                 /* Hook on syscall return */
    bool on_all;                                    /* Hook on all syscalls */
    char name[SYSCALL_NAME_MAX_LEN];                /* Name of syscall to hook */
    
    /* PID filtering */
    bool pid_filter_enabled;                        /* Enable PID filtering */
    pid_t filter_pid;                               /* Process ID to filter on */
    
    /* Process filtering */
    bool comm_filter_enabled;                       /* Enable process name filtering */
    char comm_filter[TASK_COMM_LEN];               /* Process name to match */

    /* Analysis scoping: when set, this hook only fires for the
     * firmware-under-analysis process subtree (tasks outside the initial UTS
     * namespace), skipping Penguin's own infrastructure. Logging (read-only)
     * hooks set this; intervention hooks leave it clear so they still apply
     * everywhere. An on_all hook also needs scope_filter_explicit. */
    bool scope_filter_enabled;

    /* Argument filtering with complex comparisons */
    struct value_filter arg_filters[IGLOO_SYSCALL_MAXARGS]; /* Argument filters */
    
    /* Return value filtering with complex comparisons */
    struct value_filter retval_filter;              /* Return value filter */

    /* Build the syscall's log record in the guest (see portal_syscall_log.c).
     * With read_only too, the record is delivered without an exit (the log
     * ring, igloo_ring.c, or one IGLOO_HYP_LOG_RECORDS hypercall); without,
     * it rides along with the event (syscall_event.log_row). */
    bool log_row;
    /* The host never modifies the syscall or replies for this hook. */
    bool read_only;
    /* enum igloo_delivery, only for read_only log_row. Fits the v1 tail
     * padding; zero-initialized registrations retain ring delivery. */
    u8 delivery;
    bool exec_event; /* with read_only: entry snapshot instead of the live
                      * callback (a hook that may intervene stays live) */
    u64 subscription_id; /* nonzero host generation, never a guest address */

    /* The caller asked for the scope in scope_filter_enabled; it is not the
     * host's default. An on_all hook ignores the scope without this: the
     * host's default is firmware only, and on_all hooks see every process
     * unless told otherwise. 0 from a host that predates the field. */
    bool scope_filter_explicit;
};

#define SYSCALL_COMM_LEN 16                /* TASK_COMM_LEN */

struct syscall_event {
    uint64_t args[IGLOO_SYSCALL_MAXARGS]; /* Syscall arguments */
    uint64_t pc;                       /* Program counter */
    struct syscall_hook *hook;         /* Hook pointer that triggered this event */
    struct task_struct *task;          /* Task pointer */
    struct pt_regs *regs;              /* Pointer to current registers */
    long retval;                       /* Return value */
    uint64_t pid;                      /* current->pid, denormalized so the host
                                        * can identify the task without a
                                        * separate OSI_PROC round-trip */
    uint64_t create_time;              /* current->start_time (process identity,
                                        * stable across execve) */
    uint64_t time_ns;                  /* local_clock() when the hook ran: the
                                        * kernel log's clock. Not ktime_get_ns():
                                        * with Penguin's clocksource=jiffies that
                                        * only moves once a tick (4 ms at HZ=250) */
    u32 tgid;                          /* current->tgid: the process id (pid
                                        * above is the thread's) */
    u32 argc;                          /* Number of arguments */
    bool skip_syscall;                 /* Flag to skip syscall execution */
    char syscall_name[SYSCALL_NAME_MAX_LEN]; /* Name of syscall (embedded in structure) */
    /* Placed here, in what was padding, to keep the event small: the hook
     * path keeps IGLOO_STACK_BATCH_SIZE + 1 of them on the stack. */
    char comm[SYSCALL_COMM_LEN];       /* current->comm, NUL-padded */
    bool compat;                       /* a compat (32-bit pointer) task on a
                                        * 64-bit kernel: in_compat_syscall() */
    /* Guest-built log record (hooks with log_row set; see
     * portal_syscall_log.c). log_row points at log_row_len bytes of kernel
     * memory, valid only during this event's hypercall. */
    char *log_row;
    u32 log_row_len;
    enum syscall_log_row_status log_row_status;
    u64 subscription_id; /* snapshot while the hook is RCU-protected */
};

#define SYSCALL_LOG_PRE_MAX 32
#define SYSCALL_LOG_SUF_MAX 64
#define SYSCALL_LOG_ROW_MAX 8192    /* largest record or text row */
#define SYSCALL_LOG_STR_MAX 4072    /* the host's read_str cap */
#define SYSCALL_LOG_STRV_MAX 20     /* the host logger's argv/envp cap */

struct syscall_log_spec {
    char name[SYSCALL_NAME_MAX_LEN];             /* syscall_event.syscall_name */
    u32 nargs;
    u32 name_id;                                 /* the record's name_id (16 bits);
                                                  * 0: text rows (see above) */
    enum syscall_log_kind kinds[IGLOO_SYSCALL_MAXARGS];
    s32 path_arg[IGLOO_SYSCALL_MAXARGS];         /* SYSCALL_LOG_DFD: the index of
                                                  * its path argument, or -1 */
    /* Text rows only. suf stays the last member: a text-row host sizes
     * both from the offsets (pre's size is suf - pre, suf's is the end). */
    char pre[IGLOO_SYSCALL_MAXARGS][SYSCALL_LOG_PRE_MAX];  /* e.g. "fd=" */
    char suf[IGLOO_SYSCALL_MAXARGS][SYSCALL_LOG_SUF_MAX];  /* e.g. "(stat)" */
};

struct syscall_log_row {
    char *buf;
    u32 len;
    u32 status;
    long retval;
    bool built;
    bool text;          /* a text row (spec name_id 0), not a record */
};

void syscall_log_row_build(struct syscall_log_row *row, const char *normsc,
                           u32 name_hash, const struct syscall_event *ev);
bool exec_record_emit(const struct syscall_event *ev, const char *name, bool flush);
void syscall_log_row_free(struct syscall_log_row *row);

/* Structure to track registered syscall hooks */
struct kernel_syscall_hook {
    struct syscall_hook hook;     /* The hook configuration */
    struct hlist_node hlist;      /* For tracking in main hash table */
    struct hlist_node name_hlist; /* For tracking in name-based hash table */
    bool in_use;                  /* Whether this slot is used */
    bool match_all;               /* on_all with nothing to check per call but
                                   * enabled and the return-value filter */
    struct rcu_head rcu;          /* For RCU freeing */
    char normalized_name[SYSCALL_NAME_MAX_LEN]; /* Cached normalized syscall name */
    u32 normalized_name_hash;     /* Cached full hash of normalized_name */
    u16 normalized_name_len;      /* Cached length of normalized_name */
    struct work_struct unregister_work;
};

/* Global variables - defined in syscalls_hc.c */
extern struct hlist_head syscall_hook_table[1024];
extern spinlock_t syscall_hook_lock;

bool portalcall_fastpath_register_magic(u32 user_magic);
void portalcall_fastpath_set_enabled(bool enabled);
bool portalcall_fastpath_is_enabled(void);
bool portalcall_fastpath_should_skip(bool is_sendto,
                                     int argc,
                                     const unsigned long args[]);

/*
 * args[] holds the addresses of the syscall wrapper's parameters. The kernel
 * declares each one (__SC_LONG) as a long, or as a long long if its type is
 * one: on a 32-bit kernel, 8 bytes for a loff_t or u64 and 4 for the rest.
 * Which ones are 8 bytes there is struct syscall_name_info.wide_args.
 */

/* An argument that is not wide: a pointer, an fd, a size. */
static inline unsigned long igloo_syscall_arg_value(const unsigned long args[],
                                                    int index)
{
    unsigned long arg_slot;

    if (!args || index < 0 || index >= IGLOO_SYSCALL_MAXARGS) {
        return 0;
    }

    arg_slot = args[index];
    if (!arg_slot || IS_ERR_VALUE(arg_slot)) {
        return 0;
    }

    return get_unaligned((unsigned long *)arg_slot);
}

/* The whole of an argument. wide: a bit per argument, from wide_args. */
static inline u64 igloo_syscall_arg_value64(const unsigned long args[],
                                            int index, u8 wide)
{
#if BITS_PER_LONG == 32
    if (wide & (1 << index)) {
        unsigned long slot = args[index];

        return slot && !IS_ERR_VALUE(slot) ? get_unaligned((u64 *)slot) : 0;
    }
#endif
    return igloo_syscall_arg_value(args, index);
}

static inline void igloo_syscall_arg_set(const unsigned long args[],
                                         int index, u8 wide, u64 value)
{
    unsigned long slot = args[index];

    if (!slot || IS_ERR_VALUE(slot))
        return;
#if BITS_PER_LONG == 32
    if (wide & (1 << index)) {
        put_unaligned(value, (u64 *)slot);
        return;
    }
#endif
    put_unaligned((unsigned long)value, (unsigned long *)slot);
}

/* Unregister a syscall hook using its pointer */
int unregister_syscall_hook(struct kernel_syscall_hook *hook_ptr);

int syscalls_hc_init(void);

#include <linux/slab.h>

#define MAX_SAFE_ALLOC 4096 // Typical PATH_MAX limit

/* Slots in struct igloo_user_strs: one per syscall argument, plus the return
 * value (a string filter on the return value treats it as a user pointer). */
#define IGLOO_USTR_RETVAL_SLOT IGLOO_SYSCALL_MAXARGS
#define IGLOO_USTR_SLOTS (IGLOO_SYSCALL_MAXARGS + 1)

/*
 * A guest string argument, copied from user memory once per syscall BEFORE the
 * hook lists are walked under rcu_read_lock() (strncpy_from_user() can fault
 * and sleep, which is not allowed inside an RCU read-side section). The string
 * filters below then compare against this copy and never touch user memory.
 */
struct igloo_user_str {
    char *buf;   /* copied bytes; NULL if this slot was not copied */
    u32 cap;     /* bytes requested (the most any filter on this slot needs) */
    s32 len;     /* strlen() if a NUL was found within cap, else -1 */
    u32 avail;   /* bytes readable from the start of the string (<= cap) */
};

struct igloo_user_strs {
    struct igloo_user_str s[IGLOO_USTR_SLOTS];
};

static inline bool str_filter_type(enum value_filter_type t)
{
    return t == SYSCALLS_HC_FILTER_STR_EXACT ||
           t == SYSCALLS_HC_FILTER_STR_STARTSWITH ||
           t == SYSCALLS_HC_FILTER_STR_ENDSWITH ||
           t == SYSCALLS_HC_FILTER_STR_CONTAINS ||
           t == SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH;
}

static inline bool str_filter_valid(const struct value_filter *f)
{
    return f->enabled && str_filter_type(f->type) && f->pattern &&
           f->pattern_len > 0 && f->pattern_len < MAX_SAFE_ALLOC;
}

/* How many bytes of the guest string a filter looks at. These match what the
 * filters read from user memory before they were changed to work on a copy:
 * exact reads len+1 (pattern plus the terminating NUL), startswith reads len,
 * endswith/contains read up to MAX_SAFE_ALLOC. */
static inline u32 str_filter_need(const struct value_filter *f)
{
    switch (f->type) {
    case SYSCALLS_HC_FILTER_STR_EXACT:      return f->pattern_len + 1;
    case SYSCALLS_HC_FILTER_STR_STARTSWITH:
    case SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH: return f->pattern_len;
    default:                                return MAX_SAFE_ALLOC;
    }
}

static inline bool syscall_hook_has_str_filter(const struct syscall_hook *h)
{
    int i;

    for (i = 0; i < IGLOO_SYSCALL_MAXARGS; i++) {
        if (str_filter_valid(&h->arg_filters[i]))
            return true;
    }
    return str_filter_valid(&h->retval_filter);
}

/* The hook's scope applies: see scope_filter_explicit. */
static inline bool syscall_hook_scoped(const struct syscall_hook *h)
{
    return h->scope_filter_enabled && (!h->on_all || h->scope_filter_explicit);
}

/* For kernel_syscall_hook.match_all */
static inline bool syscall_hook_matches_all(const struct syscall_hook *h)
{
    int i;

    if (!h->on_all || h->pid_filter_enabled || h->comm_filter_enabled ||
        syscall_hook_scoped(h))
        return false;
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS; i++) {
        if (h->arg_filters[i].enabled)
            return false;
    }
    return true;
}

/*
 * Copy up to s->cap bytes of the user string at uptr into s->buf. Copies page
 * by page and stops after the page that holds the NUL, so it reads exactly the
 * pages strncpy_from_user() would. May fault and sleep: call it only outside
 * RCU / atomic sections.
 */
static inline void igloo_user_str_fetch(struct igloo_user_str *s, unsigned long uptr)
{
    u32 done = 0;

    s->len = -1;
    s->avail = 0;
    while (done < s->cap) {
        unsigned long at = uptr + done;
        u32 chunk = min_t(u32, s->cap - done, PAGE_SIZE - (at & ~PAGE_MASK));
        char *nul;

        if (copy_from_user(s->buf + done, (const void __user *)at, chunk))
            break;
        nul = memchr(s->buf + done, '\0', chunk);
        if (nul) {
            s->len = nul - s->buf;
            done = s->len;
            break;
        }
        done += chunk;
    }
    s->avail = done;
}

/* The filters. Each one gives the same answer the old strncpy_from_user()
 * version gave for the same guest memory. */
static inline bool check_str_exact(const struct igloo_user_str *s, const char *pattern, int len)
{
    /* old: strncpy_from_user(buf, p, len + 1) == len && memcmp */
    return s->len == len && memcmp(s->buf, pattern, len) == 0;
}

static inline bool check_str_startswith(const struct igloo_user_str *s, const char *pattern, int len)
{
    /* old: strncpy_from_user(buf, p, len) == len (len readable non-NUL bytes) && memcmp */
    u32 have = s->len >= 0 ? (u32)s->len : s->avail;

    return have >= (u32)len && memcmp(s->buf, pattern, len) == 0;
}

/* old: ret = strncpy_from_user(buf, p, MAX_SAFE_ALLOC): the string length if
 * the NUL came first, MAX_SAFE_ALLOC if that many non-NUL bytes were read,
 * -EFAULT otherwise. */
static inline long str_bounded_len(const struct igloo_user_str *s)
{
    if (s->len >= 0)
        return s->len;
    return s->avail >= MAX_SAFE_ALLOC ? MAX_SAFE_ALLOC : -1;
}

static inline bool check_str_endswith(const struct igloo_user_str *s, const char *pattern, int len)
{
    long n = str_bounded_len(s);

    return n >= len && memcmp(s->buf + n - len, pattern, len) == 0;
}

static inline bool check_str_contains(const struct igloo_user_str *s, const char *pattern, int len)
{
    long n = str_bounded_len(s);

    return n >= len && strnstr(s->buf, pattern, n) != NULL;
}

/* Normalize syscall names by removing common prefixes like 'sys_', '_sys_', 'compat_sys_' */
static inline const char *normalize_syscall_name(const char *name)
{
    if (!name)
        return NULL;
        
    /* Skip leading underscores (e.g. _sys_) */
    while (*name == '_')
        name++;
        
    /* Check for 'sys_' prefix */
    if (strncmp(name, "sys_", 4) == 0)
        return name + 4;
        
    /* Check for 'compat_sys_' prefix */
    if (strncmp(name, "compat_sys_", 11) == 0)
        return name + 11;
    
    /* Check for other arch-specific prefixes */
    if (strncmp(name, "arm64_sys_", 10) == 0)
        return name + 10;
    
    if (strncmp(name, "riscv_sys_", 10) == 0)
        return name + 10;
        
    return name;
}

/* Hash a syscall name for lookups - normalizes the name first */
static inline u32 syscall_name_hash(const char *str)
{
    const char *normalized;
    if (!str)
        return 0;
    
    // First normalize the syscall name to handle various prefixes
    normalized = normalize_syscall_name(str);
    
    return full_name_hash(NULL, normalized, strlen(normalized));
}

/* Hash a syscall name for lookups - normalizes the name first */
static inline u32 syscall_normalized_name_hash(const char *str)
{
    if (!str)
        return 0;
    
    return full_name_hash(NULL, str, strlen(str));
}

#endif /* _SYSCALLS_HC_H */

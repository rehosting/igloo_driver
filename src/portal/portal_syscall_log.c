/*
 * Guest-built syscall log rows.
 *
 * Penguin's syscall logger records, for every logged syscall, the process
 * name, one string per argument and the return value. Collecting those from
 * the host costs a portal round trip per piece (READ_PROCARGV for the name,
 * READ_FDS for each fd argument, READ_STR when the string is not resident),
 * on top of the event itself. A hook registered with syscall_hook.log_row has
 * the guest render the same strings here, in the syscall's own (sleepable)
 * context, and pass them with the event: one exit per logged syscall.
 *
 * The host decides how each argument is rendered. It sends a
 * struct syscall_log_spec per syscall name (HYPER_OP_SYSCALL_LOG_SPEC) the
 * first time an event for that name arrives with SYSCALL_LOG_ROW_NOSPEC. The
 * rendering below matches the host logger's own, byte for byte; where it
 * cannot (a row over SYSCALL_LOG_ROW_MAX, an argv[0] longer than one chunk),
 * the event carries SYSCALL_LOG_ROW_FALLBACK and the host collects the row
 * itself, as before.
 */
#include "portal_internal.h"
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs_struct.h>
#include <linux/dcache.h>
#include <linux/fcntl.h>
#include <linux/uaccess.h>
#include <linux/rculist.h>
#include <linux/compat.h>

/*
 * Specs are immutable once published and never freed: a row being built may
 * sleep while it uses one. A spec sent again for the same name replaces the
 * old one in the table, and the old one is leaked; Penguin sends a name at
 * most twice, and at most SYSCALL_LOG_SPEC_MAX specs are ever accepted.
 */
struct kernel_syscall_log_spec {
    struct syscall_log_spec spec;
    u32 hash;
    struct hlist_node node;
};

#define SYSCALL_LOG_SPEC_BITS 8
#define SYSCALL_LOG_SPEC_MAX 2048
static DEFINE_HASHTABLE(syscall_log_specs, SYSCALL_LOG_SPEC_BITS);
static DEFINE_SPINLOCK(syscall_log_spec_lock);
static int syscall_log_spec_count;

/* HYPER_OP_SYSCALL_LOG_SPEC: the data is one struct syscall_log_spec. It
 * replaces any earlier spec for the same name. Reply WRITE_OK, or WRITE_FAIL
 * if it is malformed or memory is short. */
void handle_op_syscall_log_spec(portal_region *mem_region)
{
    const struct syscall_log_spec *in = (const void *)PORTAL_DATA(mem_region);
    struct kernel_syscall_log_spec *ks, *old;
    u32 hash;
    int i;

    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
    if (mem_region->header.size < sizeof(*in) || in->nargs > IGLOO_SYSCALL_MAXARGS ||
        strnlen(in->name, SYSCALL_NAME_MAX_LEN) == SYSCALL_NAME_MAX_LEN)
        return;

    ks = kzalloc(sizeof(*ks), GFP_KERNEL);
    if (!ks)
        return;
    memcpy(&ks->spec, in, sizeof(*in));
    for (i = 0; i < IGLOO_SYSCALL_MAXARGS; i++) {
        ks->spec.pre[i][SYSCALL_LOG_PRE_MAX - 1] = '\0';
        ks->spec.suf[i][SYSCALL_LOG_SUF_MAX - 1] = '\0';
        if (ks->spec.kinds[i] > SYSCALL_LOG_UNSUPPORTED)
            ks->spec.kinds[i] = SYSCALL_LOG_UNSUPPORTED;
        if (ks->spec.path_arg[i] < 0 || ks->spec.path_arg[i] >= (s32)ks->spec.nargs)
            ks->spec.path_arg[i] = -1;
    }
    hash = syscall_normalized_name_hash(ks->spec.name);
    ks->hash = hash;

    spin_lock(&syscall_log_spec_lock);
    if (syscall_log_spec_count >= SYSCALL_LOG_SPEC_MAX) {
        spin_unlock(&syscall_log_spec_lock);
        kfree(ks);
        return;
    }
    syscall_log_spec_count++;
    hash_for_each_possible(syscall_log_specs, old, node, hash) {
        if (old->hash == hash && strcmp(old->spec.name, ks->spec.name) == 0) {
            hlist_replace_rcu(&old->node, &ks->node);
            spin_unlock(&syscall_log_spec_lock);
            mem_region->header.op = HYPER_RESP_WRITE_OK;
            return;
        }
    }
    hash_add_rcu(syscall_log_specs, &ks->node, hash);
    spin_unlock(&syscall_log_spec_lock);
    mem_region->header.op = HYPER_RESP_WRITE_OK;
}

/* The spec for a name, or NULL. Specs are never freed (see above). */
static const struct syscall_log_spec *syscall_log_spec_get(const char *name, u32 hash)
{
    struct kernel_syscall_log_spec *ks;
    const struct syscall_log_spec *found = NULL;

    rcu_read_lock();
    hash_for_each_possible_rcu(syscall_log_specs, ks, node, hash) {
        if (ks->hash == hash && strcmp(ks->spec.name, name) == 0) {
            found = &ks->spec;
            break;
        }
    }
    rcu_read_unlock();
    return found;
}

/* ---- row buffer ---- */

struct row_writer {
    char *buf;
    u32 len;
    bool overflow;
};

static void rw_put(struct row_writer *w, const char *s, size_t n)
{
    if (w->overflow || n > SYSCALL_LOG_ROW_MAX - w->len) {
        w->overflow = true;
        return;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
}

static void rw_puts(struct row_writer *w, const char *s)
{
    rw_put(w, s, strlen(s));
}

static void rw_putc(struct row_writer *w, char c)
{
    rw_put(w, &c, 1);
}

/* Python's f"{v:#x}" of an unsigned value: 0x0, 0x1f, ... */
static void rw_hex(struct row_writer *w, unsigned long v)
{
    char tmp[24];

    snprintf(tmp, sizeof(tmp), "0x%lx", v);
    rw_puts(w, tmp);
}

/* ... and of a signed one: -0x5 */
static void rw_shex(struct row_writer *w, long v)
{
    if (v < 0) {
        rw_putc(w, '-');
        rw_hex(w, -(unsigned long)v);
    } else {
        rw_hex(w, v);
    }
}

/* ---- guest reads, matching the host's ---- */

/*
 * The host's mem.read_str(): 4 KiB-aligned pieces (the host's own page size,
 * whatever the guest's), at most SYSCALL_LOG_STR_MAX bytes, stopping at the
 * NUL, the cap, or the first piece that cannot be read. Returns the length;
 * the bytes are in dst (not NUL-terminated).
 */
#define HOST_STR_PAGE 4096
#define HOST_STR_CHUNK (4096 - 48)     /* the host's PORTAL_CHUNK_SIZE */
static size_t read_user_str(char *dst, unsigned long uptr)
{
    size_t total = 0;

    while (total < SYSCALL_LOG_STR_MAX) {
        unsigned long at = uptr + total;
        size_t chunk = min_t(size_t, HOST_STR_PAGE - (at & (HOST_STR_PAGE - 1)),
                             SYSCALL_LOG_STR_MAX - total);
        long n;

        chunk = min_t(size_t, chunk, HOST_STR_CHUNK);
        n = strncpy_from_user(dst + total, (const char __user *)at, chunk);
        if (n < 0)
            break;
        total += n;
        if ((size_t)n < chunk)
            break;      /* found the NUL */
    }
    return total;
}

/*
 * The host's osi.get_fd_name(fd): the path READ_FDS reports for exactly this
 * fd, or NULL ("[???]"). READ_FDS skips an fd whose d_path() fails and gives
 * up on one whose path does not fit its reply, so the same cases are NULL.
 */
static const char *fd_path(int fd, char *pathbuf)
{
    /* READ_FDS' reply: header, max_fds entries, then the strings */
    const size_t max_fds = (CHUNK_SIZE / 2) / sizeof(struct osi_fd_entry);
    const size_t strings_at = sizeof(struct osi_result_header) +
                              max_fds * sizeof(struct osi_fd_entry);
    struct file *file = NULL;
    struct path pwd;
    char *p;

    if (fd == AT_FDCWD) {
        task_lock(current);
        if (!current->fs) {
            task_unlock(current);
            return NULL;
        }
        get_fs_pwd(current->fs, &pwd);
        task_unlock(current);
        p = d_path(&pwd, pathbuf, PATH_MAX);
        path_put(&pwd);
        if (IS_ERR(p) || sizeof(struct osi_result_header) + sizeof(struct osi_fd_entry) +
                         strlen(p) + 1 > CHUNK_SIZE)
            return NULL;
        return p;
    }
    if (fd < 0)
        return NULL;

    {
        struct files_struct *files;
        struct fdtable *fdt;

        task_lock(current);
        files = current->files;
        if (files) {
            spin_lock(&files->file_lock);
            fdt = files_fdtable(files);
            if ((unsigned int)fd < fdt->max_fds && fdt->fd[fd]) {
                file = fdt->fd[fd];
                get_file(file);
            }
            spin_unlock(&files->file_lock);
        }
        task_unlock(current);
    }
    if (!file)
        return NULL;
    p = d_path(&file->f_path, pathbuf, PATH_MAX);
    fput(file);
    if (IS_ERR(p) || strings_at + strlen(p) + 1 > CHUNK_SIZE)
        return NULL;
    return p;
}

static void put_esc(struct row_writer *w, const char *s0, size_t n, char quote);

/*
 * The host's procname: argv[0] from osi.get_args() (READ_PROCARGV), or
 * "[none]" when the argv area is missing or its first chunk cannot be read.
 * Returns false when argv[0] runs past the first chunk (host renders it).
 */
static bool put_procname(struct row_writer *w, char *tmp)
{
    struct mm_struct *mm = get_task_mm(current);
    unsigned long total;
    size_t len;
    char *nul;

    if (!mm || !mm->arg_start || mm->arg_end <= mm->arg_start)
        goto none;
    total = mm->arg_end - mm->arg_start;
    len = min_t(size_t, total, CHUNK_SIZE);
    if (copy_from_user(tmp, (const void __user *)mm->arg_start, len))
        goto none;
    mmput(mm);
    nul = memchr(tmp, '\0', len);
    if (!nul && len < total)
        return false;
    put_esc(w, tmp, nul ? nul - tmp : len, 0);
    return true;
none:
    if (mm)
        mmput(mm);
    rw_puts(w, "[none]");
    return true;
}

/*
 * Length of the valid UTF-8 sequence at s[0..n), or 0 if there is none
 * (Unicode's well-formed table, as Python's strict decoder: no overlong
 * forms, no surrogates, nothing past U+10FFFF). *cp gets the code point.
 */
static size_t utf8_seq(const unsigned char *s, size_t n, u32 *cp)
{
    unsigned char c = s[0], lo = 0x80, hi = 0xbf;
    size_t len, i;
    u32 v;

    if (c >= 0xc2 && c <= 0xdf) {
        len = 2; v = c & 0x1f;
    } else if (c >= 0xe0 && c <= 0xef) {
        len = 3; v = c & 0x0f;
        if (c == 0xe0) lo = 0xa0;
        if (c == 0xed) hi = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
        len = 4; v = c & 0x07;
        if (c == 0xf0) lo = 0x90;
        if (c == 0xf4) hi = 0x8f;
    } else {
        return 0;
    }
    if (n < len || s[1] < lo || s[1] > hi)
        return 0;
    for (i = 1; i < len; i++) {
        if (i > 1 && (s[i] < 0x80 || s[i] > 0xbf))
            return 0;
        v = (v << 6) | (s[i] & 0x3f);
    }
    *cp = v;
    return len;
}

static void rw_xesc(struct row_writer *w, unsigned int c)
{
    static const char hex[] = "0123456789abcdef";
    char esc[4] = { '\\', 'x', hex[(c >> 4) & 0xf], hex[c & 0xf] };

    rw_put(w, esc, 4);
}

/*
 * The row's escape for a guest string (see syscalls_hc.h): valid UTF-8 kept,
 * controls and backslash escaped, quote (if nonzero) escaped, other bytes
 * \xNN. The host's escape_guest_str() is the same function.
 */
static void put_esc(struct row_writer *w, const char *s0, size_t n, char quote)
{
    const unsigned char *s = (const unsigned char *)s0;
    size_t i = 0, run = 0;

    while (i < n) {
        unsigned char c = s[i];
        size_t len;
        u32 cp = 0;

        if (c >= 0x20 && c < 0x7f && c != '\\' && c != (unsigned char)quote) {
            i++;
            run++;
            continue;
        }
        if (c >= 0x80) {
            len = utf8_seq(s + i, n - i, &cp);
            if (len && cp >= 0xa0) {
                i += len;
                run += len;
                continue;
            }
        } else {
            len = 0;
        }
        rw_put(w, s0 + i - run, run);
        run = 0;
        if (len) {                  /* U+0080..U+009F */
            rw_xesc(w, cp);
            i += len;
            continue;
        }
        if (c == '\\' || (quote && c == (unsigned char)quote)) {
            rw_putc(w, '\\');
            rw_putc(w, c);
        } else if (c == '\t') {
            rw_puts(w, "\\t");
        } else if (c == '\n') {
            rw_puts(w, "\\n");
        } else if (c == '\r') {
            rw_puts(w, "\\r");
        } else {
            rw_xesc(w, c);          /* C0, DEL, or not valid UTF-8 */
        }
        i++;
    }
    rw_put(w, s0 + i - run, run);
}

/* A string array element, quoted as Python's repr() picks its quote. */
static void put_quoted(struct row_writer *w, const char *s, size_t n)
{
    char q = (memchr(s, '\'', n) && !memchr(s, '"', n)) ? '"' : '\'';

    rw_putc(w, q);
    put_esc(w, s, n, q);
    rw_putc(w, q);
}

/* Slot i of a user array of pointers: 32-bit for a compat task. */
static int get_user_uptr(unsigned long uptr, int i, unsigned long *p)
{
#ifdef CONFIG_COMPAT
    if (in_compat_syscall()) {
        compat_uptr_t cp;

        if (get_user(cp, (compat_uptr_t __user *)(uptr + i * sizeof(compat_uptr_t))))
            return -EFAULT;
        *p = (unsigned long)compat_ptr(cp);
        return 0;
    }
#endif
    return get_user(*p, (unsigned long __user *)(uptr + i * sizeof(unsigned long)));
}

/* Pointers up to the first NULL or unreadable slot, at most
 * SYSCALL_LOG_STRV_MAX, each read with read_user_str(); ", ..." if the slot
 * after the last one shown is readable and not NULL. */
static void put_strv(struct row_writer *w, unsigned long uptr, char *tmp)
{
    int i;

    rw_putc(w, '[');
    for (i = 0; i < SYSCALL_LOG_STRV_MAX; i++) {
        unsigned long p = 0;
        size_t n;

        if (get_user_uptr(uptr, i, &p) || !p)
            break;
        if (i)
            rw_puts(w, ", ");
        n = read_user_str(tmp, p);
        put_quoted(w, tmp, n);
    }
    if (i == SYSCALL_LOG_STRV_MAX) {
        unsigned long p = 0;

        if (!get_user_uptr(uptr, i, &p) && p)
            rw_puts(w, ", ...");
    }
    rw_putc(w, ']');
}

void syscall_log_row_free(struct syscall_log_row *row)
{
    kfree(row->buf);
    row->buf = NULL;
    row->len = 0;
    row->built = false;
}

/*
 * Build the row for ev (args, retval, syscall_name) into row. Sleeps.
 * row->status is OK, NOSPEC or FALLBACK.
 */
void syscall_log_row_build(struct syscall_log_row *row, const char *normsc,
                           u32 name_hash, const struct syscall_event *ev)
{
    const struct syscall_log_spec *spec;
    struct row_writer w = { 0 };
    char *tmp = NULL;
    u32 i;

    syscall_log_row_free(row);
    row->built = true;
    row->retval = ev->retval;
    row->status = SYSCALL_LOG_ROW_FALLBACK;

    if (!normsc)
        return;
    spec = syscall_log_spec_get(normsc, name_hash);
    if (!spec) {
        row->status = SYSCALL_LOG_ROW_NOSPEC;
        return;
    }
    for (i = 0; i < spec->nargs; i++)
        if (spec->kinds[i] == SYSCALL_LOG_UNSUPPORTED)
            return;

    /* scratch: big enough for a string, a path or an argv chunk */
    BUILD_BUG_ON(PATH_MAX > PAGE_SIZE || SYSCALL_LOG_STR_MAX > PAGE_SIZE);
    tmp = (char *)__get_free_page(GFP_KERNEL);
    if (!tmp)
        return;
    w.buf = kmalloc(SYSCALL_LOG_ROW_MAX, GFP_KERNEL);
    if (!w.buf)
        goto out;

    if (!put_procname(&w, tmp))
        goto fail;
    rw_putc(&w, '\0');

    for (i = 0; i < spec->nargs; i++) {
        unsigned long v = (unsigned long)ev->args[i];

        rw_puts(&w, spec->pre[i]);
        switch (spec->kinds[i]) {
        case SYSCALL_LOG_FD: {
            const char *path = fd_path((int)(u32)v, tmp);

            rw_hex(&w, v);
            rw_putc(&w, '(');
            if (path && *path)
                put_esc(&w, path, strlen(path), 0);
            else
                rw_puts(&w, "[???]");
            rw_putc(&w, ')');
            break;
        }
        case SYSCALL_LOG_DFD: {
            int fd = (int)(u32)v;
            s32 pa = spec->path_arg[i];
            const char *path;
            char c = 0;

            if (fd == AT_FDCWD)
                rw_puts(&w, "AT_FDCWD");
            else
                rw_hex(&w, v);
            /* an absolute path doesn't use the fd: no lookup */
            if (pa >= 0 && ev->args[pa] &&
                !get_user(c, (const char __user *)(unsigned long)ev->args[pa]) && c == '/')
                break;
            path = fd_path(fd, tmp);
            rw_putc(&w, '(');
            if (path && *path)
                put_esc(&w, path, strlen(path), 0);
            else
                rw_puts(&w, "[???]");
            rw_putc(&w, ')');
            break;
        }
        case SYSCALL_LOG_STR:
            if (!v) {
                rw_puts(&w, "[NULL]");
                break;
            }
            rw_hex(&w, v);
            rw_puts(&w, "(\"");
            put_esc(&w, tmp, read_user_str(tmp, v), '"');
            rw_puts(&w, "\")");
            break;
        case SYSCALL_LOG_STRV:
            if (!v) {
                rw_puts(&w, "[NULL]");
                break;
            }
            rw_hex(&w, v);
            rw_putc(&w, '(');
            put_strv(&w, v, tmp);
            rw_putc(&w, ')');
            break;
        case SYSCALL_LOG_PTR:
            if (!v) {
                rw_puts(&w, "[NULL]");
                break;
            }
            rw_hex(&w, v);
            rw_puts(&w, spec->suf[i]);
            break;
        default:
            rw_hex(&w, v);
            break;
        }
        rw_putc(&w, '\0');
    }
    /* -4095..-1 is an error; anything below is a value (an address, on a
     * 32-bit guest) and prints unsigned. The host names known errnos. */
    if (ev->retval < -4095)
        rw_hex(&w, (unsigned long)ev->retval);
    else
        rw_shex(&w, ev->retval);
    if (w.overflow)
        goto fail;

    row->buf = w.buf;
    row->len = w.len;
    row->status = SYSCALL_LOG_ROW_OK;
    goto out;
fail:
    kfree(w.buf);
out:
    free_page((unsigned long)tmp);
}

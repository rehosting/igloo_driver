/*
 * Guest-captured syscall log records.
 *
 * Penguin's syscall logger records, for every logged syscall, the process
 * name, one string per argument and the return value. Collecting those from
 * the host costs a portal round trip per piece (READ_PROCARGV for the name,
 * READ_FDS for each fd argument, READ_STR when the string is not resident),
 * on top of the event itself. A hook registered with syscall_hook.log_row has
 * the guest capture the raw pieces here, in the syscall's own (sleepable)
 * context, as one binary record (format: syscalls_hc.h). The host renders
 * the row from it. A read_only hook's record needs no exit at all: it goes to
 * the log ring (igloo_ring.c).
 *
 * The host decides what to capture for each argument. It sends a
 * struct syscall_log_spec per syscall name (HYPER_OP_SYSCALL_LOG_SPEC) the
 * first time an event for that name arrives with SYSCALL_LOG_ROW_NOSPEC.
 * Where a capture would not render exactly as the host's own collection does
 * (a record over SYSCALL_LOG_ROW_MAX, an argv[0] longer than one chunk), the
 * event carries SYSCALL_LOG_ROW_FALLBACK and the host collects the row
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
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include "igloo_ring.h"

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

/* ---- record buffer ---- */

struct rec_writer {
    u8 *buf;
    u32 len;
    u32 nblobs;
    bool overflow;
};

static u8 *rec_room(struct rec_writer *w, size_t n)
{
    u8 *p;

    if (w->overflow || n > SYSCALL_LOG_ROW_MAX - w->len) {
        w->overflow = true;
        return NULL;
    }
    p = w->buf + w->len;
    w->len += n;
    return p;
}

static void rec_blob(struct rec_writer *w, u8 arg, u8 kind, const void *data, size_t n)
{
    u8 *p;

    if (n > 0xffff) {
        w->overflow = true;
        return;
    }
    p = rec_room(w, 4 + n);
    if (!p)
        return;
    p[0] = arg;
    p[1] = kind;
    put_unaligned_le16(n, p + 2);
    if (n)
        memcpy(p + 4, data, n);
    w->nblobs++;
}

static void rec_header(u8 *hdr, u16 type, const struct syscall_event *ev)
{
    put_unaligned_le16(IGLOO_REC_MAGIC_VER, hdr);
    put_unaligned_le16(type, hdr + 2);
    put_unaligned_le64(ev->time_ns, hdr + 16);
    put_unaligned_le32(ev->tgid, hdr + 24);
    put_unaligned_le32((u32)ev->pid, hdr + 28);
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

/* The subscription ID (u64), then five little-endian u16 lengths followed
 * by filename, argv, envp, proc and parent. Reuse the portal encoders
 * (including compat, per-string and per-array limits, parent lookup by
 * global tgid and native OSI layout).
 * Never treat a syscall argument as a trusted kernel pointer. */
static bool exec_field(struct rec_writer *w, u8 *length, const void *data, size_t len)
{
    u8 *p;

    /* Fit even the smallest configured ring. Larger events use the live hook. */
    if (len > 4096 - w->len)
        return false;
    p = rec_room(w, len);
    if (!p)
        return false;
    put_unaligned_le16(len, length);
    memcpy(p, data, len);
    return true;
}

bool exec_record_emit(const struct syscall_event *ev, const char *name, bool flush)
{
    struct rec_writer w = { 0 };
    portal_region *tmp;
    u8 *lengths;
    size_t n;
    int at, i;
    bool sent = false;

    if (!name || (strcmp(name, "execve") && strcmp(name, "execveat")))
        return false;
    at = !strcmp(name, "execveat");
    if (ev->argc < (at ? 5 : 3))
        return false;
    tmp = (portal_region *)__get_free_page(GFP_KERNEL);
    if (!tmp)
        return false;
    w.buf = kzalloc(4096, GFP_KERNEL);
    if (!w.buf)
        goto out;
    w.len = IGLOO_REC_HDR_LEN + IGLOO_REC_EXEC_LEN;
    put_unaligned_le64(ev->subscription_id, w.buf + IGLOO_REC_HDR_LEN);
    lengths = w.buf + IGLOO_REC_HDR_LEN + 8;
    n = ev->args[at] ? read_user_str((char *)tmp, ev->args[at]) : 0;
    /* Leave AT_EMPTY_PATH to the original get_fd_name path. */
    if ((at && !n && (ev->args[4] & AT_EMPTY_PATH)) ||
        !exec_field(&w, lengths, tmp, n))
        goto out;
    for (i = 1; i <= 2; i++) {
        tmp->header.addr = ev->args[at + i];
        portal_read_ptr_array(tmp, true);
        if (!exec_field(&w, lengths + 2 * i, PORTAL_DATA(tmp), tmp->header.size))
            goto out;
    }
    tmp->header.pid = CURRENT_PID_NUM;
    for (i = 3; i <= 4; i++) {
        struct osi_proc *proc = (struct osi_proc *)PORTAL_DATA(tmp);

        memset(proc, 0, sizeof(*proc));
        handle_op_osi_proc(tmp);
        if (tmp->header.op != HYPER_RESP_READ_OK ||
            !exec_field(&w, lengths + 2 * i, proc, tmp->header.size))
            goto out;
        tmp->header.pid = proc->ppid;
    }
    w.len = ALIGN(w.len, 8);
    rec_header(w.buf, IGLOO_REC_EXEC, ev);
    put_unaligned_le32(w.len, w.buf + 4);
    /* igloo_rec_emit_snapshot stamps the seq. */
    igloo_rec_emit_snapshot(w.buf, w.len, flush ? IGLOO_DELIVERY_FLUSH : IGLOO_DELIVERY_RING);
    sent = true;
out:
    kfree(w.buf);
    free_page((unsigned long)tmp);
    return sent;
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

/*
 * The host's procname: argv[0] from osi.get_args() (READ_PROCARGV), or
 * "[none]" when the argv area is missing or its first chunk cannot be read.
 * Returns false when argv[0] runs past the first chunk (host renders it).
 */
static bool put_procname(struct rec_writer *w, char *tmp)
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
    rec_blob(w, IGLOO_BLOB_ARG_TASK, IGLOO_BLOB_PROCNAME, tmp, nul ? nul - tmp : len);
    return true;
none:
    if (mm)
        mmput(mm);
    rec_blob(w, IGLOO_BLOB_ARG_TASK, IGLOO_BLOB_PROCNAME_NONE, NULL, 0);
    return true;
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
 * SYSCALL_LOG_STRV_MAX, each read with read_user_str(); STRV_MORE if the
 * slot after the last one shown is readable and not NULL. */
static void put_strv(struct rec_writer *w, u8 arg, unsigned long uptr, char *tmp)
{
    int i;

    for (i = 0; i < SYSCALL_LOG_STRV_MAX; i++) {
        unsigned long p = 0;

        if (get_user_uptr(uptr, i, &p) || !p)
            break;
        rec_blob(w, arg, IGLOO_BLOB_STRV_ELEM, tmp, read_user_str(tmp, p));
    }
    if (i == SYSCALL_LOG_STRV_MAX) {
        unsigned long p = 0;

        if (!get_user_uptr(uptr, i, &p) && p)
            rec_blob(w, arg, IGLOO_BLOB_STRV_MORE, NULL, 0);
    }
}

static void put_fd(struct rec_writer *w, u8 arg, int fd, char *tmp)
{
    const char *path = fd_path(fd, tmp);

    if (path && *path)
        rec_blob(w, arg, IGLOO_BLOB_FD, path, strlen(path));
    else
        rec_blob(w, arg, IGLOO_BLOB_FD_NONE, NULL, 0);
}

/* ---- text rows: a spec with name_id 0 (the text-row ABI, unchanged) ---- */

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
static void rw_hex(struct row_writer *w, u64 v)
{
    char tmp[24];

    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)v);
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

static void put_esc(struct row_writer *w, const char *s0, size_t n, char quote);

/*
 * The host's procname: argv[0] from osi.get_args() (READ_PROCARGV), or
 * "[none]" when the argv area is missing or its first chunk cannot be read.
 * Returns false when argv[0] runs past the first chunk (host renders it).
 */
static bool put_procname_text(struct row_writer *w, char *tmp)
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

/* Pointers up to the first NULL or unreadable slot, at most
 * SYSCALL_LOG_STRV_MAX, each read with read_user_str(); ", ..." if the slot
 * after the last one shown is readable and not NULL. */
static void put_strv_text(struct row_writer *w, unsigned long uptr, char *tmp)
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

/* Build ev's text row for spec into row, as before records. Sleeps.
 * row->status stays FALLBACK unless the row is built. */
static void syscall_log_text_build(struct syscall_log_row *row,
                                   const struct syscall_log_spec *spec,
                                   const struct syscall_event *ev)
{
    struct row_writer w = { 0 };
    char *tmp = NULL;
    u32 i;

    row->text = true;

    /* scratch: big enough for a string, a path or an argv chunk */
    BUILD_BUG_ON(PATH_MAX > PAGE_SIZE || SYSCALL_LOG_STR_MAX > PAGE_SIZE);
    tmp = (char *)__get_free_page(GFP_KERNEL);
    if (!tmp)
        return;
    w.buf = kmalloc(SYSCALL_LOG_ROW_MAX, GFP_KERNEL);
    if (!w.buf)
        goto out;

    if (!put_procname_text(&w, tmp))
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
            put_strv_text(&w, v, tmp);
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
            rw_hex(&w, ev->args[i]);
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

void syscall_log_row_free(struct syscall_log_row *row)
{
    kfree(row->buf);
    row->buf = NULL;
    row->len = 0;
    row->built = false;
    row->text = false;
}

/*
 * Build the record for ev (args, retval, syscall_name, identity) into row,
 * or its text row if the spec has name_id 0 (row->text). Sleeps.
 * row->status is OK, NOSPEC or FALLBACK. The record's seq and ID
 * are left 0: syscall_log_rec_finish() fills them in for each delivery.
 */
void syscall_log_row_build(struct syscall_log_row *row, const char *normsc,
                           u32 name_hash, const struct syscall_event *ev)
{
    const struct syscall_log_spec *spec;
    struct rec_writer w = { 0 };
    char *tmp = NULL;
    u8 *hdr, *body;
    size_t cl;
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
    /* name_id 0: a host that reads text rows (syscalls_hc.h) */
    if (!spec->name_id) {
        syscall_log_text_build(row, spec, ev);
        return;
    }

    /* scratch: big enough for a string, a path or an argv chunk */
    BUILD_BUG_ON(PATH_MAX > PAGE_SIZE || SYSCALL_LOG_STR_MAX > PAGE_SIZE);
    tmp = (char *)__get_free_page(GFP_KERNEL);
    if (!tmp)
        return;
    w.buf = kmalloc(SYSCALL_LOG_ROW_MAX, GFP_KERNEL);
    if (!w.buf)
        goto out;

    hdr = rec_room(&w, IGLOO_REC_HDR_LEN);
    body = rec_room(&w, IGLOO_REC_SYSCALL_LEN + 8 * spec->nargs);
    memset(hdr, 0, IGLOO_REC_HDR_LEN + IGLOO_REC_SYSCALL_LEN + 8 * spec->nargs);
    rec_header(hdr, IGLOO_REC_SYSCALL, ev);
    put_unaligned_le64((u64)(s64)ev->retval, body + 8);
    put_unaligned_le16(spec->name_id, body + 16);
    body[18] = spec->nargs;
    body[19] = (ev->compat ? IGLOO_REC_F_COMPAT : 0);
    for (i = 0; i < spec->nargs; i++)
        put_unaligned_le64(ev->args[i], body + IGLOO_REC_SYSCALL_LEN + 8 * i);

    if (!put_procname(&w, tmp))
        goto fail;
    cl = strnlen(ev->comm, sizeof(ev->comm));
    rec_blob(&w, IGLOO_BLOB_ARG_TASK, IGLOO_BLOB_COMM, ev->comm, cl);

    for (i = 0; i < spec->nargs; i++) {
        unsigned long v = (unsigned long)ev->args[i];

        switch (spec->kinds[i]) {
        case SYSCALL_LOG_FD:
            put_fd(&w, i, (int)(u32)v, tmp);
            break;
        case SYSCALL_LOG_DFD: {
            s32 pa = spec->path_arg[i];
            char c = 0;

            /* an absolute path doesn't use the fd: no lookup */
            if (pa >= 0 && ev->args[pa] &&
                !get_user(c, (const char __user *)(unsigned long)ev->args[pa]) && c == '/') {
                rec_blob(&w, i, IGLOO_BLOB_DFD_SKIP, NULL, 0);
                break;
            }
            put_fd(&w, i, (int)(u32)v, tmp);
            break;
        }
        case SYSCALL_LOG_STR:
            if (v)
                rec_blob(&w, i, IGLOO_BLOB_STR, tmp, read_user_str(tmp, v));
            break;
        case SYSCALL_LOG_STRV:
            if (v)
                put_strv(&w, i, v, tmp);
            break;
        default:
            break;
        }
    }
    if (w.nblobs > 0xff)
        goto fail;
    /* pad to 8 */
    if (w.len & 7) {
        u32 pad = 8 - (w.len & 7);
        u8 *p = rec_room(&w, pad);

        if (p)
            memset(p, 0, pad);
    }
    if (w.overflow)
        goto fail;
    body[20] = w.nblobs;
    put_unaligned_le32(w.len, hdr + 4);

    row->buf = w.buf;
    row->len = w.len;
    row->status = SYSCALL_LOG_ROW_OK;
    goto out;
fail:
    kfree(w.buf);
out:
    free_page((unsigned long)tmp);
}

/* Stamp a built record for one delivery: its ID and its entry flag. The
 * seq is stamped where it is delivered (igloo_rec_emit, or the caller for a
 * record that rides on the hook's own exit). */
void syscall_log_rec_finish(struct syscall_log_row *row, u64 subscription_id, bool is_entry)
{
    u8 *body = (u8 *)row->buf + IGLOO_REC_HDR_LEN;

    put_unaligned_le64(subscription_id, body);
    body[19] = (body[19] & ~IGLOO_REC_F_ENTER) | (is_entry ? IGLOO_REC_F_ENTER : 0);
}

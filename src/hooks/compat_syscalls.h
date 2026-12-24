#ifndef _COMPAT_SYSCALLS_H
#define _COMPAT_SYSCALLS_H

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/version.h>
#include <asm/byteorder.h>

/*
 * Some system calls of 32-bit programs have a kernel entry of their own, with
 * another name and with each 64-bit argument in two halves: pread64() is
 * aarch32_pread64(fd, buf, count, pad, pos_lo, pos_hi) on arm64. Hooks see
 * them as the usual call: pread64(fd, buf, count, pos).
 *
 * arg[i] is where argument i of the usual call is in the kernel's: an index,
 * or P(index) for the first half of a pair. The halves are in the byte order
 * of the machine (all of these ABIs do that).
 *
 * Not here:
 * - the MIPS calls before 4.17, 32_llseek and 32_personality: they call the
 *   usual entry themselves, so hooks see the usual call anyway, and would see
 *   it twice;
 * - ia32_mmap, whose arguments are in user memory;
 * - calls the kernel makes without any hook (MIPS: readahead, fadvise64,
 *   sync_file_range and fallocate of 32-bit programs);
 * - calls that keep the usual name but split their arguments (compat
 *   fallocate on powerpc64, and riscv64's).
 */
struct compat_syscall {
    const char *kernel_name;    /* normalized */
    const char *name;
    u8 argc;
    u8 arg[6];
};

#define COMPAT_PAIR 0x80
#define P(i) ((i) | COMPAT_PAIR)

static const struct compat_syscall compat_syscalls[] = {
#if defined(CONFIG_MIPS) && defined(CONFIG_64BIT)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)
    { "32_pread",       "pread64",      4, { 0, 1, 2, P(4) } },
    { "32_pwrite",      "pwrite64",     4, { 0, 1, 2, P(4) } },
    { "32_truncate64",  "truncate64",   2, { 0, P(2) } },
    { "32_ftruncate64", "ftruncate64",  2, { 0, P(2) } },
#endif
    { "32_sigaction",   "sigaction",    3, { 0, 1, 2 } },
#endif
#ifdef CONFIG_ARM64
    { "aarch32_statfs64",         "statfs64",         3, { 0, 1, 2 } },
    { "aarch32_fstatfs64",        "fstatfs64",        3, { 0, 1, 2 } },
    { "aarch32_mmap2",            "mmap2",            6, { 0, 1, 2, 3, 4, 5 } },
    { "aarch32_pread64",          "pread64",          4, { 0, 1, 2, P(4) } },
    { "aarch32_pwrite64",         "pwrite64",         4, { 0, 1, 2, P(4) } },
    { "aarch32_truncate64",       "truncate64",       2, { 0, P(2) } },
    { "aarch32_ftruncate64",      "ftruncate64",      2, { 0, P(2) } },
    { "aarch32_readahead",        "readahead",        3, { 0, P(2), 4 } },
    { "aarch32_fadvise64_64",     "fadvise64_64",     4, { 0, P(2), P(4), 1 } },
    { "aarch32_sync_file_range2", "sync_file_range2", 4, { 0, 1, P(2), P(4) } },
    { "aarch32_fallocate",        "fallocate",        4, { 0, 1, P(2), P(4) } },
#endif
#ifdef CONFIG_PPC
    { "ppc_pread64",          "pread64",          4, { 0, 1, 2, P(4) } },
    { "ppc_pwrite64",         "pwrite64",         4, { 0, 1, 2, P(4) } },
    { "ppc_readahead",        "readahead",        3, { 0, P(2), 4 } },
    { "ppc_truncate64",       "truncate64",       2, { 0, P(2) } },
    { "ppc_ftruncate64",      "ftruncate64",      2, { 0, P(2) } },
    { "ppc32_fadvise64",      "fadvise64",        4, { 0, P(2), 4, 5 } },
    { "ppc_fadvise64_64",     "fadvise64_64",     4, { 0, P(2), P(4), 1 } },
    { "ppc_sync_file_range2", "sync_file_range2", 4, { 0, 1, P(2), P(4) } },
    { "ppc_fallocate",        "fallocate",        4, { 0, 1, P(2), P(4) } },
    { "ppc64_personality",    "personality",      1, { 0 } },
#endif
#ifdef CONFIG_X86_64
    { "ia32_truncate64",      "truncate64",       2, { 0, P(1) } },
    { "ia32_ftruncate64",     "ftruncate64",      2, { 0, P(1) } },
    { "ia32_pread64",         "pread64",          4, { 0, 1, 2, P(3) } },
    { "ia32_pwrite64",        "pwrite64",         4, { 0, 1, 2, P(3) } },
    { "ia32_fadvise64_64",    "fadvise64_64",     4, { 0, P(1), P(3), 5 } },
    { "ia32_fadvise64",       "fadvise64",        4, { 0, P(1), 3, 4 } },
    { "ia32_readahead",       "readahead",        3, { 0, P(1), 3 } },
    { "ia32_sync_file_range", "sync_file_range",  4, { 0, P(1), P(3), 5 } },
    { "ia32_fallocate",       "fallocate",        4, { 0, 1, P(2), P(4) } },
    { "ia32_stat64",          "stat64",           2, { 0, 1 } },
    { "ia32_lstat64",         "lstat64",          2, { 0, 1 } },
    { "ia32_fstat64",         "fstat64",          2, { 0, 1 } },
    { "ia32_fstatat64",       "fstatat64",        4, { 0, 1, 2, 3 } },
    /* x86_64's clone() has the last two the other way round */
    { "ia32_clone",           "clone",            5, { 0, 1, 2, 4, 3 } },
#endif
    { NULL }
};
#undef P

static inline const struct compat_syscall *find_compat_syscall(const char *name)
{
    const struct compat_syscall *cs;

    for (cs = compat_syscalls; name && cs->kernel_name; cs++) {
        if (strcmp(cs->kernel_name, name) == 0)
            return cs;
    }
    return NULL;
}

/* Its 8-byte arguments, as syscall_name_info.wide_args (32-bit kernels). */
static inline u8 compat_syscall_wide(const struct compat_syscall *cs)
{
    u8 wide = 0;
    int i;

    for (i = 0; i < cs->argc; i++) {
        if (cs->arg[i] & COMPAT_PAIR)
            wide |= 1 << i;
    }
    return wide;
}

#ifdef __BIG_ENDIAN
#define COMPAT_LO(i) (((i) & ~COMPAT_PAIR) + 1)
#define COMPAT_HI(i) ((i) & ~COMPAT_PAIR)
#else
#define COMPAT_LO(i) ((i) & ~COMPAT_PAIR)
#define COMPAT_HI(i) (((i) & ~COMPAT_PAIR) + 1)
#endif

#endif

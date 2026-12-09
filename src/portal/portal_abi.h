#ifndef __PORTAL_ABI_H__
#define __PORTAL_ABI_H__

/*
 * Values of the portal's host contract that Penguin reads from igloo.ko's
 * ISF (pyplugins/hyper/consts.py) instead of keeping its own copy. They are
 * enums, not #defines, so the DWARF carries them; abi_consts.c includes this
 * header and is built with -fno-eliminate-unused-debug-types, so they are
 * emitted even where no code uses the type.
 */
#include <linux/errno.h>
#include <linux/err.h>

/*
 * The errnos the pseudofile ops reply with, as this guest's architecture
 * numbers them (EOPNOTSUPP is 95 on x86 and arm but 122 on MIPS). The reply
 * is HYPER_RESP_READ_NUM with header.size = (u64)(s64)-errno; success ids are
 * positive ints, and Penguin reads a value in the top PORTAL_MAX_ERRNO of the
 * u64 range (IS_ERR_VALUE) as -errno, the encoding handle_op_exec() uses.
 * Meanings Penguin acts on:
 *   EOPNOTSUPP  refused by design (warn, skip)
 *   ENOTDIR     an existing file used as a dir (warn, skip)
 *   EEXIST      collides with a kernel object the portal must not replace
 *   EAGAIN      the parent does not exist yet; retry later
 *   ENOENT      the parent id is unknown or the kernel removed it
 */
enum portal_errno {
    PORTAL_ENOENT       = ENOENT,
    PORTAL_EIO          = EIO,
    PORTAL_EAGAIN       = EAGAIN,
    PORTAL_ENOMEM       = ENOMEM,
    PORTAL_EEXIST       = EEXIST,
    PORTAL_ENOTDIR      = ENOTDIR,
    PORTAL_EINVAL       = EINVAL,
    PORTAL_ENAMETOOLONG = ENAMETOOLONG,
    PORTAL_EOPNOTSUPP   = EOPNOTSUPP,
    PORTAL_MAX_ERRNO    = MAX_ERRNO,
};

/*
 * Version of the errno contract above. A host that decodes errnos sets
 * host_abi = PORTAL_PSEUDOFILE_ABI in each pseudofile request.
 */
enum portal_pseudofile_abi {
    PORTAL_PSEUDOFILE_ABI = 1,
};

/*
 * The guest's event bits. The host writes any non-zero value to
 * portal_interrupt to ask for a window; the guest raises event bits in a word
 * of its own and passes them to the host as the second argument of
 * IGLOO_HYPER_PORTAL_INTERRUPT. These are bit numbers: the host tests
 * (1 << PORTAL_EVENT_*_BIT).
 */
enum portal_event_bit {
    PORTAL_EVENT_NETDEV_BIT = 1,  /* a netdev was registered/renamed in init_net */
};

/*
 * Trampoline argument passing. PORTAL_TRAMP_STACK_ARGS = 1: the pt_regs a
 * trampoline call hands the host (IGLOO_HYP_TRAMP_HIT) has the caller's real
 * stack pointer, so the host reads stack arguments where the caller put them
 * and a callback may take any number of argument words. A driver without
 * this enum passed a copy of the first eight words only.
 */
enum portal_tramp_abi {
    PORTAL_TRAMP_STACK_ARGS = 1,
};

/*
 * ffi_exec (struct portal_ffi_call). PORTAL_FFI_MAX_WORDS is how many argument
 * words a call may pass; the host lays them out (see portal_types.h). A driver
 * without this enum took at most eight typed arguments and a signature mask.
 */
enum portal_ffi_abi {
    PORTAL_FFI_MAX_WORDS = 16,
};

/* portal_ffi_call.status: why an ffi_exec was refused (0: it was made). */
enum portal_ffi_status {
    PORTAL_FFI_OK = 0,
    PORTAL_FFI_BAD_FUNC = 1,        /* func_ptr is not a kernel address */
    PORTAL_FFI_TOO_MANY_WORDS = 2,  /* num_words > PORTAL_FFI_MAX_WORDS */
    PORTAL_FFI_NO_ENDBR = 3,        /* x86 IBT on and the target has no ENDBR
                                       (sealed at boot): the call would #CP */
};

#endif /* __PORTAL_ABI_H__ */

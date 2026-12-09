/*
 * portal_tramp_regs.h -- the struct pt_regs a direct trampoline hands the host.
 *
 * The host (penguin's kffi) reads a trampoline call's arguments out of a
 * struct pt_regs by the kernel calling convention -- argument registers, then
 * the stack at regs->sp -- and leaves its return value in the return register.
 * A kprobe on an empty function used to supply that pt_regs. A direct
 * trampoline (portal_tramp_stubs.S) passes PORTAL_TRAMP_NARGS argument words
 * to portal_tramp_hit(), which builds the same view itself:
 *
 *   portal_tramp_fill_regs()  argument registers, a copy of the stack
 *                             arguments at the offsets the host reads
 *                             (zeros past the eighth word), pc,
 *                             and the mode bits the host checks (x86_64 cs,
 *                             arm64 pstate) to tell kernel from compat calls;
 *   portal_tramp_regs_ret()   the value the caller would have seen in its
 *                             return register(s) after the probe: on 32-bit,
 *                             the register pair of a 64-bit result (loff_t),
 *                             in the order the C ABI returns it.
 *
 * The return address is the caller's, as the probe showed it (x86_64 at [sp],
 * arm lr, arm64 x30, mips ra, ppc link, riscv/loongarch ra): the stub leaves
 * it alone and portal_tramp_common passes it down.
 *
 * PORTAL_TRAMP_DIRECT (portal_tramp_stub.h) is defined for the architectures
 * handled here; any other keeps the probe-based trampolines in portal_tramp.c.
 */
#ifndef PORTAL_TRAMP_REGS_H
#define PORTAL_TRAMP_REGS_H

#include <linux/types.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <asm/ptrace.h>
#include "portal_tramp_stub.h"

#ifdef PORTAL_TRAMP_DIRECT

/*
 * Word arguments a direct trampoline passes on: eight. On a 32-bit kernel a
 * 64-bit argument (loff_t) takes two words, and on arm and mips o32 a pad
 * word in front of it when it would start at an odd word. Eight covers every
 * callback Penguin builds: on 32-bit the widest are an MTD read/write and
 * devfs fsync (7 words with the loff_t pairs and pad); kffi's own test uses 8.
 *
 * A callback wider than eight words gets its arguments past the eighth
 * silently wrong: the trampoline never receives them, so the host reads
 * zeros from the window below instead. Penguin's kffi.callback refuses such
 * a signature; do not raise this without changing PORTAL_TRAMP_PARAMS and
 * every fill below.
 */
#define PORTAL_TRAMP_NARGS 8

/*
 * Where portal_tramp_common finds them: the first PORTAL_TRAMP_NREG in the
 * argument registers it saved (regargs), the rest on the caller's stack at
 * entry_sp[PORTAL_TRAMP_STKOFF + (n - PORTAL_TRAMP_NREG)].
 */
#if defined(CONFIG_X86_64)
#define PORTAL_TRAMP_NREG 6
#define PORTAL_TRAMP_STKOFF 1   /* above the return address */
#elif defined(CONFIG_ARM)
#define PORTAL_TRAMP_NREG 4
#define PORTAL_TRAMP_STKOFF 0
#elif defined(CONFIG_MIPS) && BITS_PER_LONG == 32
#define PORTAL_TRAMP_NREG 4
#define PORTAL_TRAMP_STKOFF 4   /* above the a0-a3 home area */
#else
#define PORTAL_TRAMP_NREG 8
#define PORTAL_TRAMP_STKOFF 0
#endif

/* The id from the token a stub leaves (see portal_tramp_stub.h). */
#if defined(CONFIG_RISCV)
#define PORTAL_TRAMP_TOKEN_ID(t) \
    ((long)((t) - 4 - (unsigned long)portal_tramp_stubs) / PORTAL_TRAMP_STUB_SIZE)
#elif defined(CONFIG_LOONGARCH)
#define PORTAL_TRAMP_TOKEN_ID(t) \
    ((long)((t) - (unsigned long)portal_tramp_stubs) / PORTAL_TRAMP_STUB_SIZE)
#else
#define PORTAL_TRAMP_TOKEN_ID(t) ((long)(t))
#endif

/*
 * The stack copy r->sp points at. PORTAL_TRAMP_STK_ARG8 is the word at which
 * the host reads argument word 8 (the first one a trampoline does not have):
 *
 *   x86_64        sp + 8 + 8 * (n - 6)    -> word 3
 *   arm           sp + 4 * (n - 4)        -> word 4
 *   mips o32      sp + 16 + 4 * (n - 4)   -> word 8
 *   ppc32         sp + 8 + 4 * (n - 8)    -> word 2
 *   ppc64 ELFv2   sp + 96 + 8 * (n - 8)   -> word 12
 *   arm64, mips n64, riscv64, loongarch64: sp + 8 * (n - 8) -> word 0
 *
 * The copy holds PORTAL_TRAMP_STK_ZERO more words after that, all zero, so a
 * read of words 8..15 gives 0 rather than stale stack or a neighbouring local.
 * Further out the host reads whatever follows in portal_tramp_hit()'s frame.
 */
#if defined(CONFIG_X86_64)
#define PORTAL_TRAMP_STK_ARG8 3
#elif defined(CONFIG_ARM)
#define PORTAL_TRAMP_STK_ARG8 4
#elif defined(CONFIG_MIPS) && BITS_PER_LONG == 32
#define PORTAL_TRAMP_STK_ARG8 8
#elif defined(CONFIG_PPC) && BITS_PER_LONG == 32
#define PORTAL_TRAMP_STK_ARG8 2
#elif defined(CONFIG_PPC)
#define PORTAL_TRAMP_STK_ARG8 12
#else
#define PORTAL_TRAMP_STK_ARG8 0
#endif
#define PORTAL_TRAMP_STK_ZERO 8
#define PORTAL_TRAMP_STK_WORDS (PORTAL_TRAMP_STK_ARG8 + PORTAL_TRAMP_STK_ZERO)

/* A 64-bit result on a 32-bit kernel comes back in a register pair. */
#if BITS_PER_LONG == 32
typedef unsigned long long portal_tramp_ret_t;
#else
typedef unsigned long portal_tramp_ret_t;
#endif

static __always_inline void
portal_tramp_fill_regs(struct pt_regs *r, unsigned long *stk,
                       const unsigned long *a, unsigned long pc,
                       unsigned long ra)
{
    memset(r, 0, sizeof(*r));
    memset(stk, 0, PORTAL_TRAMP_STK_WORDS * sizeof(*stk));
#if defined(CONFIG_X86_64)
    /* rdi rsi rdx rcx r8 r9; the host reads stack argument n at sp + 8 + 8n
     * (sp points at the return address on entry). */
    r->di = a[0];
    r->si = a[1];
    r->dx = a[2];
    r->cx = a[3];
    r->r8 = a[4];
    r->r9 = a[5];
    stk[0] = ra;
    stk[1] = a[6];
    stk[2] = a[7];
    r->sp = (unsigned long)stk;
    r->ip = pc;
    r->cs = __KERNEL_CS;    /* anything else reads as a 32-bit compat call */
#elif defined(CONFIG_ARM)
    /* r0-r3, then the stack at sp */
    r->ARM_r0 = a[0];
    r->ARM_r1 = a[1];
    r->ARM_r2 = a[2];
    r->ARM_r3 = a[3];
    r->ARM_ORIG_r0 = a[0];
    stk[0] = a[4];
    stk[1] = a[5];
    stk[2] = a[6];
    stk[3] = a[7];
    r->ARM_sp = (unsigned long)stk;
    r->ARM_lr = ra;
    r->ARM_pc = pc;
    r->ARM_cpsr = SVC_MODE;
#elif defined(CONFIG_ARM64)
    {
        int i;
        for (i = 0; i < PORTAL_TRAMP_NARGS; i++)
            r->regs[i] = a[i];
    }
    r->sp = (unsigned long)stk;
    r->regs[30] = ra;
    r->pc = pc;
    r->pstate = PSR_MODE_EL1h;  /* nRW clear: not an AArch32 call */
#elif defined(CONFIG_MIPS)
    {
        int i;
        /* a0-a3 are $4-$7; n64 adds a4-a7 as $8-$11 */
        for (i = 0; i < (BITS_PER_LONG == 32 ? 4 : 8); i++)
            r->regs[4 + i] = a[i];
    }
#if BITS_PER_LONG == 32
    /* o32: stack arguments start above the 16-byte home area of a0-a3,
     * which the host skips (it reads argument n >= 4 at sp + 4n). */
    memcpy(stk, a, PORTAL_TRAMP_NARGS * sizeof(*a));
#endif
    r->regs[29] = (unsigned long)stk;
    r->regs[31] = ra;
    r->cp0_epc = pc;
#elif defined(CONFIG_PPC)
    {
        int i;
        for (i = 0; i < PORTAL_TRAMP_NARGS; i++)
            r->gpr[3 + i] = a[i];
    }
    r->gpr[1] = (unsigned long)stk;
    r->link = ra;
    r->nip = pc;
#elif defined(CONFIG_RISCV)
    r->a0 = a[0];
    r->a1 = a[1];
    r->a2 = a[2];
    r->a3 = a[3];
    r->a4 = a[4];
    r->a5 = a[5];
    r->a6 = a[6];
    r->a7 = a[7];
    r->sp = (unsigned long)stk;
    r->ra = ra;
    r->epc = pc;
    r->status = SR_SPP;
#elif defined(CONFIG_LOONGARCH)
    {
        int i;
        /* a0-a7 are $r4-$r11 */
        for (i = 0; i < PORTAL_TRAMP_NARGS; i++)
            r->regs[4 + i] = a[i];
    }
    r->regs[3] = (unsigned long)stk;
    r->regs[1] = ra;
    r->csr_era = pc;
#endif
}

static __always_inline portal_tramp_ret_t
portal_tramp_regs_ret(const struct pt_regs *r)
{
#if BITS_PER_LONG == 32
    /* The pair's first register holds the lower-addressed word on every
     * 32-bit ABI here (arm r0:r1, mips o32 v0:v1, ppc32 r3:r4), in either
     * byte order; a 32-bit caller reads only the first. */
    union {
        unsigned long long v;
        u32 w[2];
    } ret;
#if defined(CONFIG_ARM)
    ret.w[0] = r->ARM_r0;
    ret.w[1] = r->ARM_r1;
#elif defined(CONFIG_MIPS)
    ret.w[0] = r->regs[2];
    ret.w[1] = r->regs[3];
#elif defined(CONFIG_PPC)
    ret.w[0] = r->gpr[3];
    ret.w[1] = r->gpr[4];
#endif
    return ret.v;
#else
#if defined(CONFIG_X86_64)
    return r->ax;
#elif defined(CONFIG_ARM64)
    return r->regs[0];
#elif defined(CONFIG_MIPS)
    return r->regs[2];
#elif defined(CONFIG_PPC)
    return r->gpr[3];
#elif defined(CONFIG_RISCV)
    return r->a0;
#elif defined(CONFIG_LOONGARCH)
    return r->regs[4];
#endif
#endif
}

/*
 * The host's result, unless it already is an error, becomes -EFAULT: the
 * host's user-memory output for this call faulted in copy_to_user, which a
 * real read()/ioctl()/sysctl handler reports as -EFAULT. Only the word
 * result is set right. On 32-bit the pair's second register gets the sign
 * word, so a 64-bit result is -EFAULT on little-endian only; no callback
 * that returns one (llseek) writes user memory.
 */
#if defined(CONFIG_X86_64)
#define PORTAL_TRAMP_RET0(r) ((r)->ax)
#elif defined(CONFIG_ARM)
#define PORTAL_TRAMP_RET0(r) ((r)->ARM_r0)
#define PORTAL_TRAMP_RET1(r) ((r)->ARM_r1)
#elif defined(CONFIG_ARM64)
#define PORTAL_TRAMP_RET0(r) ((r)->regs[0])
#elif defined(CONFIG_MIPS)
#define PORTAL_TRAMP_RET0(r) ((r)->regs[2])
#define PORTAL_TRAMP_RET1(r) ((r)->regs[3])
#elif defined(CONFIG_PPC)
#define PORTAL_TRAMP_RET0(r) ((r)->gpr[3])
#define PORTAL_TRAMP_RET1(r) ((r)->gpr[4])
#elif defined(CONFIG_RISCV)
#define PORTAL_TRAMP_RET0(r) ((r)->a0)
#elif defined(CONFIG_LOONGARCH)
#define PORTAL_TRAMP_RET0(r) ((r)->regs[4])
#endif

static __always_inline void
portal_tramp_regs_efault(struct pt_regs *r)
{
    if ((long)PORTAL_TRAMP_RET0(r) < 0)
        return;
    PORTAL_TRAMP_RET0(r) = -EFAULT;
#if defined(PORTAL_TRAMP_RET1) && BITS_PER_LONG == 32
    PORTAL_TRAMP_RET1(r) = ~0UL;
#endif
}

#endif /* PORTAL_TRAMP_DIRECT */
#endif /* PORTAL_TRAMP_REGS_H */

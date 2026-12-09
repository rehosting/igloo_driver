/*
 * portal_tramp_regs.h -- the struct pt_regs a direct trampoline hands the host.
 *
 * The host (penguin's kffi) reads a trampoline call's arguments out of a
 * struct pt_regs by the kernel calling convention -- argument registers, then
 * the stack at regs->sp -- and leaves its return value in the return register.
 * A kprobe on an empty function used to supply that pt_regs. A direct
 * trampoline (portal_tramp_stubs.S) passes its argument registers and the
 * caller's stack pointer to portal_tramp_hit(), which builds the same view
 * itself:
 *
 *   portal_tramp_fill_regs()  argument registers, the caller's stack pointer
 *                             (so stack arguments are read where the caller
 *                             put them), pc, and the mode bits the host
 *                             checks (x86_64 cs, arm64 pstate) to tell kernel
 *                             from compat calls;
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
 * Argument registers portal_tramp_common saves (regargs). The rest of a
 * call's arguments stay on the caller's stack, and r->sp is the caller's own
 * stack pointer at the stub (entry_sp), so the host reads them in place at
 * the offsets the C ABI puts them, exactly as it did from a kprobe's pt_regs:
 *
 *   x86_64        sp + 8 + 8 * (n - 6)    (sp points at the return address)
 *   arm           sp + 4 * (n - 4)
 *   mips o32      sp + 16 + 4 * (n - 4)   (above the a0-a3 home area)
 *   ppc32         sp + 8 + 4 * (n - 8)
 *   ppc64 ELFv2   sp + 96 + 8 * (n - 8)   (the parameter save area)
 *   arm64, mips n64, riscv64, loongarch64: sp + 8 * (n - 8)
 *
 * There is no limit on the number of argument words: the host reads during
 * the hypercall, while the caller's outgoing argument area is live. A host
 * that reads more words than the caller passed reads the caller's frame.
 */
#if defined(CONFIG_X86_64)
#define PORTAL_TRAMP_NREG 6
#elif defined(CONFIG_ARM)
#define PORTAL_TRAMP_NREG 4
#elif defined(CONFIG_MIPS) && BITS_PER_LONG == 32
#define PORTAL_TRAMP_NREG 4
#else
#define PORTAL_TRAMP_NREG 8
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

/* A 64-bit result on a 32-bit kernel comes back in a register pair. */
#if BITS_PER_LONG == 32
typedef unsigned long long portal_tramp_ret_t;
#else
typedef unsigned long portal_tramp_ret_t;
#endif

static __always_inline void
portal_tramp_fill_regs(struct pt_regs *r, const unsigned long *a,
                       const unsigned long *entry_sp, unsigned long pc,
                       unsigned long ra)
{
    unsigned long sp = (unsigned long)entry_sp;

    memset(r, 0, sizeof(*r));
#if defined(CONFIG_X86_64)
    /* rdi rsi rdx rcx r8 r9 */
    r->di = a[0];
    r->si = a[1];
    r->dx = a[2];
    r->cx = a[3];
    r->r8 = a[4];
    r->r9 = a[5];
    r->sp = sp;
    r->ip = pc;
    r->cs = __KERNEL_CS;    /* anything else reads as a 32-bit compat call */
#elif defined(CONFIG_ARM)
    r->ARM_r0 = a[0];
    r->ARM_r1 = a[1];
    r->ARM_r2 = a[2];
    r->ARM_r3 = a[3];
    r->ARM_ORIG_r0 = a[0];
    r->ARM_sp = sp;
    r->ARM_lr = ra;
    r->ARM_pc = pc;
    r->ARM_cpsr = SVC_MODE;
#elif defined(CONFIG_ARM64)
    {
        int i;
        for (i = 0; i < PORTAL_TRAMP_NREG; i++)
            r->regs[i] = a[i];
    }
    r->sp = sp;
    r->regs[30] = ra;
    r->pc = pc;
    r->pstate = PSR_MODE_EL1h;  /* nRW clear: not an AArch32 call */
#elif defined(CONFIG_MIPS)
    {
        int i;
        /* a0-a3 are $4-$7; n64 adds a4-a7 as $8-$11 */
        for (i = 0; i < PORTAL_TRAMP_NREG; i++)
            r->regs[4 + i] = a[i];
    }
    r->regs[29] = sp;
    r->regs[31] = ra;
    r->cp0_epc = pc;
#elif defined(CONFIG_PPC)
    {
        int i;
        for (i = 0; i < PORTAL_TRAMP_NREG; i++)
            r->gpr[3 + i] = a[i];
    }
    r->gpr[1] = sp;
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
    r->sp = sp;
    r->ra = ra;
    r->epc = pc;
    r->status = SR_SPP;
#elif defined(CONFIG_LOONGARCH)
    {
        int i;
        /* a0-a7 are $r4-$r11 */
        for (i = 0; i < PORTAL_TRAMP_NREG; i++)
            r->regs[4 + i] = a[i];
    }
    r->regs[3] = sp;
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

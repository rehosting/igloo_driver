/*
 * portal_tramp_stub.h -- the layout of the direct trampoline stubs, shared by
 * portal_tramp_stubs.S (which emits them) and portal_tramp.c (which hands out
 * their addresses and decodes the token they pass).
 *
 * A trampoline is a few instructions of asm in one array, every stub
 * PORTAL_TRAMP_STUB_SIZE bytes, so trampoline id n is at
 * portal_tramp_stubs + n * PORTAL_TRAMP_STUB_SIZE and needs no address table.
 * A stub leaves a token in a scratch register and branches to
 * portal_tramp_common, which saves the argument registers and calls
 * portal_tramp_hit(token, regargs, entry_sp, ra). The token is the id itself
 * where one instruction can load it, or the stub's own address where that is
 * cheaper (riscv64: `jal t0`; loongarch64: `pcaddi`).
 *
 * PORTAL_TRAMP_NAMED: also give each stub its own symbol,
 * portal_tramp_fn_<hex>, as the C trampolines had. That costs no code, but
 * the module loader keeps every symbol for kallsyms (Elf_Sym + name + type
 * byte, ~38-46 bytes a stub). Without it there is one symbol,
 * portal_tramp_stubs, and handle_op_kallsyms_lookup() answers
 * portal_tramp_fn_<hex> itself so Penguin sees no difference.
 */
#ifndef PORTAL_TRAMP_STUB_H
#define PORTAL_TRAMP_STUB_H

#ifndef PORTAL_TRAMP_NAMED
#define PORTAL_TRAMP_NAMED 0
#endif

#if !(defined(CONFIG_X86_64) || defined(CONFIG_ARM) || defined(CONFIG_ARM64) || \
      defined(CONFIG_MIPS) || defined(CONFIG_PPC) || defined(CONFIG_RISCV) || \
      defined(CONFIG_LOONGARCH))
/* a new arch needs a stub in portal_tramp_stubs.S and its cases in portal_tramp_regs.h */
#error "portal_tramp: no trampoline stubs for this architecture"
#endif

#if defined(CONFIG_ARM) && defined(CONFIG_THUMB2_KERNEL)
/* the stubs are ARM-mode code and their addresses carry no Thumb bit */
#error "portal_tramp_stubs.S: Thumb-2 kernels are not handled"
#endif

#if defined(CONFIG_X86_64)
/* [endbr64] mov $id,%eax; jmp rel32; int3 padding to 16 */
#define PORTAL_TRAMP_STUB_SIZE 16
#elif defined(CONFIG_ARM64) && defined(CONFIG_ARM64_BTI_KERNEL)
/* bti c; mov w9,#id; b */
#define PORTAL_TRAMP_STUB_SIZE 12
#elif defined(CONFIG_RISCV)
/* jal t0, common */
#define PORTAL_TRAMP_STUB_SIZE 4
#else
/* arm movw ip; b -- arm64 mov w9; b -- mips b; li v0 (delay slot)
 * -- ppc li r11; b -- loongarch pcaddi t0; b */
#define PORTAL_TRAMP_STUB_SIZE 8
#endif

#endif /* PORTAL_TRAMP_STUB_H */

/*
 * portal_tramp_stubs.S -- the direct trampolines (see portal_tramp_stub.h).
 *
 * PORTAL_TRAMPOLINE_COUNT stubs of PORTAL_TRAMP_STUB_SIZE bytes, then
 * portal_tramp_common. A stub touches no argument register and no stack: it
 * puts a token in a scratch register and branches to portal_tramp_common,
 * which stores the argument registers in its own frame and calls
 *
 *     portal_tramp_hit(token, regargs, entry_sp, ra)
 *
 * regargs: the argument registers, in order (x86_64 6, arm and mips o32 4,
 *          the rest 8);
 * entry_sp: the stack pointer at the stub, where the caller's stack
 *          arguments are (x86_64 above the return address, o32 above the
 *          home area);
 * ra:      the caller's return address.
 *
 * portal_tramp_hit's return value (a register pair for a 64-bit result on
 * 32-bit) is left untouched on the way out.
 *
 * Nothing here writes the caller's frame, so calling a stub through a pointer
 * with fewer parameters is fine on every ABI here (all caller-cleans).
 */
#include <linux/linkage.h>
#include "portal_tramp_stub.h"

#ifdef PORTAL_TRAMP_DIRECT

#ifdef CONFIG_OBJTOOL		/* x86_64 and loongarch64 6.13 */
#include <asm/unwind_hints.h>
#endif
#if defined(CONFIG_X86_64)
#ifndef RET
#define RET ret
#endif
#endif
#if defined(CONFIG_MIPS)
#include <asm/asm.h>
#include <asm/regdef.h>
#endif

#if defined(CONFIG_ARM)
#define PT_FUNC_TYPE %function
#define PT_NOTYPE %notype
#else
#define PT_FUNC_TYPE @function
#define PT_NOTYPE @notype
#endif

	.text
	.balign 16
	.globl portal_tramp_stubs
#if PORTAL_TRAMP_NAMED
	.type portal_tramp_stubs, PT_NOTYPE
#else
	.type portal_tramp_stubs, PT_FUNC_TYPE
#endif
portal_tramp_stubs:
#if defined(CONFIG_ARM) && defined(CONFIG_ARM_UNWIND)
	/* one unwind entry for the whole array: no stub touches sp or lr */
	.fnstart
#endif
#if defined(CONFIG_MIPS)
	.set push
	.set noreorder
#endif
#if defined(CONFIG_RISCV)
	.option push
	.option norvc
	.option norelax
#endif

/* ------------------------------------------------------------------ stub */
	.macro portal_tramp_stub id, name
#if PORTAL_TRAMP_NAMED
	.globl portal_tramp_fn_\name
	.type portal_tramp_fn_\name, PT_FUNC_TYPE
portal_tramp_fn_\name:
#endif
771:
#if !PORTAL_TRAMP_NAMED && defined(CONFIG_OBJTOOL)
	/* every stub is a function entry: objtool visits it and gives it the
	 * entry state (it is one ORC entry for the whole array) */
	UNWIND_HINT_FUNC
#endif
#if defined(CONFIG_X86_64)
#ifdef CONFIG_X86_KERNEL_IBT
	endbr64
	/* The stubs are reached only through computed addresses, so nothing
	 * in this object references them, and objtool lists such ENDBRs in
	 * .ibt_endbr_seal to be NOPed out at load (it does for all 8192 when
	 * they have symbols). Mark each one as an indirect target instead;
	 * .discard.* is dropped when the module is linked. */
	.pushsection .discard.ibt_endbr_noseal, "a"
	.quad 771b
	.popsection
#endif
	movl $\id, %eax
	jmp .Lportal_tramp_common
	.balign PORTAL_TRAMP_STUB_SIZE, 0xcc
#elif defined(CONFIG_ARM)
	movw ip, #\id
	b .Lportal_tramp_common
#elif defined(CONFIG_ARM64)
#ifdef CONFIG_ARM64_BTI_KERNEL
	hint 34			/* bti c */
#endif
	mov w9, #\id
	b .Lportal_tramp_common
#elif defined(CONFIG_MIPS)
	b .Lportal_tramp_common
	 addiu $2, $0, \id	/* delay slot: v0 = id */
#elif defined(CONFIG_PPC)
	li 11, \id
	b .Lportal_tramp_common
#elif defined(CONFIG_RISCV)
	jal t0, .Lportal_tramp_common	/* t0 = this stub + 4 */
#elif defined(CONFIG_LOONGARCH)
	pcaddi $t0, 0			/* t0 = this stub */
	b .Lportal_tramp_common
#endif
#if !defined(CONFIG_X86_64) && !defined(CONFIG_RISCV) /* x86 jmp and riscv frags are relaxable: not constant here; checked in the build output instead */
	.if (. - 771b) != PORTAL_TRAMP_STUB_SIZE
	.error "portal_tramp stub is not PORTAL_TRAMP_STUB_SIZE bytes"
	.endif
#endif
#if PORTAL_TRAMP_NAMED
	.size portal_tramp_fn_\name, . - portal_tramp_fn_\name
#endif
	.endm

#define PORTAL_TRAMP_FN(n) portal_tramp_stub 0x##n, n
#include "portal_tramp_gen.h"
#undef PORTAL_TRAMP_FN

#if !defined(CONFIG_X86_64) && !defined(CONFIG_RISCV)
	.if (. - portal_tramp_stubs) != PORTAL_TRAMPOLINE_COUNT * PORTAL_TRAMP_STUB_SIZE
	.error "portal_tramp stubs array has the wrong size"
	.endif
#endif
#if !PORTAL_TRAMP_NAMED
	.size portal_tramp_stubs, . - portal_tramp_stubs
#endif
#if defined(CONFIG_RISCV)
	.option pop
#endif
#if defined(CONFIG_MIPS)
	.set pop
#endif
#if defined(CONFIG_ARM) && defined(CONFIG_ARM_UNWIND)
	.fnend
#endif

/* ---------------------------------------------------------------- common */
	.globl portal_tramp_common
	.type portal_tramp_common, PT_FUNC_TYPE
#if defined(CONFIG_X86_64)
	.balign 16
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: id in eax; a0-a5 in rdi..r9; [rsp] = ra, a6/a7 above it */
	pushq %rbp
	movq %rsp, %rbp
	pushq %r9
	pushq %r8
	pushq %rcx
	pushq %rdx
	pushq %rsi
	pushq %rdi
	movl %eax, %edi			/* token */
	movq %rsp, %rsi			/* regargs */
	leaq 8(%rbp), %rdx		/* entry_sp */
	movq 8(%rbp), %rcx		/* ra */
	call portal_tramp_hit
	addq $48, %rsp
	popq %rbp
	RET

#elif defined(CONFIG_ARM)
	.balign 4
portal_tramp_common:
.Lportal_tramp_common:
#ifdef CONFIG_ARM_UNWIND
	.fnstart
#endif
	/* entry: id in ip; a0-a3 in r0-r3; a4.. at [sp] */
	stmfd sp!, {r0-r3}
#ifdef CONFIG_ARM_UNWIND
	.pad #16
#endif
	stmfd sp!, {r4, lr}
#ifdef CONFIG_ARM_UNWIND
	.save {r4, lr}
#endif
	mov r0, ip			@ token
	add r1, sp, #8			@ regargs
	add r2, sp, #24			@ entry_sp
	mov r3, lr			@ ra
	bl portal_tramp_hit
	ldmfd sp!, {r4, lr}
	add sp, sp, #16
	bx lr
#ifdef CONFIG_ARM_UNWIND
	.fnend
#endif

#elif defined(CONFIG_ARM64)
	.balign 4
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: id in w9; a0-a7 in x0-x7 */
	stp x29, x30, [sp, #-80]!
	mov x29, sp
	stp x0, x1, [sp, #16]
	stp x2, x3, [sp, #32]
	stp x4, x5, [sp, #48]
	stp x6, x7, [sp, #64]
	mov w0, w9			/* token */
	add x1, sp, #16			/* regargs */
	add x2, sp, #80			/* entry_sp */
	mov x3, x30			/* ra */
	bl portal_tramp_hit
	ldp x29, x30, [sp], #80
	ret

#elif defined(CONFIG_MIPS) && (_MIPS_SIM == _MIPS_SIM_ABI32)
	.balign 4
	.set push
	.set noreorder
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: id in $2; a0-a3 in $4-$7; home area at sp, a4.. at sp+16.
	 * Our frame: 16-byte home area for the call, a0-a3, ra, pad. */
	addiu $29, $29, -40
	sw $31, 36($29)
	sw $4, 16($29)
	sw $5, 20($29)
	sw $6, 24($29)
	sw $7, 28($29)
	move $4, $2			/* token */
	addiu $5, $29, 16		/* regargs */
	addiu $6, $29, 40		/* entry_sp */
	move $7, $31			/* ra */
	PTR_LA $25, portal_tramp_hit
	jalr $25
	 nop
	lw $31, 36($29)
	jr $31
	 addiu $29, $29, 40
	.set pop

#elif defined(CONFIG_MIPS)
	.balign 4
	.set push
	.set noreorder
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: id in $2; a0-a7 in $4-$11 */
	daddiu $29, $29, -80
	sd $31, 72($29)
	sd $4, 0($29)
	sd $5, 8($29)
	sd $6, 16($29)
	sd $7, 24($29)
	sd $8, 32($29)
	sd $9, 40($29)
	sd $10, 48($29)
	sd $11, 56($29)
	move $4, $2			/* token */
	move $5, $29			/* regargs */
	daddiu $6, $29, 80		/* entry_sp */
	move $7, $31			/* ra */
	PTR_LA $25, portal_tramp_hit
	jalr $25
	 nop
	ld $31, 72($29)
	jr $31
	 daddiu $29, $29, 80
	.set pop

#elif defined(CONFIG_PPC64)
	.balign 4
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: id in r11; a0-a7 in r3-r10. A stub's caller set r12 to the
	 * stub, not to us, so find the TOC from our own address. */
	mflr 0
	bcl 20, 31, 1f
1:	mflr 12
	mtlr 0
	addis 2, 12, (.TOC. - 1b)@ha
	addi 2, 2, (.TOC. - 1b)@l
	std 0, 16(1)
	stdu 1, -112(1)
	std 3, 32(1)
	std 4, 40(1)
	std 5, 48(1)
	std 6, 56(1)
	std 7, 64(1)
	std 8, 72(1)
	std 9, 80(1)
	std 10, 88(1)
	mr 3, 11			/* token */
	addi 4, 1, 32			/* regargs */
	addi 5, 1, 112			/* entry_sp */
	mr 6, 0				/* ra */
	bl portal_tramp_hit
	nop
	addi 1, 1, 112
	ld 0, 16(1)
	mtlr 0
	blr

#elif defined(CONFIG_PPC)
	.balign 4
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: id in r11; a0-a7 in r3-r10 */
	mflr 0
	stwu 1, -48(1)
	stw 0, 52(1)
	stw 3, 8(1)
	stw 4, 12(1)
	stw 5, 16(1)
	stw 6, 20(1)
	stw 7, 24(1)
	stw 8, 28(1)
	stw 9, 32(1)
	stw 10, 36(1)
	mr 6, 0				/* ra */
	mr 3, 11			/* token */
	addi 4, 1, 8			/* regargs */
	addi 5, 1, 48			/* entry_sp */
	bl portal_tramp_hit
	lwz 0, 52(1)
	addi 1, 1, 48
	mtlr 0
	blr

#elif defined(CONFIG_RISCV)
	.balign 4
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: t0 = stub + 4; a0-a7 */
	addi sp, sp, -96
	sd ra, 88(sp)
	sd s0, 80(sp)
	addi s0, sp, 96
	sd a0, 0(sp)
	sd a1, 8(sp)
	sd a2, 16(sp)
	sd a3, 24(sp)
	sd a4, 32(sp)
	sd a5, 40(sp)
	sd a6, 48(sp)
	sd a7, 56(sp)
	mv a3, ra			/* ra */
	mv a0, t0			/* token */
	mv a1, sp			/* regargs */
	addi a2, sp, 96			/* entry_sp */
	call portal_tramp_hit
	ld ra, 88(sp)
	ld s0, 80(sp)
	addi sp, sp, 96
	ret

#elif defined(CONFIG_LOONGARCH)
	.balign 4
portal_tramp_common:
.Lportal_tramp_common:
	/* entry: t0 = stub; a0-a7 */
	addi.d $sp, $sp, -80
	st.d $ra, $sp, 72
	st.d $a0, $sp, 0
	st.d $a1, $sp, 8
	st.d $a2, $sp, 16
	st.d $a3, $sp, 24
	st.d $a4, $sp, 32
	st.d $a5, $sp, 40
	st.d $a6, $sp, 48
	st.d $a7, $sp, 56
	move $a3, $ra			/* ra */
	move $a0, $t0			/* token */
	move $a1, $sp			/* regargs */
	addi.d $a2, $sp, 80		/* entry_sp */
	bl portal_tramp_hit
	ld.d $ra, $sp, 72
	addi.d $sp, $sp, 80
	jr $ra
#endif
	.size portal_tramp_common, . - portal_tramp_common

#endif /* PORTAL_TRAMP_DIRECT */

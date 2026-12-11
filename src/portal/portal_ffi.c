#include "portal_internal.h"
#include <linux/slab.h>
#include <linux/kallsyms.h>

#include "portal_types.h"
#include "portal_tramp.h"

/*
 * Targets for the host's kffi tests. In each, the compiler -- not the host --
 * encodes or decodes one side of the call, so a host that lays out argument
 * words wrongly cannot agree with itself by accident. noinline: the host
 * needs each one's signature in the ISF, and GCC (x86_64 6.13) otherwise
 * described igloo_test_call_cb as an abstract inline instance, which
 * dwarf2json leaves out of the ISF's functions.
 */
struct igloo_cb_vals {
    int a; u64 b; int c; int d; u64 e; int f; u64 g; int h;
    int i; int j; int k; u64 l;
};
typedef u64 (*igloo_test_cb_t)(int a, u64 b, int c, int d, u64 e, int f, u64 g,
                               int h, int i, int j, int k, u64 l);

int igloo_test_function(int a, int b, int c, int d, int e, int f, int g, int h);
int igloo_test_64b_function(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h);
int igloo_test_mixed_function(int a, uint64_t b, int c, uint64_t d, int e, uint64_t f, int g, uint64_t h);
int igloo_test_function16(int a, int b, int c, int d, int e, int f, int g, int h,
                          int i, int j, int k, int l, int m, int n, int o, int p);
u64 igloo_test_mixed16(int a, u64 b, int c, int d, u64 e, int f, u64 g, int h, u64 i);
u64 igloo_test_call_cb(igloo_test_cb_t cb, const struct igloo_cb_vals *v);
void *igloo_kzalloc(size_t size);
void igloo_kfree(void *ptr);
int igloo_printk(const char *fmt, ...);

int igloo_test_function(int a, int b, int c, int d, int e, int f, int g, int h)
{
    printk(KERN_EMERG "igloo: test_function called with args: %x %x %x %x %x %x %x %x\n", 
           a, b, c, d, e, f, g, h);
    return a + b + c + d + e + f + g + h;
}

int igloo_test_64b_function(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h)
{
    printk(KERN_EMERG "igloo: test_64b_function called with args: %llx %llx %llx %llx %llx %llx %llx %llx\n", 
           a, b, c, d, e, f, g, h);
    return a + b + c + d + e + f + g + h;
}

int igloo_test_mixed_function(int a, uint64_t b, int c, uint64_t d, int e, uint64_t f, int g, uint64_t h)
{
    printk(KERN_EMERG "igloo: test_mixed_function called with args: %d %llx %d %llx %d %llx %d %llx\n", 
           a, b, c, d, e, f, g, h);
    return a + c + e + g + (int)(b + d + f + h);
}

/* 16 int words: every one past the argument registers is on the stack. */
noinline int igloo_test_function16(int a, int b, int c, int d, int e, int f, int g, int h,
                          int i, int j, int k, int l, int m, int n, int o, int p)
{
    printk(KERN_EMERG "igloo: test_function16 called with args: "
           "%x %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x\n",
           a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p);
    return a + b + c + d + e + f + g + h + i + j + k + l + m + n + o + p;
}

/*
 * Nine parameters: 9 words on a 64-bit kernel, exactly 16 on arm and mips o32
 * (pad words in front of b, g and i). The 64-bit result has both halves set,
 * so a host that keeps only one register of the returned pair sees it.
 */
noinline u64 igloo_test_mixed16(int a, u64 b, int c, int d, u64 e, int f, u64 g, int h, u64 i)
{
    printk(KERN_EMERG "igloo: test_mixed16 called with args: "
           "%d %llx %d %d %llx %d %llx %d %llx\n", a, b, c, d, e, f, g, h, i);
    return (u64)(s64)a + 2 * b + 3 * (u64)(s64)c + 4 * (u64)(s64)d + 5 * e +
           6 * (u64)(s64)f + 7 * g + 8 * (u64)(s64)h + 9 * i;
}

/*
 * Calls cb (a kffi callback, i.e. a trampoline) with twelve typed arguments:
 * 12 words on a 64-bit kernel, 18 on arm and mips o32, so the trampoline's
 * host reads stack arguments past the sixteenth word. Returns cb's result.
 */
noinline u64 igloo_test_call_cb(igloo_test_cb_t cb, const struct igloo_cb_vals *v)
{
    if (!cb || !v)
        return 0;
    return cb(v->a, v->b, v->c, v->d, v->e, v->f, v->g, v->h, v->i, v->j, v->k, v->l);
}

void* igloo_kzalloc(size_t size)
{
    /* The host calls this for kffi arguments, also inside a probe-context
     * portal call, which must not sleep. */
    void *ptr = kzalloc(size, igloo_portal_context_atomic() ? GFP_ATOMIC : GFP_KERNEL);
    if (!ptr) {
        printk(KERN_ERR "igloo: kzalloc failed for size %zu\n", size);
    }
    return ptr;
}

void igloo_kfree(void *ptr)
{
    if (ptr) {
        kfree(ptr);
    } else {
        printk(KERN_ERR "igloo: kfree called with NULL pointer\n");
    }
}

int igloo_printk(const char *fmt, ...)
{
    va_list args;
    int ret;

    va_start(args, fmt);
    ret = vprintk(fmt, args);
    va_end(args);

    return ret;
}


#ifdef CONFIG_X86_KERNEL_IBT
#include <asm/ibt.h>
#include <asm/cpufeature.h>
#include <linux/uaccess.h>

/*
 * With IBT (x86_64 6.13 has CONFIG_X86_KERNEL_IBT=y) an indirect call must
 * land on an ENDBR, or the CPU raises #CP and the kernel panics. At boot (and
 * at module load) the kernel overwrites the ENDBR of every function whose
 * address objtool never saw taken -- not exported, not stored anywhere -- so
 * an ffi_exec of such a function would be fatal. Refuse it instead. Only when
 * IBT is actually on: the sealing happens whether or not the CPU enforces it,
 * and without enforcement the call is fine. gen_endbr() rather than
 * is_endbr(), which also accepts the seal's poison.
 */
static bool portal_ffi_ibt_refuses(unsigned long fn)
{
    u32 insn;

    if (!cpu_feature_enabled(X86_FEATURE_IBT))
        return false;
    if (get_kernel_nofault(insn, (u32 *)fn))
        return true;
    return (insn & ~0x01000000U) != gen_endbr();    /* ENDBR32 -> ENDBR64 */
}

/*
 * The host calls these by name, and nothing in the module takes their
 * address, so objtool would seal them. Listing them here (as the trampoline
 * stubs do in asm) keeps their ENDBR.
 */
static void *const portal_ffi_noseal[] __used
    __attribute__((section(".discard.ibt_endbr_noseal"))) = {
    igloo_test_function, igloo_test_64b_function, igloo_test_mixed_function,
    igloo_test_function16, igloo_test_mixed16, igloo_test_call_cb,
    igloo_kzalloc, igloo_kfree, igloo_printk,
};
#else
static inline bool portal_ffi_ibt_refuses(unsigned long fn)
{
    return false;
}
#endif

/*
 * The one call every ffi_exec makes: PORTAL_FFI_MAX_WORDS word parameters,
 * so the compiler places argument word n where the ABI places the n-th
 * word-sized argument. Words past what the callee takes are ignored (every
 * ABI here is caller-cleans), and the host zeroes the ones it does not use.
 * A 16-parameter prototype also makes the caller allocate the ppc64 ELFv2
 * parameter save area, which a variadic callee (printk, snprintf) stores
 * its register arguments into.
 */
typedef unsigned long long (*portal_ffi_fn_t)(
    unsigned long, unsigned long, unsigned long, unsigned long,
    unsigned long, unsigned long, unsigned long, unsigned long,
    unsigned long, unsigned long, unsigned long, unsigned long,
    unsigned long, unsigned long, unsigned long, unsigned long);

static noinline unsigned long long portal_ffi_call_words(unsigned long fn,
                                                         const uint64_t *a)
{
#define W(i) ((unsigned long)a[i])
    return ((portal_ffi_fn_t)fn)(W(0), W(1), W(2), W(3), W(4), W(5), W(6), W(7),
                                 W(8), W(9), W(10), W(11), W(12), W(13), W(14), W(15));
#undef W
}

/*
 * Execute a function through the FFI mechanism: call func_ptr with the
 * argument words the host laid out (struct portal_ffi_call, portal_types.h).
 * A refused call is still answered with the struct, its status saying why.
 */
void handle_op_ffi_exec(portal_region *mem_region)
{
    struct portal_ffi_call *ffi_data;
    unsigned long fn;
    unsigned int i;

    BUILD_BUG_ON(PORTAL_FFI_MAX_WORDS != 16);   /* portal_ffi_fn_t's arity */

    igloo_pr_debug("igloo: Handling HYPER_OP_FFI_EXEC\n");

    ffi_data = (struct portal_ffi_call *)PORTAL_DATA(mem_region);
    fn = (unsigned long)ffi_data->func_ptr;
    ffi_data->result = 0;
    mem_region->header.op = HYPER_RESP_READ_OK;
    mem_region->header.size = sizeof(struct portal_ffi_call);

    if (!fn || !igloo_is_kernel_addr(fn)) {
        igloo_pr_debug("igloo: Invalid function pointer %p\n", (void *)fn);
        ffi_data->status = PORTAL_FFI_BAD_FUNC;
        return;
    }
    if (ffi_data->num_words > PORTAL_FFI_MAX_WORDS) {
        igloo_pr_debug("igloo: Too many argument words (%u > %d)\n",
                       ffi_data->num_words, PORTAL_FFI_MAX_WORDS);
        ffi_data->status = PORTAL_FFI_TOO_MANY_WORDS;
        return;
    }
    if (portal_ffi_ibt_refuses(fn)) {
        igloo_pr_debug("igloo: %pS has no ENDBR; refusing the call under IBT\n",
                       (void *)fn);
        ffi_data->status = PORTAL_FFI_NO_ENDBR;
        return;
    }
    for (i = ffi_data->num_words; i < PORTAL_FFI_MAX_WORDS; i++)
        ffi_data->args[i] = 0;

    igloo_pr_debug("igloo: Calling function at %p with %u argument words\n",
                   (void *)fn, ffi_data->num_words);
    ffi_data->status = PORTAL_FFI_OK;
    ffi_data->result = portal_ffi_call_words(fn, ffi_data->args);
    igloo_pr_debug("igloo: Function call completed with result: %llu\n",
                   (unsigned long long)ffi_data->result);
}

/*
 * Handle kallsyms_lookup operation
 * Looks up a symbol by name and returns its address
 */
void handle_op_kallsyms_lookup(portal_region *mem_region)
{
    unsigned long addr;

    igloo_pr_debug("igloo: Handling HYPER_OP_KALLSYMS_LOOKUP\n");

    addr = kallsyms_lookup_name((char*)PORTAL_DATA(mem_region));
    if (!addr)
        addr = portal_tramp_lookup_name((char*)PORTAL_DATA(mem_region));
    mem_region->header.size = addr;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}
#include "portal_internal.h"
#include <linux/slab.h>
#include <linux/kallsyms.h>

#include "portal_types.h"
#include "portal_tramp.h"
#include "ffi_stubs_generated.h"

int igloo_test_function(int a, int b, int c, int d, int e, int f, int g, int h);
int igloo_test_64b_function(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h);
int igloo_test_mixed_function(int a, uint64_t b, int c, uint64_t d, int e, uint64_t f, int g, uint64_t h);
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


/*
 * Execute a function through the FFI mechanism
 * This allows calling kernel functions dynamically with up to 12 arguments
 */
void handle_op_ffi_exec(portal_region *mem_region)
{
    struct portal_ffi_call *ffi_data;
    
    igloo_pr_debug("igloo: Handling HYPER_OP_FFI_EXEC\n");
    
    /* Map the data buffer to our FFI structure */
    ffi_data = (struct portal_ffi_call *)PORTAL_DATA(mem_region);

    /* Validate function pointer */
    if (!ffi_data->func_ptr || !igloo_is_kernel_addr((unsigned long)ffi_data->func_ptr)) {
        igloo_pr_debug("igloo: Invalid function pointer %p\n", (void *)(unsigned long)ffi_data->func_ptr);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        return;
    }
    
    /* Safety check on number of arguments - limit to 8 */
    if (ffi_data->num_args > 8) {
        igloo_pr_debug("igloo: Too many arguments (%u > 8)\n", ffi_data->num_args);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        return;
    }
    
    igloo_pr_debug("igloo: Calling function at %p with %u arguments (sig_mask: 0x%x)\n", 
                  (void *)(unsigned long)ffi_data->func_ptr, ffi_data->num_args, ffi_data->sig_mask);
    
    /* * The generated jump table handles all casting, architecture alignment,
     * and execution natively using the compiler's ABI rules. 
     * It automatically assigns the return value to ffi_data->result.
     */
    dispatch_ffi_call(ffi_data, ffi_data->sig_mask);
    
    igloo_pr_debug("igloo: Function call completed with result: %llu\n", (unsigned long long)ffi_data->result);
    mem_region->header.op = HYPER_RESP_READ_OK;
    mem_region->header.size = sizeof(struct portal_ffi_call);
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
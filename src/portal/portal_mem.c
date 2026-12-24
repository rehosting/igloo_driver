#include "portal_internal.h"
#include <linux/uaccess.h>
#include <linux/mm.h>     /* For access_ok */
#include <linux/thread_info.h>  /* For test_thread_flag */
#include <linux/compat.h>        /* For CONFIG_COMPAT */
#include <linux/version.h>

/* Helper function to determine if an address is in kernel space */
bool igloo_is_kernel_addr(unsigned long addr)
{
#if defined(CONFIG_ARM64)
    /* ARM64: Use proper macros from the kernel for address space checking */
    /* VA_BITS is typically 48 or 39 in ARM64 kernels */
    /* Kernel addresses have the high bits set like 0xffff... */
    unsigned long high_bits_mask = ~((1UL << VA_BITS) - 1);
    return (addr & high_bits_mask) == high_bits_mask;
    
#elif defined(CONFIG_X86_64)
    return (addr >= PAGE_OFFSET);
    
#elif defined(CONFIG_RISCV)
    /*
     * RISC-V has multiple kernel virtual ranges. Kernel stacks can live below
     * PAGE_OFFSET/KERNEL_LINK_ADDR (for example ff20... on the 6.13 virt
     * kernels), so classify against the user/kernel split instead. TASK_SIZE
     * is smaller in a riscv32 program, and the end of its stack is above it.
     */
    return addr >= TASK_SIZE_MAX;
    
#elif defined(CONFIG_PPC)
    return is_kernel_addr(addr);
    
#elif defined(CONFIG_MIPS)
    /* Handle both MIPS32 and MIPS64 */
    #if defined(CONFIG_64BIT)
        /* MIPS64: Very broad check for kernel address space */
        /* Kernel addresses have the most significant bit set on MIPS64 
           and are typically in the range 0xffffffff8xxxxxxx */
        return (addr >> 63) != 0; /* Check the MSB is set (sign bit) */
    #else
        /* MIPS32: Check for kernel address space (0x8/0x9/0xa/0xc) */
        return (addr >= 0x80000000);
    #endif
    
#else
    /* For other architectures, use a safer method that doesn't depend on specific memory protections */
    /* First try checking address_ok which is safer than the access_ok test we were using */
    if (addr >= TASK_SIZE)
        return true;

    /* Fallback to the old method if TASK_SIZE isn't defined */
    #ifndef VERIFY_READ
    #define VERIFY_READ 0
    #endif
    /* Use correct access_ok arity for kernel version */
    #if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
        return !(access_ok(VERIFY_READ, ((void __user *)(uintptr_t)addr), 1));
    #else
        return !(access_ok(((void __user *)(uintptr_t)addr), 1));
    #endif
#endif
}

/*
 * MIPS and LoongArch kernels do not recover from every bad kernel access, even
 * in the fault-safe copies below. An address that no segment implements raises
 * an address error, and one that is mapped straight to a physical address with
 * no memory behind it a bus or address error, not a page fault. Tell those
 * apart first; any other kernel address is left to the copy. (The uncached
 * windows are let through: device registers are read there.)
 */
#if defined(CONFIG_MIPS) || (defined(CONFIG_LOONGARCH) && defined(CONFIG_64BIT))
static bool igloo_kernel_addr_exists(unsigned long addr)
{
#ifdef CONFIG_MIPS
#ifdef CONFIG_64BIT
    if (addr < XKPHYS)
        return false;
    if (addr < XKSEG) {
        /* a cache mode in bits 59-61, then the physical address, of at least
         * 36 bits on every such CPU; ours have no memory above that */
        unsigned long phys = (addr << 5) >> 5;

        if (phys >> 36)
            return false;
        /* In every cache mode: which one the kernel's own mapping has depends
         * on the CPU (it is the uncached one on QEMU's). The board decodes
         * all of the first 512 MB, where its devices are. The kernel uses the
         * rest of the RAM at 2 GB and up; below that pfn_valid() (flat memory
         * map) is also true where nothing decodes, with less than 2 GB. */
        return phys < (512UL << 20) ||
               (phys >= (2UL << 30) && pfn_valid(PFN_DOWN(phys)));
    }
    if (addr < CKSEG0)              /* vmalloc; the last 2 GB are not there */
        return addr - XKSEG < (1UL << cpu_vmbits) - (1UL << 31);
#endif
    if (addr >= CKSEG0 && addr < CKSEG1)
        return pfn_valid(PFN_DOWN(CPHYSADDR(addr)));
    return true;
#else
    if (addr >> 60 == CACHE_BASE >> 60) {
        unsigned long phys = addr & TO_PHYS_MASK;

        /* pfn_valid() is true for a whole 512 MB section that has any memory.
         * RAM is below 256 MB and from 2 GB up to high_memory. */
        return !((addr << 4) >> (DMW_PABITS + 4)) &&
               addr < (unsigned long)high_memory &&
               (phys < (256UL << 20) || phys >= (2UL << 30)) &&
               pfn_valid(PFN_DOWN(phys));
    }
    if (addr >> 60 == 0x8 || addr >> 60 == 0xa)         /* uncached */
        return !((addr << 4) >> (DMW_PABITS + 4));
    return addr >= -(1UL << cpu_vabits);                /* translated */
#endif
}

#else
static bool igloo_kernel_addr_exists(unsigned long addr)
{
    return true;
}
#endif

static bool igloo_kernel_range_exists(unsigned long addr, size_t size)
{
    unsigned long last = addr + size - 1;

    /*
     * Nothing is ever mapped in the last page (error pointers), and the 4.10
     * x86_64 copy faults outside its fixup when a write fails on the last byte.
     * At most a page is copied: no gap fits between the two ends.
     */
    return !size || (last >= addr && !IS_ERR_VALUE(last) &&
                     igloo_kernel_addr_exists(addr) &&
                     igloo_kernel_addr_exists(last));
}

static long igloo_kernel_read_nofault(void *dst, const void *src, size_t size)
{
    if (!igloo_kernel_range_exists((unsigned long)src, size))
        return -EFAULT;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    return copy_from_kernel_nofault(dst, src, size);
#else
    return probe_kernel_read(dst, src, size);
#endif
}

/*
 * Copy a string from a kernel address that may be bad, up to size - 1
 * characters, and terminate it. Returns its length, or -EFAULT if a byte of it
 * can't be read. Reads at most to the end of the 64-byte line that holds the
 * NUL. (The kernel's own strncpy_from_kernel_nofault() is not exported.)
 */
static long igloo_kernel_read_str(char *dst, const char *src, size_t size)
{
    size_t done = 0;

    while (done < size - 1) {
        size_t chunk = min_t(size_t, size - 1 - done,
                             64 - ((unsigned long)(src + done) & 63));
        char *nul;

        if (igloo_kernel_read_nofault(dst + done, src + done, chunk))
            return -EFAULT;
        nul = memchr(dst + done, '\0', chunk);
        if (nul)
            return nul - dst;
        done += chunk;
    }
    dst[done] = '\0';
    return done;
}

static long igloo_kernel_write_nofault(void *dst, const void *src, size_t size)
{
    if (!igloo_kernel_range_exists((unsigned long)dst, size))
        return -EFAULT;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    return copy_to_kernel_nofault(dst, src, size);
#else
    return probe_kernel_write(dst, src, size);
#endif
}

/*
 * copy_{to,from}_user for a portal op. A portal call can come from a probe
 * handler (the kprobes API, kretprobes, the exit and signal hooks), where
 * IRQs are off or preemption is disabled. A user access that needs a page fault there must fail, not be
 * serviced: with preempt counting the kernel already refuses the fault, but
 * without it (PREEMPT_NONE, e.g. armel 4.10) the fault handler runs and can
 * sleep with IRQs off, e.g. ext4_page_mkwrite on a shared file page hits
 * BUG_ON(irqs_disabled()). With page faults disabled the copy returns the
 * bytes it could not copy and the host gets WRITE_FAIL / READ_PARTIAL.
 */
static bool portal_user_fault_ok(void)
{
    return !irqs_disabled() && !in_atomic();
}

static unsigned long portal_copy_to_user(void __user *to, const void *from,
                                         unsigned long n)
{
    unsigned long left;

    if (portal_user_fault_ok())
        return copy_to_user(to, from, n);
    pagefault_disable();
    left = copy_to_user(to, from, n);
    pagefault_enable();
    return left;
}

static unsigned long portal_copy_from_user(void *to, const void __user *from,
                                           unsigned long n)
{
    unsigned long left;

    if (portal_user_fault_ok())
        return copy_from_user(to, from, n);
    pagefault_disable();
    left = copy_from_user(to, from, n);
    pagefault_enable();
    return left;
}

int portal_task_mm_peek(struct task_struct *task, struct mm_struct **mm, bool *locked)
{
    *locked = false;
    if (task == current) {
        *mm = (task->flags & PF_KTHREAD) ? NULL : READ_ONCE(task->mm);
        return 0;
    }
    if (igloo_portal_context_atomic()) {
        /*
         * task_lock is not an irq-safe lock, so don't touch it from
         * interrupt context, and only try it otherwise: this probe may have
         * hit inside that very task_lock section on this CPU.
         */
        if (in_interrupt() || !spin_trylock(&task->alloc_lock))
            return -EWOULDBLOCK;
    } else {
        task_lock(task);
    }
    *locked = true;
    *mm = (task->flags & PF_KTHREAD) ? NULL : task->mm;
    return 0;
}

void handle_op_read(portal_region *mem_region)
{
    int resp;
    unsigned long addr = mem_region->header.addr;
    size_t size = mem_region->header.size;
    bool is_kernel_address = igloo_is_kernel_addr(addr);
    
    igloo_pr_debug("igloo: Handling HYPER_OP_READ: addr=%#llx, size=%#llx\n",
        (unsigned long long)addr, (unsigned long long)size);
    
    if (is_kernel_address) {
        // Handle kernel memory, including stack/vmalloc/module addresses.
        igloo_pr_debug("igloo: Reading from kernel address %#lx, size %zu\n", addr, size);
        if (size > CHUNK_SIZE) {
            igloo_pr_debug("igloo: Requested size too large, truncating to %zu\n", (size_t)CHUNK_SIZE);
            size = CHUNK_SIZE;
        }

        resp = igloo_kernel_read_nofault(PORTAL_DATA(mem_region), (void *)addr, size);
        if (resp == 0) {
            mem_region->header.op = HYPER_RESP_READ_OK;
            mem_region->header.size = size;
        } else {
            igloo_pr_debug(
                "igloo: kernel read failed for addr %#lx, size %zu, resp %d\n",
                addr, size, resp);
            mem_region->header.op = HYPER_RESP_READ_FAIL;
        }
    } else {
        // Handle user memory - use copy_from_user
        resp = portal_copy_from_user(
            (void*)PORTAL_DATA(mem_region),
            (const void __user *)(uintptr_t)addr,
            size);
        if (resp == 0) {
            mem_region->header.op = HYPER_RESP_READ_OK;
        } else if (resp > 0) {
            igloo_pr_debug(
                "igloo: copy_from_user partially failed for addr %#lx, size %zu, resp %d\n",
                addr, size, resp);
            mem_region->header.op = HYPER_RESP_READ_PARTIAL;
            mem_region->header.size = (size - resp);
        } else {
            igloo_pr_debug(
                "igloo: copy_from_user failed for addr %#lx, size %zu, resp %d\n",
                addr, size, resp);
            mem_region->header.op = HYPER_RESP_READ_FAIL;
        }
    }
}

void handle_op_write(portal_region *mem_region)
{
    int resp;
    unsigned long addr = mem_region->header.addr;
    size_t size = mem_region->header.size;
    
    igloo_pr_debug("igloo: Handling HYPER_OP_WRITE: addr=%#llx, size=%#llx\n",
        (unsigned long long)addr, (unsigned long long)size);
    
    if (igloo_is_kernel_addr(addr)) {
        // Handle kernel memory writes, including stack/vmalloc/module addresses.
        igloo_pr_debug("igloo: Writing to kernel address %#lx, size %zu\n", addr, size);
        
        if (size > CHUNK_SIZE) {
            igloo_pr_debug("igloo: Requested size too large, truncating to %zu\n", (size_t)CHUNK_SIZE);
            size = CHUNK_SIZE;
        }

        resp = igloo_kernel_write_nofault((void *)addr, PORTAL_DATA(mem_region), size);
        if (resp == 0) {
            igloo_pr_debug("igloo: Successfully wrote to kernel address %#lx\n", addr);
            mem_region->header.op = HYPER_RESP_WRITE_OK;
        } else {
            igloo_pr_debug(
                "igloo: kernel write failed for addr %#lx, size %zu, resp %d\n",
                addr, size, resp);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        }
    } else if (size > CHUNK_SIZE) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
    } else {
        // Handle user memory writes - use copy_to_user
        resp = portal_copy_to_user(
            (void __user *)(uintptr_t)addr,
            PORTAL_DATA(mem_region),
            size);
        
        if (resp == 0) {
            igloo_pr_debug("igloo: Successfully wrote to user address %#lx\n", addr);
            mem_region->header.op = HYPER_RESP_WRITE_OK;
        } else {
            igloo_pr_debug(
                "igloo: copy_to_user failed for addr %#lx, size %zu, resp %d\n",
                addr, size, resp);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        }
    }
}

/*
 * HYPER_OP_WRITE_LAST: the host's final op for this portal call. Do the same
 * write as HYPER_OP_WRITE (copy_to_user for a user address, so the guest's
 * fault handling applies: copy-on-write, zero page, read-only mappings,
 * dirty tracking), then end the portal loop without another hypercall
 * (igloo_portal checks the op). The result is not reported to the host.
 */
void handle_op_write_last(portal_region *mem_region)
{
    struct portal_bounce *b = portal_bounce;
    unsigned long addr = mem_region->header.addr;
    size_t size = mem_region->header.size;

    /* The host filled the bounce buffer for this call (see portal_types.h). */
    if (b && READ_ONCE(b->owner) == (unsigned long)mem_region) {
        if (size > b->size || igloo_is_kernel_addr(addr) ||
            portal_copy_to_user((void __user *)addr, b->data, size))
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        else
            mem_region->header.op = HYPER_RESP_WRITE_OK;
        smp_store_release(&b->owner, 0);
        return;
    }
    handle_op_write(mem_region);
}

void handle_op_read_str(portal_region *mem_region)
{
    unsigned long addr = (mem_region->header.addr);
    unsigned long max_size = (mem_region->header.size);
    ssize_t copied = 0;
    char *buf = PORTAL_DATA(mem_region);

    if (max_size == 0 || max_size > CHUNK_SIZE - 1){
        max_size = CHUNK_SIZE - 1;
    }
    igloo_pr_debug("igloo: Handling HYPER_OP_READ_STR: addr=%#lx, max_size=%lu\n", addr, max_size);

    if (igloo_is_kernel_addr(addr)) {
        igloo_pr_debug("igloo: Reading string from kernel address %#lx\n", addr);

        copied = -EFAULT;
        if (virt_addr_valid((void *)addr))
            copied = igloo_kernel_read_str(buf, (const char *)addr, max_size);
        if (copied < 0) {
            igloo_pr_debug("igloo: Cannot read kernel address %#lx\n", addr);
            mem_region->header.op = HYPER_RESP_READ_FAIL;
            mem_region->header.size = 0;
            return;
        }

        igloo_pr_debug("igloo: Read kernel string (len=%zd)\n", copied);
        mem_region->header.size = (copied);
        mem_region->header.op = (HYPER_RESP_READ_OK);
    } else {
        // Handle user string - use strncpy_from_user
        copied = strncpy_from_user(buf, (const char __user *)addr, max_size);
        if (copied < 0) {
            igloo_pr_debug("igloo: strncpy_from_user failed for addr %#lx, max_size %lu, ret %zd\n",
                          addr, max_size, copied);
            mem_region->header.op = (HYPER_RESP_READ_FAIL);
            mem_region->header.size = 0;
        } else {
            mem_region->header.size = (copied);
            mem_region->header.op = (HYPER_RESP_READ_OK);
            igloo_pr_debug("igloo: Read user string (len=%zd)\n", copied);
            
            // Ensure proper null termination
            if (copied < CHUNK_SIZE) {
                buf[copied] = '\0';
            } else {
                buf[CHUNK_SIZE - 1] = '\0';
            }
        }
    }
}

// Handler for reading an array of pointers to null-terminated strings, terminated by a NULL pointer
// Returns: header.size = number of strings included, header.addr = 1 if more remain, 0 if all included
void portal_read_ptr_array(portal_region *mem_region, bool user_only)
{
    unsigned long ptr_array_addr = mem_region->header.addr;
    size_t max_buf = CHUNK_SIZE;
    size_t buf_offset = 0;
    unsigned long user_ptr = 0;
    char *buf = PORTAL_DATA(mem_region);
    void __user *user_ptr_array = (void __user *)ptr_array_addr;
    char tmp[128];
    int ret;
    size_t user_ptr_size, len;
    bool is_32bit = false;

    /* Check if we're dealing with a 32-bit process on 64-bit kernel
     * using architecture-specific flags for 32-bit processes.
     */
#ifdef CONFIG_COMPAT
#ifdef TIF_32BIT
    is_32bit = is_32bit || test_thread_flag(TIF_32BIT);
#endif // TIF_32BIT

#ifdef TIF_32BIT_ADDR
    is_32bit = is_32bit || test_thread_flag(TIF_32BIT_ADDR);
#endif // TIF_32BIT_ADDR

#ifdef TIF_32BIT_REGS
    is_32bit = is_32bit || test_thread_flag(TIF_32BIT_REGS);
#endif // TIF_32BIT_REGS

#ifdef TIF_IA32
    is_32bit = is_32bit || test_thread_flag(TIF_IA32);
#endif // TIF_IA32

#ifdef TIF_ADDR32
    is_32bit = is_32bit || test_thread_flag(TIF_ADDR32);
#endif // TIF_ADDR32
#endif // CONFIG_COMPAT
    user_ptr_size = is_32bit ? sizeof(u32) : sizeof(unsigned long);

    while (buf_offset < max_buf) {
        // Read pointer from user or kernel
        if (!user_only && igloo_is_kernel_addr((unsigned long)user_ptr_array)) {
            if (igloo_kernel_read_nofault(&user_ptr, (void *)user_ptr_array,
                                          sizeof(user_ptr)))
                break;
        } else {
            // For user addresses, handle 32-bit vs 64-bit
            if (is_32bit) {
                u32 ptr32;
                if (copy_from_user(&ptr32, user_ptr_array, sizeof(u32))) {
                    break;
                }
                user_ptr = (unsigned long)ptr32;
            } else {
                if (copy_from_user(&user_ptr, user_ptr_array,
                                   sizeof(unsigned long))) {
                    break;
                }
            }
        }

        if (!user_ptr)
            break;

        // Read string from pointer
        if (!user_only && igloo_is_kernel_addr(user_ptr)) {
            if (igloo_kernel_read_str(tmp, (const char *)user_ptr, sizeof(tmp)) < 0)
                break;
        } else {
            ret = strncpy_from_user(tmp, (const char __user *)user_ptr, sizeof(tmp) - 1);
            if (ret < 0) break;
            tmp[sizeof(tmp) - 1] = '\0';
        }
        len = strnlen(tmp, sizeof(tmp));
        if (buf_offset + len + 1 > max_buf) {
            break;
        }
        memcpy(buf + buf_offset, tmp, len);
        buf[buf_offset + len] = '\0';
        buf_offset += len + 1;
        user_ptr_array = (char *)user_ptr_array + user_ptr_size;
    }
    mem_region->header.size = buf_offset;
    mem_region->header.op = HYPER_RESP_READ_OK;
}

void handle_op_read_ptr_array(portal_region *mem_region)
{
    portal_read_ptr_array(mem_region, false);
}

void handle_op_copy_buf_guest(portal_region *mem_region)
{
    region_header *req = &mem_region->header;
    void * data = PORTAL_DATA(mem_region);
    void * buf;
    
    size_t copy_size = min_t(size_t, req->size, sizeof(mem_region->raw));
    
    igloo_pr_debug("igloo: Handling COPY_BUF_GUEST for size %llu\n", (unsigned long long) req->size);

    // kzalloc takes size_t, so this handles truncation on 32-bit systems implicitly
    /* From a probe handler (an atomic portal call) this must not sleep. */
    buf = kzalloc(req->size, igloo_portal_context_atomic() ?
                             GFP_ATOMIC | __GFP_NOWARN : GFP_KERNEL);
    if (!buf) {
        igloo_pr_debug("igloo: kzalloc failed for size %llu\n", (unsigned long long) req->size);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        return;
    }
    memcpy(buf, data, copy_size);

    // Cast the pointer to unsigned long to safely store it in the 64-bit header field
    mem_region->header.size = (unsigned long)buf;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

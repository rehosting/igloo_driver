#include "portal_internal.h"
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/list.h>
#include <linux/atomic.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/fs.h>
#include <linux/file.h>        // Required for fput()
#include <linux/shmem_fs.h>    // Required for shmem_file_setup()
#include <linux/vmalloc.h>     // Required for vzalloc()
#include <linux/err.h>
#include <linux/kprobes.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/signal.h> // fatal_signal_pending()
#else
#include <linux/sched.h>
#endif
#include <linux/magic.h>       // PROC_SUPER_MAGIC

#include "../args.h"
#include "portal_procfs.h"
#include "portal_mmap.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
#define IGLOO_NEEDS_PROC_PERMANENT_CLEAR 1
#else
#define IGLOO_NEEDS_PROC_PERMANENT_CLEAR 0
#endif

static LIST_HEAD(procfs_entry_list);
static atomic_t procfs_entry_id = ATOMIC_INIT(1);
static DEFINE_SPINLOCK(procfs_entry_lock);

static LIST_HEAD(procfs_dir_list);
static atomic_t procfs_dir_id = ATOMIC_INIT(1);
static DEFINE_SPINLOCK(procfs_dir_lock);

struct portal_procfs_pid_template {
    struct list_head list;
    char *parent;
    char *name;
    struct portal_procfs_entry *entry;
};

static LIST_HEAD(procfs_pid_template_list);
static DEFINE_SPINLOCK(procfs_pid_template_lock);
static struct proc_dir_entry *pid_template_parent;

struct procfs_lookup_ctx {
    struct dentry *dentry;
};

static struct kretprobe proc_tgid_base_lookup_probe;

static void igloo_remove_proc_entry(const char *name, struct proc_dir_entry *parent);
int igloo_proxy_mmap(struct file *file, struct vm_area_struct *vma);

static ssize_t igloo_fetch_mmap_page(struct file *file, void *buffer, loff_t offset, size_t size)
{
    loff_t pos = offset;
    ssize_t ret;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    mm_segment_t old_fs; // FIXED: C90 declaration at the top
#endif

    if (!file || !file->f_op || !file->f_op->read) {
        printk(KERN_ERR "igloo_mmap: No .read hook available to trampoline.\n");
        return -EINVAL;
    }

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    old_fs = get_fs();
    set_fs(KERNEL_DS);
#endif

    /*
     * mmap() holds the caller's mmap lock. If the model looks at a page of the
     * program that isn't there, the fault would wait for that lock forever;
     * with page faults off the access fails instead.
     */
    pagefault_disable();
    ret = file->f_op->read(file, (char __user *)buffer, size, &pos);
    pagefault_enable();

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    set_fs(old_fs);
#endif

    return ret;
}

static void *igloo_shm_stage_try(size_t size, gfp_t gfp)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
    return kvzalloc(size, gfp);
#else
    return __vmalloc(size, gfp | __GFP_HIGHMEM | __GFP_ZERO, PAGE_KERNEL);
#endif
}

/*
 * Staging buffer for a mapping of *@size bytes; *@size becomes the size of the
 * buffer. Up to IGLOO_SHM_STAGE_MAX that is the whole mapping if the memory is
 * there, otherwise IGLOO_SHM_STAGE_MIN.
 */
static void *igloo_shm_stage_alloc(size_t *size)
{
    void *buffer;

    if (*size > IGLOO_SHM_STAGE_MIN && *size <= IGLOO_SHM_STAGE_MAX) {
        buffer = igloo_shm_stage_try(*size, GFP_KERNEL | __GFP_NOWARN);
        if (buffer)
            return buffer;
    }
    *size = min_t(size_t, *size, IGLOO_SHM_STAGE_MIN);
    return igloo_shm_stage_try(*size, GFP_KERNEL);
}

static void igloo_shm_stage_free(void *buffer)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
    kvfree(buffer);
#else
    vfree(buffer);
#endif
}

/*
 * Fill [@off, @end) of a shmem backing file from the pseudofile's modeled read,
 * one staging buffer at a time. A read that returns less than asked is the end
 * of the data (*@eof), and so is an error at offset 0 (a model with no read
 * returns -EINVAL); the rest of the sparse file reads as zeros.
 *
 * Anything else that stops the copy is returned as an error, and the caller
 * must drop the file: it is cached for the life of the device, so a partly
 * seeded one would be served to every later mapping, and its zeros written back
 * over the host's data. That includes a read error after data was read.
 */
static int igloo_shm_seed(struct file *file, struct file *shm_file, loff_t off, loff_t end,
                          bool *eof)
{
    size_t stage_sz = min_t(u64, end - off, SIZE_MAX);
    void *buffer = igloo_shm_stage_alloc(&stage_sz);
    int err = 0;

    if (!buffer)
        return -ENOMEM;

    while (off < end) {
        size_t chunk = min_t(loff_t, end - off, stage_sz);
        loff_t pos = off;
        ssize_t bytes, written;

        if (fatal_signal_pending(current)) {
            err = -EINTR;
            break;
        }

        bytes = igloo_fetch_mmap_page(file, buffer, off, chunk);
        if (bytes < 0 && off) {
            pr_warn_ratelimited("igloo: mmap of %pD2 failed: modeled read at offset %lld returned %zd\n",
                                file, off, bytes);
            err = bytes >= -MAX_ERRNO ? bytes : -EIO;
            break;
        }
        if (bytes <= 0) {
            *eof = true;
            break;
        }
        // A model may claim more than it was asked for; the buffer is @chunk long
        bytes = min_t(ssize_t, bytes, chunk);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
        written = kernel_write(shm_file, buffer, bytes, &pos);
#else
        {
            // vfs_write handles the write vs write_iter abstraction
            mm_segment_t old_fs = get_fs();
            set_fs(KERNEL_DS);
            written = vfs_write(shm_file, (char __user *)buffer, bytes, &pos);
            set_fs(old_fs);
        }
#endif
        if (written != bytes) {
            // Short: a fatal signal, or no memory for the next page
            if (written < 0)
                err = written;
            else
                err = fatal_signal_pending(current) ? -EINTR : -ENOMEM;
            break;
        }
        if ((size_t)bytes < chunk) {
            *eof = true;
            break;
        }
        off += chunk;
        cond_resched();
    }

    igloo_shm_stage_free(buffer);
    return err;
}

/*
 * Offset of the first data at or after @off in the backing file, or @size if
 * only holes are left.
 *
 * Calls ->llseek directly: on 4.10 a file from shmem_file_setup() has no
 * FMODE_LSEEK, so vfs_llseek() returns -ESPIPE. If the seek is missing or fails
 * for any reason but "no more data", report @off as data: copying a hole is
 * slow, but not copying data would lose the guest's writes.
 */
static loff_t igloo_shm_next_data(struct file *shm_file, loff_t off, loff_t size)
{
    loff_t data;

    if (!shm_file->f_op->llseek)
        return off;
    data = shm_file->f_op->llseek(shm_file, off, SEEK_DATA);
    if (data == -ENXIO)
        return size;
    if (data < off) {
        pr_warn_once("igloo: SEEK_DATA on an mmap backing file returned %lld; copying all of it\n", data);
        return off;
    }
    return min(data, size);
}

/*
 * Push the shmem backing file back through the pseudofile's modeled write, one
 * staging buffer at a time, each at its own offset. Stops at the first error.
 * The caller holds the entry's shm_lock and has checked f_op->write.
 *
 * Buffers that would hold only holes are skipped: nothing was seeded or stored
 * there. Besides the host calls, that saves guest memory: a 4.10 kernel
 * allocates the page when the kernel reads a hole in a shmem file, and this
 * file is never freed.
 */
void igloo_shm_flush(struct file *file, struct igloo_shm *shm)
{
    struct file *shm_file = shm->file;
    // Not i_size: past len nothing was read from the model, so don't write zeros there
    loff_t size = shm->len;
    loff_t off = igloo_shm_next_data(shm_file, 0, size);
    size_t stage_sz = size;
    ssize_t ret = 0;
    void *buffer;

    if (off >= size)
        return;

    buffer = igloo_shm_stage_alloc(&stage_sz);
    if (!buffer) {
        off = 0;
        ret = -ENOMEM;
        goto out;
    }

    for (off = 0; off < size; cond_resched()) {
        loff_t data = igloo_shm_next_data(shm_file, off, size);
        size_t chunk;
        loff_t rpos, wpos;
        ssize_t bytes;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
        mm_segment_t old_fs;
#endif

        // Skip whole buffers only, so each call is at the same offset every time
        while (data - off >= stage_sz)
            off += stage_sz;
        if (data >= size)
            break;
        chunk = min_t(loff_t, size - off, stage_sz);
        rpos = wpos = off;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
        bytes = kernel_read(shm_file, buffer, chunk, &rpos);
#else
        old_fs = get_fs();
        set_fs(KERNEL_DS);
        bytes = vfs_read(shm_file, (char __user *)buffer, chunk, &rpos);
        set_fs(old_fs);
#endif
        if (bytes <= 0) {
            ret = bytes ? bytes : -EIO;
            break;
        }

        // The modeled write takes a kernel pointer: the host reads guest
        // virtual memory directly.
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
        old_fs = get_fs();
        set_fs(KERNEL_DS);
        ret = file->f_op->write(file, (const char __user *)buffer, bytes, &wpos);
        set_fs(old_fs);
#else
        ret = file->f_op->write(file, (const char __user *)buffer, bytes, &wpos);
#endif
        if (ret < 0)
            break;
        off += bytes;
    }

    igloo_shm_stage_free(buffer);
out:
    if (ret < 0)
        pr_warn_ratelimited("igloo: write-back of mmap of %pD2 stopped at offset %lld of %lld: %zd\n",
                            file, off, size, ret);
}

/* -EINVAL if @vma reaches past the last page of a device of @mmap_size bytes. */
int igloo_mmap_check(struct vm_area_struct *vma, uint64_t mmap_size)
{
    // In pages, so nothing overflows: a 32-bit vm_pgoff reaches past 4 GB
    uint64_t limit = (mmap_size >> PAGE_SHIFT) + !!(mmap_size & (PAGE_SIZE - 1));

    if (!mmap_size)
        return 0;
    if (vma->vm_pgoff > limit || vma_pages(vma) > limit - vma->vm_pgoff) {
        pr_info_ratelimited("igloo: mmap of %pD2 refused: pages %lu+%lu are past its size, %llu bytes\n",
                            vma->vm_file, vma->vm_pgoff, vma_pages(vma), mmap_size);
        return -EINVAL;
    }
    return 0;
}

/* Map a device's guest physical region, assigned by the host, at vma->vm_pgoff. */
int igloo_mmap_phys(struct vm_area_struct *vma, uint64_t phys_addr, uint64_t mmap_size)
{
    size_t size = vma->vm_end - vma->vm_start;
    int ret = igloo_mmap_check(vma, mmap_size);

    if (ret)
        return ret;

    if (mmap_size) {
        uint64_t start = phys_addr + ((uint64_t)vma->vm_pgoff << PAGE_SHIFT);
        uint64_t last = start + size - 1;

        // Without 64-bit physical addresses the page tables would drop the high bits
        if (start < phys_addr || last < start || (phys_addr_t)last != last)
            return -EINVAL;
        phys_addr = start;
    }
    // Without a size the offset stays ignored: past the first pages there may
    // be another device

    vma->vm_page_prot = igloo_mmap_phys_pgprot(vma->vm_page_prot);
    return remap_pfn_range(vma, vma->vm_start, phys_addr >> PAGE_SHIFT, size,
                           vma->vm_page_prot);
}

/*
 * Make the shmem backing ready for @vma: create it on the first mmap(), and
 * read what @vma can reach and earlier mappings could not from the model.
 *
 * With a known device size the file covers the whole device, so a later mapping
 * can be longer than the first. Only the part up to the furthest mapping is
 * read: the device may be much larger than the guest's memory. Without a size,
 * the first mapping's length is all there is. The caller holds shm_lock.
 */
int igloo_shm_prepare(struct file *file, struct vm_area_struct *vma, const char *name,
                      uint64_t mmap_size, struct igloo_shm *shm)
{
    loff_t size = vma->vm_end - vma->vm_start;
    loff_t end = size;
    struct file *shm_file = shm->file;
    int ret;

    if (shm_file && !mmap_size)
        return 0;

    if (mmap_size) {
        const uint64_t page_mask = ~(uint64_t)(PAGE_SIZE - 1);
        uint64_t max = MAX_LFS_FILESIZE & page_mask;
        uint64_t end_page = (uint64_t)vma->vm_pgoff + vma_pages(vma);

        size = mmap_size < max ? (mmap_size + PAGE_SIZE - 1) & page_mask : max;
        end = end_page < (size >> PAGE_SHIFT) ? end_page << PAGE_SHIFT : size;
    }

    if (!shm_file) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
        shm_file = shmem_kernel_file_setup(name, size, vma->vm_flags | VM_NORESERVE);
#else
        shm_file = shmem_file_setup(name, size, vma->vm_flags | VM_NORESERVE);
#endif
        if (IS_ERR(shm_file))
            return PTR_ERR(shm_file);
    }

    if (end > shm->len && !shm->eof) {
        bool eof = false;

        ret = igloo_shm_seed(file, shm_file, shm->len, end, &eof);
        if (ret) {
            // len is unchanged, and a new file is not kept: the next mmap() starts over
            if (!shm->file)
                fput(shm_file);
            return ret;
        }
        shm->eof = eof;
    }

    shm->file = shm_file;
    shm->len = max(shm->len, end);
    return 0;
}

/* Point @vma at the shmem backing file and let shmem handle the rest. */
int igloo_shm_mmap(struct vm_area_struct *vma, struct file *shm_file, uint64_t mmap_size)
{
    if (vma->vm_file)
        fput(vma->vm_file);
    // The mapping holds its own reference; the entry keeps the file cached
    vma->vm_file = get_file(shm_file);

    if (mmap_size) {
        // mremap() could reach pages that were not read from the model yet
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        vm_flags_set(vma, VM_DONTEXPAND);
#else
        vma->vm_flags |= VM_DONTEXPAND;
#endif
    }

    if (shm_file->f_op && shm_file->f_op->mmap)
        return shm_file->f_op->mmap(shm_file, vma);
    return -ENODEV;
}

int igloo_proxy_mmap(struct file *file, struct vm_area_struct *vma)
{
    // Retrieve our tracking structure from the proc inode using the correct API for the kernel version
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    struct portal_procfs_entry *pe = pde_data(file_inode(file));
#else
    struct portal_procfs_entry *pe = PDE_DATA(file_inode(file));
#endif
    struct file *shm_file;
    int ret;

    if (!pe) {
        printk(KERN_ERR "igloo_mmap: No portal tracking data found for inode\n");
        return -ENODEV;
    }

    if (pe->mmap_phys_addr) {
        // NATIVE QEMU MMAP: Directly map the physical address assigned by Penguin
        return igloo_mmap_phys(vma, pe->mmap_phys_addr, pe->mmap_size);
    }

    ret = igloo_mmap_check(vma, pe->mmap_size);
    if (ret)
        return ret;

    mutex_lock(&pe->shm_lock);
    ret = igloo_shm_prepare(file, vma, pe->name, pe->mmap_size, &pe->shm);
    shm_file = pe->shm.file;
    mutex_unlock(&pe->shm_lock);
    if (ret)
        return ret;

    return igloo_shm_mmap(vma, shm_file, pe->mmap_size);
}

// Add this forward declaration before any use of find_proc_dir_by_id
static struct proc_dir_entry *find_proc_dir_by_id(int id)
{
    struct portal_procfs_dir *dir;
    struct proc_dir_entry *entry = NULL;

    spin_lock(&procfs_dir_lock);
    list_for_each_entry(dir, &procfs_dir_list, list) {
        if (dir->id == id) {
            entry = dir->entry;
            break;
        }
    }
    spin_unlock(&procfs_dir_lock);
    return entry;
}

static void igloo_flush_shm_to_hypervisor(struct file *file, struct portal_procfs_entry *pe)
{
    if (!pe || !pe->shm.file) return;
    if (!file->f_op || !file->f_op->write) return; // Python didn't provide a write hook

    mutex_lock(&pe->shm_lock);
    igloo_shm_flush(file, &pe->shm);
    mutex_unlock(&pe->shm_lock);
}

/*
 * Is @file a procfs file Penguin models (created by procfs_create_file)?
 *
 * The inode's private data is our portal_procfs_entry only for our own files;
 * for anyone else's it is their pointer (or NULL, for /proc/<pid>/ files). So
 * the pointer is only compared with the entries we created, never followed.
 * Entries are not freed, so a match can't be a reused address.
 *
 * 5.17+ only: there pde_data() just reads inode->i_private. The older
 * PDE_DATA() dereferences the proc_dir_entry, which /proc/<pid>/ inodes do not
 * have.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
bool portal_procfs_is_modelled(struct file *file)
{
    struct inode *inode = file_inode(file);
    struct portal_procfs_entry *pe;
    void *data;
    bool found = false;

    if (inode->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;
    data = pde_data(inode);
    if (!data)
        return false;

    spin_lock(&procfs_entry_lock);
    list_for_each_entry(pe, &procfs_entry_list, list) {
        if (pe == data) {
            found = true;
            break;
        }
    }
    spin_unlock(&procfs_entry_lock);
    return found;
}
#endif

static int igloo_proxy_release(struct inode *inode, struct file *file)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    struct portal_procfs_entry *pe = pde_data(inode);
#else
    struct portal_procfs_entry *pe = PDE_DATA(inode);
#endif

    // 1. Flush any mmap writebacks to Python
    if (pe && pe->shm.file) {
        igloo_flush_shm_to_hypervisor(file, pe);
    }

    // 2. We don't have direct access to the original uops struct here, 
    // but you could store the original `release` pointer in `pe` if you need to
    // explicitly forward the release event to Python.
    // For now, if the file is closed, the VFS handles the cleanup.
    if (pe && pe->python_release) {
        int (*py_release)(struct inode *, struct file *) = pe->python_release;
        return py_release(inode, file);
    }

    return 0;
}


#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,6,0)
static inline const struct proc_ops *
igloo_convert_ops_to_proc_ops(const struct igloo_proc_ops *ops, struct proc_ops *out)
{
    memset(out, 0, sizeof(*out));
    out->proc_open    = ops->open;
    out->proc_read    = ops->read;
    out->proc_read_iter = ops->read_iter;
    out->proc_write   = ops->write;
    out->proc_lseek   = ops->lseek;
    
    // NEW: Route release through our writeback proxy
    out->proc_release = igloo_proxy_release; 
    
    out->proc_poll = ops->poll;
    out->proc_ioctl   = ops->ioctl;
#ifdef CONFIG_COMPAT
    out->proc_compat_ioctl = ops->compat_ioctl;
#endif
    out->proc_mmap    = ops->mmap;
    out->proc_get_unmapped_area = ops->get_unmapped_area;
    return out;
}
#endif

static inline const struct file_operations *
igloo_convert_ops_to_fops(const struct igloo_proc_ops *ops, struct file_operations *out)
{
    memset(out, 0, sizeof(*out));
    out->owner   = THIS_MODULE;
    out->open    = ops->open;
    out->read    = ops->read;
    out->read_iter = ops->read_iter;
    out->write   = ops->write;
    out->llseek  = ops->lseek;
    
    // NEW: Route release through our writeback proxy
    out->release = igloo_proxy_release; 
    
    out->poll    = ops->poll;
    out->unlocked_ioctl = ops->ioctl;
#ifdef CONFIG_COMPAT
    out->compat_ioctl = ops->compat_ioctl;
#endif
    out->mmap    = ops->mmap;
    out->get_unmapped_area = ops->get_unmapped_area;
    return out;
}

// Unified proc_create wrapper
static struct proc_dir_entry *igloo_proc_create_data(const char *name, umode_t mode,
                        struct proc_dir_entry *parent,
                        struct igloo_proc_ops *uops,
                        void *data,
                        bool enable_default_mmap)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,6,0)
    struct proc_ops *pops;
#else
    struct file_operations *fops;
#endif

    // Conditionally attach our default mmap handler ONLY if requested
    // and the user hasn't provided their own override.
    if (enable_default_mmap && uops->mmap == NULL) {
        uops->mmap = igloo_proxy_mmap;
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,6,0)
    pops = kmalloc(sizeof(struct proc_ops), GFP_KERNEL);
    igloo_convert_ops_to_proc_ops(uops, pops);
    return proc_create_data(name, mode, parent, pops, data); // <-- Updated API
#else
    fops = kmalloc(sizeof(struct file_operations), GFP_KERNEL);
    igloo_convert_ops_to_fops(uops, fops);
    return proc_create_data(name, mode, parent, fops, data); // <-- Updated API
#endif
}

/* =========================================================================
 * 1. INTERNAL PROCFS SYMBOL RESOLUTION
 * ========================================================================= */
typedef struct proc_dir_entry *(*pde_subdir_find_t)(struct proc_dir_entry *dir, const char *name, unsigned int len);
typedef struct inode *(*proc_get_inode_t)(struct super_block *sb, struct proc_dir_entry *de);

static struct proc_dir_entry *internal_proc_root = NULL;
static pde_subdir_find_t internal_pde_subdir_find = NULL;
static proc_get_inode_t internal_proc_get_inode = NULL;

#if IGLOO_NEEDS_PROC_PERMANENT_CLEAR
#if defined(PROC_ENTRY_PERMANENT) && (PROC_ENTRY_PERMANENT != 0U)
#define IGLOO_PROC_ENTRY_PERMANENT_BIT PROC_ENTRY_PERMANENT
#else
/* Runtime internal procfs flag bit; public headers may map PROC_ENTRY_PERMANENT to 0 for modules. */
#define IGLOO_PROC_ENTRY_PERMANENT_BIT (1U << 0)
#endif
#endif

// String matching exactly as implemented in fs/proc/generic.c
static int igloo_proc_match(unsigned int len, const char *name, struct proc_dir_entry *de)
{
    if (len < de->namelen)
        return -1;
    if (len > de->namelen)
        return 1;

    return memcmp(name, de->name, len);
}

// Fallback structural tree walker (Requires your portal_procfs.h definitions)
static struct proc_dir_entry *igloo_fallback_pde_subdir_find(struct proc_dir_entry *dir,
                                                             const char *name,
                                                             unsigned int len)
{
    struct rb_node *node = dir->subdir.rb_node;

    while (node) {
        // Because you defined the struct, container_of works perfectly here
        struct proc_dir_entry *de = container_of(node, struct proc_dir_entry, subdir_node);
        int result = igloo_proc_match(len, name, de);

        if (result < 0)
            node = node->rb_left;
        else if (result > 0)
            node = node->rb_right;
        else
            return de;
    }
    return NULL;
}

static int resolve_proc_symbols(void)
{
    if (internal_proc_root && internal_pde_subdir_find && internal_proc_get_inode)
        return 0;

    internal_proc_root = (struct proc_dir_entry *)kallsyms_lookup_name("proc_root");
    if (!internal_proc_root) {
        printk(KERN_ERR "portal_procfs: Failed to lookup symbol: proc_root\n");
        return -ENOENT;
    }

    internal_pde_subdir_find = (pde_subdir_find_t)kallsyms_lookup_name("pde_subdir_find");
    if (!internal_pde_subdir_find) {
        printk(KERN_INFO "portal_procfs: pde_subdir_find missing. Using structural RB-tree fallback.\n");
        // Seamlessly route to your manual structural traverser
        internal_pde_subdir_find = igloo_fallback_pde_subdir_find; 
    }

    internal_proc_get_inode = (proc_get_inode_t)kallsyms_lookup_name("proc_get_inode");
    if (!internal_proc_get_inode) {
        printk(KERN_ERR "portal_procfs: Failed to lookup symbol: proc_get_inode\n");
        return -ENOENT;
    }

    return 0;
}

static struct proc_dir_entry *find_proc_subdir_entry(struct proc_dir_entry *parent, const char *name)
{
    if (resolve_proc_symbols() < 0)
        return NULL;

    if (!parent)
        parent = internal_proc_root;

    // Directly accesses the internal unmounted tree!
    return internal_pde_subdir_find(parent, name, strlen(name));
}


static void clear_permanent_flag_if_needed(struct proc_dir_entry *entry,
					     const char *name)
{
#if IGLOO_NEEDS_PROC_PERMANENT_CLEAR
    if (!entry)
        return;

    if (!(entry->flags & IGLOO_PROC_ENTRY_PERMANENT_BIT))
        return;

    // printk(KERN_EMERG "portal_procfs: Clearing PROC_ENTRY_PERMANENT for '%s'\n", name);
    entry->flags &= ~IGLOO_PROC_ENTRY_PERMANENT_BIT;
#else
    (void)entry;
    (void)name;
#endif
}

static void igloo_remove_proc_entry(const char *name, struct proc_dir_entry *parent)
{
    struct proc_dir_entry *entry = find_proc_subdir_entry(parent, name);

    clear_permanent_flag_if_needed(entry, name);
    remove_proc_entry(name, parent);
}

static bool is_pid_compat_dir_name(const char *name)
{
    const char *p;

    if (!strcmp(name, "self"))
        return true;

    for (p = name; *p; p++) {
        if (*p < '0' || *p > '9')
            return false;
    }

    return name[0] != '\0';
}

static struct portal_procfs_dir *find_proc_dir_struct_by_id(int id)
{
    struct portal_procfs_dir *dir;
    struct portal_procfs_dir *found = NULL;

    spin_lock(&procfs_dir_lock);
    list_for_each_entry(dir, &procfs_dir_list, list) {
        if (dir->id == id) {
            found = dir;
            break;
        }
    }
    spin_unlock(&procfs_dir_lock);
    return found;
}

static struct portal_procfs_dir *create_pid_compat_dir(const char *full_path)
{
    struct portal_procfs_dir *dir;

    spin_lock(&procfs_dir_lock);
    list_for_each_entry(dir, &procfs_dir_list, list) {
        if (dir->synthetic_pid && strcmp(dir->path, full_path) == 0) {
            spin_unlock(&procfs_dir_lock);
            return dir;
        }
    }
    spin_unlock(&procfs_dir_lock);

    dir = kzalloc(sizeof(*dir), GFP_KERNEL);
    if (!dir)
        return NULL;

    dir->path = kstrdup(full_path, GFP_KERNEL);
    if (!dir->path) {
        kfree(dir);
        return NULL;
    }

    dir->id = atomic_inc_return(&procfs_dir_id);
    dir->entry = NULL;
    dir->synthetic_pid = 1;

    spin_lock(&procfs_dir_lock);
    list_add(&dir->list, &procfs_dir_list);
    spin_unlock(&procfs_dir_lock);
    return dir;
}

static struct proc_dir_entry *ensure_pid_template_parent(void)
{
    if (pid_template_parent)
        return pid_template_parent;

    pid_template_parent = find_proc_subdir_entry(NULL, ".igloo-pid-compat");
    if (pid_template_parent)
        return pid_template_parent;

    pid_template_parent = proc_mkdir(".igloo-pid-compat", NULL);
    return pid_template_parent;
}

static void remember_pid_template(const char *parent, const char *name, struct portal_procfs_entry *entry)
{
    struct portal_procfs_pid_template *tmpl;

    spin_lock(&procfs_pid_template_lock);
    list_for_each_entry(tmpl, &procfs_pid_template_list, list) {
        if (!strcmp(tmpl->parent, parent) && !strcmp(tmpl->name, name)) {
            tmpl->entry = entry;
            spin_unlock(&procfs_pid_template_lock);
            return;
        }
    }
    spin_unlock(&procfs_pid_template_lock);

    tmpl = kzalloc(sizeof(*tmpl), GFP_KERNEL);
    if (!tmpl)
        return;

    tmpl->parent = kstrdup(parent, GFP_KERNEL);
    tmpl->name = kstrdup(name, GFP_KERNEL);
    if (!tmpl->parent || !tmpl->name) {
        kfree(tmpl->parent);
        kfree(tmpl->name);
        kfree(tmpl);
        return;
    }
    tmpl->entry = entry;

    spin_lock(&procfs_pid_template_lock);
    list_add(&tmpl->list, &procfs_pid_template_list);
    spin_unlock(&procfs_pid_template_lock);
}

static struct portal_procfs_entry *find_pid_template(const char *parent, const char *name, unsigned int len)
{
    struct portal_procfs_pid_template *tmpl;
    struct portal_procfs_entry *entry = NULL;

    spin_lock(&procfs_pid_template_lock);
    list_for_each_entry(tmpl, &procfs_pid_template_list, list) {
        if (!strcmp(tmpl->parent, parent) &&
            strlen(tmpl->name) == len && !memcmp(tmpl->name, name, len)) {
            entry = tmpl->entry;
            break;
        }
    }
    spin_unlock(&procfs_pid_template_lock);
    if (entry)
        return entry;

    spin_lock(&procfs_pid_template_lock);
    list_for_each_entry(tmpl, &procfs_pid_template_list, list) {
        if (!strcmp(tmpl->parent, "*") &&
            strlen(tmpl->name) == len && !memcmp(tmpl->name, name, len)) {
            entry = tmpl->entry;
            break;
        }
    }
    spin_unlock(&procfs_pid_template_lock);
    return entry;
}

/* The template that models the name @dentry looks up in a /proc/<pid>
 * directory, or NULL. Doesn't sleep. */
static struct portal_procfs_entry *pid_template_for_dentry(struct dentry *dentry)
{
    struct portal_procfs_entry *pe = NULL;
    const char *parent_name;
    char self_pid[16];

    if (!dentry->d_parent)
        return NULL;

    parent_name = dentry->d_parent->d_name.name;
    snprintf(self_pid, sizeof(self_pid), "%d", current->tgid);

    if (!strcmp(parent_name, self_pid))
        pe = find_pid_template("self", dentry->d_name.name, dentry->d_name.len);
    if (!pe)
        pe = find_pid_template(parent_name, dentry->d_name.name, dentry->d_name.len);
    if (!pe || !pe->entry)
        return NULL;
    return pe;
}

/* May sleep: proc_get_inode() allocates the inode with GFP_KERNEL. */
static struct dentry *instantiate_pid_template(struct inode *dir, struct dentry *dentry)
{
    struct portal_procfs_entry *pe;
    struct inode *inode;

    if (resolve_proc_symbols() < 0)
        return ERR_PTR(-ENOENT);

    /* 4.10 can fill in the dentry and still return -ENOENT, when the process
     * is reaped during the lookup. */
    if (d_inode(dentry))
        return ERR_PTR(-ENOENT);

    pe = pid_template_for_dentry(dentry);
    if (!pe)
        return ERR_PTR(-ENOENT);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
    refcount_inc(&pe->entry->refcnt);
#else
    atomic_inc(&pe->entry->count);
#endif
    inode = internal_proc_get_inode(dir->i_sb, pe->entry);
    if (!inode)
        return ERR_PTR(-ENOMEM);

    d_set_d_op(dentry, &simple_dentry_operations);
    d_add(dentry, inode);
    return NULL;
}

/*
 * Modelled entries in /proc/<pid> are added by our own ->lookup, which calls
 * proc_tgid_base_lookup() and fills in a name it doesn't know. It runs where
 * the VFS calls it, so it may sleep.
 *
 * Creating the inode from a kretprobe's return handler instead, where the
 * allocation can schedule, leaves this CPU's current_kprobe set while other
 * tasks run: they miss their own probe hits, which on powerpc64 can loop a
 * task in the kretprobe trampoline forever (igloo_driver#130).
 *
 * The kernel gives each /proc/<pid> inode its (const) operations when it
 * creates it, so a kretprobe on proc_tgid_base_lookup() gives the inode ours
 * the first time something is looked up in it. That lookup has already
 * started without them: if it misses a name we model, the return handler
 * answers -ESTALE, and the VFS repeats the path walk (with LOOKUP_REVAL),
 * this time through pid_dir_lookup(). Neither handler sleeps.
 *
 * pid_dir_lookup() calls the probed function too, so it sees that -ESTALE for
 * its own misses and treats it as a miss. The return handler can't tell the two
 * callers apart by looking at i_op: another CPU may swap i_op after this caller
 * read the old ->lookup but before it is called.
 */
static struct inode_operations pid_dir_iops;
static struct dentry *(*pid_dir_orig_lookup)(struct inode *, struct dentry *, unsigned int);
static bool pid_dir_iops_ready;
static DEFINE_RAW_SPINLOCK(pid_dir_iops_lock);

static struct dentry *pid_dir_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct dentry *ret = pid_dir_orig_lookup(dir, dentry, flags);

    /* -ESTALE is proc_tgid_base_lookup_ret()'s, for a name we model. */
    if (ret != ERR_PTR(-ENOENT) && ret != ERR_PTR(-ESTALE))
        return ret;
    return instantiate_pid_template(dir, dentry);
}

static int proc_tgid_base_lookup_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct procfs_lookup_ctx *ctx = (struct procfs_lookup_ctx *)ri->data;
    struct inode *dir = (struct inode *)regs_get_argument(regs, 0);
    const struct inode_operations *ops;
    unsigned long flags;

    ctx->dentry = (struct dentry *)regs_get_argument(regs, 1);
    if (!dir || !ctx->dentry)
        return 1;

    ops = READ_ONCE(dir->i_op);
    /* The return handler is still needed: see above. */
    if (ops == &pid_dir_iops)
        return 0;

    if (!smp_load_acquire(&pid_dir_iops_ready)) {
        raw_spin_lock_irqsave(&pid_dir_iops_lock, flags);
        if (!pid_dir_iops_ready) {
            pid_dir_iops = *ops;
            pid_dir_orig_lookup = ops->lookup;
            pid_dir_iops.lookup = pid_dir_lookup;
            smp_store_release(&pid_dir_iops_ready, true);
        }
        raw_spin_unlock_irqrestore(&pid_dir_iops_lock, flags);
    }
    smp_store_release(&dir->i_op, &pid_dir_iops);
    return 0;
}

static int proc_tgid_base_lookup_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct procfs_lookup_ctx *ctx = (struct procfs_lookup_ctx *)ri->data;
    struct dentry *ret = (struct dentry *)igloo_regs_get_return_value(regs);

    if (ret == ERR_PTR(-ENOENT) && pid_template_for_dentry(ctx->dentry))
        igloo_regs_set_return_value(regs, (unsigned long)ERR_PTR(-ESTALE));
    return 0;
}

int igloo_procfs_compat_init(void)
{
    int ret;

    memset(&proc_tgid_base_lookup_probe, 0, sizeof(proc_tgid_base_lookup_probe));
    proc_tgid_base_lookup_probe.kp.symbol_name = "proc_tgid_base_lookup";
    proc_tgid_base_lookup_probe.entry_handler = proc_tgid_base_lookup_entry;
    proc_tgid_base_lookup_probe.handler = proc_tgid_base_lookup_ret;
    proc_tgid_base_lookup_probe.data_size = sizeof(struct procfs_lookup_ctx);
    proc_tgid_base_lookup_probe.maxactive = 32;

    ret = register_kretprobe(&proc_tgid_base_lookup_probe);
    if (ret) {
        printk(KERN_ERR "portal_procfs: Failed to register proc_tgid_base_lookup kretprobe: %d\n", ret);
        return ret;
    }

    printk(KERN_INFO "portal_procfs: Registered proc pid lookup compatibility hook\n");
    return 0;
}

/* =========================================================================
 * 2. DIRECTORY CREATION LOGIC
 * ========================================================================= */

// Find or create a directory, return its proc_dir_entry and id
static struct proc_dir_entry *get_or_create_proc_dir(const char *name, struct proc_dir_entry *parent, const char *full_path, int *out_id)
{
    struct portal_procfs_dir *dir;
    struct proc_dir_entry *entry = NULL;
    int found = 0;
    bool created_new = false;

    // 1. Check if we already track it
    spin_lock(&procfs_dir_lock);
    list_for_each_entry(dir, &procfs_dir_list, list) {
        if (strcmp(dir->path, full_path) == 0) {
            *out_id = dir->id;
            entry = dir->entry;
            found = 1;
            break;
        }
    }
    spin_unlock(&procfs_dir_lock);

    if (found)
        return entry;

    // 2. Check if the kernel already created it natively (bypassing VFS)
    entry = find_proc_subdir_entry(parent, name);

    // COLLISION CHECK: If it exists natively, it MUST be a directory
    if (entry && !S_ISDIR(entry->mode)) {
        printk(KERN_ERR "portal_procfs: Collision: '%s' exists but is a file, cannot use as directory\n", name);
        return NULL;
    }

    if (!entry) {
        entry = proc_mkdir(name, parent);
        if (!entry)
            return NULL;
        created_new = true;
    }

    dir = kzalloc(sizeof(*dir), GFP_KERNEL);
    if (!dir) {
        if (created_new)
            igloo_remove_proc_entry(name, parent);
        return NULL;
    }
    
    dir->entry = entry;
    dir->path = kstrdup(full_path, GFP_KERNEL);
    if (!dir->path) {
        kfree(dir);
        if (created_new)
            igloo_remove_proc_entry(name, parent);
        return NULL;
    }
    dir->id = atomic_inc_return(&procfs_dir_id);

    spin_lock(&procfs_dir_lock);
    list_add(&dir->list, &procfs_dir_list);
    spin_unlock(&procfs_dir_lock);

    *out_id = dir->id;
    return entry;
}

// Create a new procfs entry
void handle_op_procfs_create_file(portal_region *mem_region)
{
    struct portal_procfs_create_req *req = (struct portal_procfs_create_req *)PORTAL_DATA(mem_region);
    struct proc_dir_entry *parent = NULL, *file;
    struct proc_dir_entry *existing = NULL;
    struct portal_procfs_dir *parent_dir_struct = NULL;
    struct portal_procfs_entry *pe;
    umode_t file_mode;
    int id;
    char *entry_name;
    bool exists, enable_default_mmap, synthetic_pid_parent = false;
    const char *pid_template_key = NULL;

    req->path[PROCFS_MAX_PATH - 1] = '\0';
    entry_name = req->path;

    // Validate name: must not contain '/' and must not be empty
    if (!entry_name[0] || strchr(entry_name, '/')) {
        printk(KERN_EMERG "portal_procfs: Invalid file name: '%s'\n", entry_name);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        goto out;
    }

    // Parent must be provided (0 means root, PROCFS_PID_PARENT_ID means /proc/<pid>)
    if (req->parent_id) {
        if (req->parent_id == PROCFS_PID_PARENT_ID) {
            parent = ensure_pid_template_parent();
            if (!parent) {
                printk(KERN_EMERG "portal_procfs: Failed to create pid template parent for '%s'\n", entry_name);
                mem_region->header.op = HYPER_RESP_WRITE_FAIL;
                goto out;
            }
            synthetic_pid_parent = true;
            pid_template_key = "*";
        } else {
            parent_dir_struct = find_proc_dir_struct_by_id(req->parent_id);
            if (!parent_dir_struct) {
                printk(KERN_EMERG "portal_procfs: Invalid parent_id=%d for file '%s'\n", req->parent_id, entry_name);
                mem_region->header.op = HYPER_RESP_WRITE_FAIL;
                goto out;
            }
            synthetic_pid_parent = parent_dir_struct->synthetic_pid;
            if (synthetic_pid_parent) {
                parent = ensure_pid_template_parent();
                if (!parent) {
                    printk(KERN_EMERG "portal_procfs: Failed to create pid template parent for '%s'\n", entry_name);
                    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
                    goto out;
                }
            } else {
                parent = parent_dir_struct->entry;
                if (!parent) {
                    printk(KERN_EMERG "portal_procfs: Invalid empty parent_id=%d for file '%s'\n", req->parent_id, entry_name);
                    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
                    goto out;
                }
            }
            if (synthetic_pid_parent)
                pid_template_key = parent_dir_struct->path;
        }
    }

    // Safety: Fetch the entry to check its type. PID-relative entries are
    // resolved by proc_tgid_base_lookup, not the root procfs rb-tree.
    if (req->parent_id == PROCFS_PID_PARENT_ID) {
        existing = NULL;
        exists = false;
    } else {
        existing = find_proc_subdir_entry(parent, entry_name);
        exists = (existing != NULL);
    }

    // printk(KERN_EMERG "portal_procfs: parent=%p, entry_name='%s'\n", parent, entry_name);

    // Remove only if exists and replace is set
    if (exists && req->replace) {
        // COLLISION PROTECTION: Do not allow a file registration to overwrite a directory
        if (S_ISDIR(existing->mode)) {
            printk(KERN_ERR "portal_procfs: Refusing to replace directory '%s' with a file\n", entry_name);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            goto out;
        }

        printk(KERN_EMERG "portal_procfs: Removing existing proc entry: %s\n", entry_name);
        igloo_remove_proc_entry(entry_name, parent);
        exists = false;
    }

    // If it exists and replace is not set, fail
    if (exists) {
        printk(KERN_EMERG "portal_procfs: proc entry '%s' already exists\n", entry_name);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        goto out;
    }
    file_mode = req->mode ? req->mode : 0444;

    // --- FIXED: You must allocate 'pe' before using it! ---
    pe = kzalloc(sizeof(*pe), GFP_KERNEL);
    if (!pe) {
        printk(KERN_EMERG "portal_procfs: Failed to allocate portal_procfs_entry\n");
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        goto out;
    }
    // ------------------------------------------------------

    mutex_init(&pe->shm_lock); // Now this is safe
    pe->name = kstrdup(entry_name, GFP_KERNEL);
    pe->mmap_phys_addr = req->mmap_phys_addr;
    pe->mmap_size = req->mmap_size;
    pe->python_release = req->fops.release;

    // Evaluate if we should fall back to the default mmap proxy
    enable_default_mmap = (req->size > 0 || req->support_mmap);

    // Create the file and bind the tracker
    file = igloo_proc_create_data(entry_name, file_mode, parent, &req->fops, pe, enable_default_mmap);
    if (!file) {
        printk(KERN_EMERG "portal_procfs: Failed to create proc entry: %s\n", entry_name);
        kfree(pe->name);
        kfree(pe);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        goto out;
    }
    proc_set_size(file, req->size);
    
    pe->entry = file;
    pe->parent = parent;

    id = atomic_inc_return(&procfs_entry_id);
    pe->id = id;

    spin_lock(&procfs_entry_lock);
    list_add(&pe->list, &procfs_entry_list);
    spin_unlock(&procfs_entry_lock);

    if (synthetic_pid_parent && pid_template_key)
        remember_pid_template(pid_template_key, entry_name, pe);

    // printk(KERN_EMERG "portal_procfs: Created procfs entry '%s' with id %d\n", entry_name, id);

    mem_region->header.size = id;
    mem_region->header.op = HYPER_RESP_READ_NUM;
    out:
        return;
    }

// Handler for directory create/lookup operation
void handle_op_procfs_create_or_lookup_dir(portal_region *mem_region)
{
    struct portal_procfs_create_req *req = (struct portal_procfs_create_req *)PORTAL_DATA(mem_region);
    int dir_id = 0;
    struct proc_dir_entry *parent = NULL, *entry;
    char *dir_name;
    char full_path[PROCFS_MAX_PATH];
    size_t plen, dlen;

    struct portal_procfs_dir *parent_dir_struct = NULL;

    req->path[PROCFS_MAX_PATH - 1] = '\0';
    dir_name = req->path;

    // Validate name: must not contain '/' and must not be empty
    if (!dir_name[0] || strchr(dir_name, '/')) {
        printk(KERN_EMERG "portal_procfs: Invalid dir name: '%s'\n", dir_name);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    // Parent must be provided (0 means root)
    if (req->parent_id) {
        parent = find_proc_dir_by_id(req->parent_id);
        if (!parent) {
            printk(KERN_EMERG "portal_procfs: Invalid parent_id=%d for dir '%s'\n", req->parent_id, dir_name);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }
        // Find the portal_procfs_dir struct for this id
        spin_lock(&procfs_dir_lock);
        list_for_each_entry(parent_dir_struct, &procfs_dir_list, list) {
            if (parent_dir_struct->id == req->parent_id) {
                break;
            }
        }
        spin_unlock(&procfs_dir_lock);
        if (!parent_dir_struct || parent_dir_struct->id != req->parent_id || !parent_dir_struct->path) {
            printk(KERN_EMERG "portal_procfs: Could not find parent_dir struct for id=%d\n", req->parent_id);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }
        plen = strlen(parent_dir_struct->path);
        dlen = strlen(dir_name);
        if (plen + 1 + dlen + 1 > sizeof(full_path)) {
            printk(KERN_EMERG "portal_procfs: full_path too long for dir '%s'\n", dir_name);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }
        
        /* 
         * Replaced snprintf with memcpy to avoid false positive -Wformat-truncation warning.
         * We have already verified the size fits in the check above.
         */
        memcpy(full_path, parent_dir_struct->path, plen);
        full_path[plen] = '/';
        memcpy(full_path + plen + 1, dir_name, dlen + 1); // +1 includes the null terminator
    } else {
        parent = NULL;
        snprintf(full_path, sizeof(full_path), "%s", dir_name);
    }

    if (!req->parent_id && is_pid_compat_dir_name(dir_name)) {
        struct portal_procfs_dir *dir = create_pid_compat_dir(full_path);

        if (!dir) {
            printk(KERN_EMERG "portal_procfs: Failed to create synthetic pid dir: %s\n", full_path);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }

        mem_region->header.size = dir->id;
        mem_region->header.op = HYPER_RESP_READ_NUM;
        return;
    }

    entry = get_or_create_proc_dir(dir_name, parent, full_path, &dir_id);

    if (!entry) {
        printk(KERN_EMERG "portal_procfs: Failed to create/lookup dir: %s\n", full_path);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    // printk(KERN_EMERG "portal_procfs: Created/Found dir '%s' with id %d\n", full_path, dir_id);
    mem_region->header.size = dir_id;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

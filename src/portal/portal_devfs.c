#include "portal_internal.h"
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/module.h>
#include <linux/list.h>
#include <linux/atomic.h>
#include <linux/mutex.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/file.h>        // Required for fput()
#include <linux/poll.h>        // Required for poll_wait()/poll_table_struct/POLL* (issue #77)
#include <linux/wait.h>        // Required for wait_queue_head_t/wake_up_interruptible (issue #77)
#include <linux/timer.h>       // Required for timer_list/timer_setup/mod_timer (periodic poll heartbeat)
#include <linux/jiffies.h>     // Required for msecs_to_jiffies() (periodic poll heartbeat)
#include <linux/shmem_fs.h>    // Required for shmem_kernel_file_setup()
#include <linux/vmalloc.h>     // Required for kvzalloc/vzalloc()
#include <linux/blkdev.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 14, 0)
#include <linux/genhd.h>
#endif
#include <linux/blk-mq.h>

#include "portal_devfs.h"
#include "portal_mmap.h"

// Request to create a directory in devfs
struct portal_devfs_dir_req {
    char name[64];
    int parent_id; // 0 if root
    int replace;   // Placeholder/Padding
};

// Request to create a device node
struct portal_devfs_create_req {
    char name[64];
    uint64_t size;
    uint64_t mmap_phys_addr;
    umode_t mode;
    int support_mmap;
    int is_block;
    int logical_block_size;
    int major;
    int minor;
    struct igloo_dev_ops ops;
    int replace;
    int parent_id;
    // periodic poll heartbeat: if > 0, arm a self-rearming kernel timer that
    // marks this node readable every poll_interval_ms and wakes poll_wq. Lets a
    // poll()/epoll(timeout=-1) main loop advance at a fixed cadence (models a
    // hardware heartbeat, e.g. a watchdog device). 0 = disabled.
    int poll_interval_ms;
};

// Internal: Track created devices
struct portal_devfs_entry {
    int id;
    dev_t devt;
    uint8_t is_block;
    umode_t mode;

    struct cdev cdev;
    struct device *device;
    struct file_operations fops;
    struct list_head list;

    // Block dev specific
    struct gendisk *gd;
    struct block_device_operations bdops;
    struct blk_mq_tag_set tag_set;
    
    // MMAP / Release support
    struct mutex shm_lock;
    struct file *shm_file;
    uint64_t mmap_phys_addr;
    int (*python_release)(struct inode *, struct file *);

    // poll() blocking support (issue #77): a poll()/select() reader parks on
    // poll_wq when the Python-modeled poll reports "not ready"; a write that
    // queues data on the host side wakes them. python_poll/python_write hold the
    // Python-modeled fops so the poll/write proxies can forward to them (and the
    // block queue_rq path can invoke python_write directly with a NULL file).
    wait_queue_head_t poll_wq;
    unsigned int (*python_poll)(struct file *, struct poll_table_struct *);
    ssize_t (*python_write)(struct file *, const char __user *, size_t, loff_t *);

    // periodic poll heartbeat: when poll_interval_ms > 0 a self-rearming timer
    // sets poll_ready and wakes poll_wq every interval; the poll proxy then
    // reports POLLIN once per tick (edge-consumed via atomic_xchg) and "not
    // ready" otherwise. Models a device that delivers a periodic hardware event
    // (e.g. a watchdog): neither always-ready (which spins an epoll(-1) loop)
    // nor never-ready (which deadlocks it), but a fixed cadence.
    struct timer_list poll_timer;
    atomic_t poll_ready;
    unsigned int poll_interval_ms;

    char *name;
};
// Internal: Track created directories to reconstruct paths
struct portal_devfs_dir_entry {
    int id;
    char *full_path; // Stores "parent/this_dir"
    struct list_head list;
};

static LIST_HEAD(devfs_entry_list);
static atomic_t devfs_entry_id = ATOMIC_INIT(1);
static DEFINE_SPINLOCK(devfs_entry_lock);

static LIST_HEAD(devfs_dir_list);
static atomic_t devfs_dir_id = ATOMIC_INIT(1);
static DEFINE_SPINLOCK(devfs_dir_lock);

// We need a class to trigger devtmpfs to create /dev nodes.
static struct class *portal_class = NULL;

/* * -------------------------------------------------------------------------
 * Helpers
 * -------------------------------------------------------------------------
 */

// --- Forward declaration for the hypercall bridge (defined in portal_procfs.c) ---
extern ssize_t igloo_fetch_mmap_page(struct file *file, void *buffer, loff_t offset, size_t size);

static struct portal_devfs_entry *find_devfs_entry_by_devt(dev_t devt)
{
    struct portal_devfs_entry *entry;
    struct portal_devfs_entry *found = NULL;

    spin_lock(&devfs_entry_lock);
    list_for_each_entry(entry, &devfs_entry_list, list) {
        if (entry->devt == devt) {
            found = entry;
            break;
        }
    }
    spin_unlock(&devfs_entry_lock);
    return found;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
static char *portal_devnode(const struct device *dev, umode_t *mode)
#else
static char *portal_devnode(struct device *dev, umode_t *mode)
#endif
{
    struct portal_devfs_entry *entry;

    if (!mode)
        return NULL;

    entry = find_devfs_entry_by_devt(dev->devt);
    if (entry && entry->mode)
        *mode = entry->mode;

    return NULL;
}

static void igloo_devfs_flush_shm_to_hypervisor(struct file *file, struct portal_devfs_entry *pe)
{
    void *buffer;
    loff_t size;
    ssize_t bytes;
    loff_t pos = 0;

    if (!pe || !pe->shm_file) return;
    if (!file->f_op || !file->f_op->write) return; // Python didn't provide a write hook

    mutex_lock(&pe->shm_lock);
    
    // Get the exact size of the shared memory file
    size = i_size_read(file_inode(pe->shm_file));
    if (size <= 0) goto unlock;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
    buffer = kvzalloc(size, GFP_KERNEL);
#else
    buffer = vzalloc(size);
#endif

    if (buffer) {
        // 1. Read the modified data from the hidden RAM file
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
        bytes = kernel_read(pe->shm_file, buffer, size, &pos);
#else
        mm_segment_t old_fs = get_fs();
        set_fs(KERNEL_DS);
        bytes = vfs_read(pe->shm_file, (char __user *)buffer, size, &pos);
        set_fs(old_fs);
#endif

        // 2. Push it back to the Python plugin via the trampoline
        if (bytes > 0) {
            pos = 0;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
            old_fs = get_fs();
            set_fs(KERNEL_DS);
            file->f_op->write(file, (const char __user *)buffer, bytes, &pos);
            set_fs(old_fs);
#else
            file->f_op->write(file, (const char __user *)buffer, bytes, &pos);
#endif
        }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
        kvfree(buffer);
#else
        vfree(buffer);
#endif
    }

unlock:
    mutex_unlock(&pe->shm_lock);
}

static int igloo_devfs_proxy_release(struct inode *inode, struct file *file)
{
    struct portal_devfs_entry *pe;
    
    if (!inode->i_cdev) return 0;
    pe = container_of(inode->i_cdev, struct portal_devfs_entry, cdev);

    // 1. Flush any mmap writebacks to Python
    if (pe && pe->shm_file) {
        igloo_devfs_flush_shm_to_hypervisor(file, pe);
    }

    // 2. Forward to Python release if provided
    if (pe && pe->python_release) {
        return pe->python_release(inode, file);
    }

    return 0;
}

static int igloo_devfs_proxy_mmap(struct file *file, struct vm_area_struct *vma)
{
    struct inode *inode = file_inode(file);
    struct portal_devfs_entry *pe;
    struct file *shm_file;
    size_t size = vma->vm_end - vma->vm_start;
    int ret;

    if (!inode || !inode->i_cdev) return -ENODEV;
    
    // resolve tracking struct from cdev
    pe = container_of(inode->i_cdev, struct portal_devfs_entry, cdev);

    if (!pe) {
        printk(KERN_ERR "igloo_mmap: No portal tracking data found for devfs inode\n");
        return -ENODEV;
    }

    if (pe->mmap_phys_addr) {
        // NATIVE QEMU MMAP: Directly map the physical address assigned by Penguin
        vma->vm_page_prot = igloo_mmap_phys_pgprot(vma->vm_page_prot);
        return remap_pfn_range(vma, vma->vm_start, pe->mmap_phys_addr >> PAGE_SHIFT,
                               size, vma->vm_page_prot);
    }

    mutex_lock(&pe->shm_lock);
    
    if (!pe->shm_file) {
        // LAZY INITIALIZATION: Create the backing file on first use
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
        shm_file = shmem_kernel_file_setup(pe->name, size, vma->vm_flags | VM_NORESERVE);
#else
        shm_file = shmem_file_setup(pe->name, size, vma->vm_flags | VM_NORESERVE);
#endif
        
        if (!IS_ERR(shm_file)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
            void *buffer = kvzalloc(size, GFP_KERNEL);
#else
            void *buffer = vzalloc(size);
#endif
            if (buffer) {
                ssize_t bytes = igloo_fetch_mmap_page(file, buffer, 0, size);
                if (bytes > 0) {
                    loff_t pos = 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
                    kernel_write(shm_file, buffer, bytes, &pos);
#else
                    mm_segment_t old_fs = get_fs();
                    set_fs(KERNEL_DS);
                    vfs_write(shm_file, (char __user *)buffer, bytes, &pos);
                    set_fs(old_fs);
#endif
                }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
                kvfree(buffer);
#else
                vfree(buffer);
#endif
            }
            pe->shm_file = shm_file;
        }
    }
    
    shm_file = pe->shm_file;
    mutex_unlock(&pe->shm_lock);

    if (IS_ERR_OR_NULL(shm_file))
        return PTR_ERR(shm_file) ? PTR_ERR(shm_file) : -ENOMEM;

    // Swap the VMA backing file
    if (vma->vm_file) {
        fput(vma->vm_file);
    }
    vma->vm_file = get_file(shm_file);

    if (shm_file->f_op && shm_file->f_op->mmap)
        ret = shm_file->f_op->mmap(shm_file, vma);
    else
        ret = -ENODEV;

    return ret;
}

/*
 * periodic poll heartbeat timer: mark the node readable and wake any poller
 * parked on poll_wq, then re-arm. Driven by poll_interval_ms; see the poll
 * proxy below for how the tick is consumed. timer_setup()/from_timer() landed
 * in 4.14; older kernels use setup_timer() with the entry pointer in ->data.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
static void igloo_devfs_poll_timer_fn(struct timer_list *t)
{
    struct portal_devfs_entry *pe = from_timer(pe, t, poll_timer);
#else
static void igloo_devfs_poll_timer_fn(unsigned long data)
{
    struct portal_devfs_entry *pe = (struct portal_devfs_entry *)data;
#endif
    atomic_set(&pe->poll_ready, 1);
    wake_up_interruptible(&pe->poll_wq);
    mod_timer(&pe->poll_timer, jiffies + msecs_to_jiffies(pe->poll_interval_ms));
}

/*
 * poll proxy (issue #77): register the opener on the per-device wait queue so a
 * "not ready" poll can actually block and be woken later, then defer the
 * readiness mask to the Python-modeled poll. Without this, the f_op->poll fop
 * was wired straight to the Python poll, which never called poll_wait(): a
 * data-aware poll reporting "not ready" had no wait queue to sleep on, and a
 * legacy always-ready poll made poll()->read() readers busy-loop on 0-byte
 * reads. If no Python poll is modeled, preserve the legacy always-ready mask.
 */
static unsigned int igloo_devfs_proxy_poll(struct file *file, struct poll_table_struct *pt)
{
    struct inode *inode = file ? file_inode(file) : NULL;
    struct portal_devfs_entry *pe;

    if (!inode || !inode->i_cdev)
        return POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM;
    pe = container_of(inode->i_cdev, struct portal_devfs_entry, cdev);
    if (!pe)
        return POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM;

    poll_wait(file, &pe->poll_wq, pt);

    if (pe->poll_interval_ms > 0) {
        /* Periodic heartbeat node (e.g. a watchdog device). The timer
         * sets poll_ready once per interval; report POLLIN for exactly one
         * poll() per tick (atomic_xchg consumes it) and "not ready" otherwise,
         * so an epoll(timeout=-1) main loop wakes at a fixed cadence and parks
         * in between rather than spinning (always-ready) or deadlocking
         * (never-ready). Deliberately not POLLOUT: a constant writable mask
         * would re-spin a loop that also watches EPOLLOUT. */
        if (atomic_xchg(&pe->poll_ready, 0))
            return POLLIN | POLLRDNORM;
        return 0;
    }

    if (pe->python_poll)
        return pe->python_poll(file, pt);
    /* No data-aware poll modeled -> legacy always-ready behavior. */
    return POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM;
}

/*
 * write proxy (issue #77): forward to the Python-modeled write, then wake any
 * pollers blocked on this device. A write commonly queues a response on the
 * host side (request/response serial-style devices), so after it returns the
 * data-aware poll above will report the node readable; the wake lets a reader
 * that was blocked in poll() pick it up promptly instead of waiting for a
 * poll timeout. (The block queue_rq path calls python_write directly with a
 * NULL file, so this proxy only runs for the char/VFS path.)
 */
static ssize_t igloo_devfs_proxy_write(struct file *file, const char __user *buf,
                                       size_t len, loff_t *off)
{
    struct inode *inode = file ? file_inode(file) : NULL;
    struct portal_devfs_entry *pe;
    ssize_t ret;

    if (!inode || !inode->i_cdev)
        return -ENODEV;
    pe = container_of(inode->i_cdev, struct portal_devfs_entry, cdev);
    if (!pe || !pe->python_write)
        return -ENODEV;

    ret = pe->python_write(file, buf, len, off);
    wake_up_interruptible(&pe->poll_wq);
    return ret;
}

void igloo_convert_ops_to_fops(const struct igloo_dev_ops *ops, struct file_operations *out, bool enable_default_mmap)
{
    memset(out, 0, sizeof(*out));
    out->owner = THIS_MODULE;

    out->open = ops->open;
    out->read = ops->read;
    out->read_iter = ops->read_iter;
    // Default to the Python-modeled write. The char-device create path swaps in
    // igloo_devfs_proxy_write so a queued response wakes blocked pollers (issue
    // #77); the proxy resolves its entry via inode->i_cdev, so it must NOT be
    // installed here — anon/sock files reuse this converter and have no cdev
    // (i_cdev == NULL), which would make every write return -ENODEV.
    out->write = ops->write;
    out->write_iter = ops->write_iter;
    out->llseek = ops->lseek;

    // NEW: Route release through our writeback proxy
    out->release = igloo_devfs_proxy_release;

    // Default to the Python-modeled poll. The char-device create path swaps in
    // igloo_devfs_proxy_poll (poll_wait() on the per-device wait queue before
    // consulting Python, issue #77); like the write proxy it is cdev-only, so it
    // is installed in the char path rather than this shared converter.
    out->poll = ops->poll;
    out->unlocked_ioctl = ops->ioctl;
#ifdef CONFIG_COMPAT
    out->compat_ioctl = ops->compat_ioctl;
#endif

    // Conditionally attach our default mmap handler ONLY if requested
    // and the user hasn't provided their own override.
    if (enable_default_mmap && ops->mmap == NULL) {
        out->mmap = igloo_devfs_proxy_mmap;
    } else {
        out->mmap = ops->mmap;
    }
    
    out->get_unmapped_area = ops->get_unmapped_area;
    out->flush = ops->flush;
    out->fsync = ops->fsync;
    out->fasync = ops->fasync;
    out->lock = ops->lock;
}

/**
 * Look up a directory path by its ID.
 * Caller must kfree the returned string.
 */
static char *get_dir_path_by_id(int id)
{
    struct portal_devfs_dir_entry *dir;
    char *path = NULL;

    if (id <= 0) return NULL; // Root or invalid

    spin_lock(&devfs_dir_lock);
    list_for_each_entry(dir, &devfs_dir_list, list) {
        if (dir->id == id) {
            // Duplicate string because caller might modify/free or we might release lock
            path = kstrdup(dir->full_path, GFP_ATOMIC);
            break;
        }
    }
    spin_unlock(&devfs_dir_lock);
    return path;
}

/* * -------------------------------------------------------------------------
 * The Multi-Queue Request Handler
 * ------------------------------------------------------------------------- */

// Ensure cross-kernel compatibility for block status returns
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 13, 0)
    typedef blk_status_t igloo_blk_status_t;
    #define IGLOO_BLK_SUCCESS BLK_STS_OK
    #define IGLOO_BLK_IOERR BLK_STS_IOERR
    #define IGLOO_BLK_NOTSUPP BLK_STS_NOTSUPP
#else
    typedef int igloo_blk_status_t;
    #define IGLOO_BLK_SUCCESS 0 /* BLK_MQ_RQ_QUEUE_OK / standard 0 success */
    #define IGLOO_BLK_IOERR (-EIO)
    #define IGLOO_BLK_NOTSUPP (-EOPNOTSUPP)
#endif

/*
 * Copy a request's data to or from the model, one segment (at most a page) per
 * call. A negative result or a short count stops the copy with an I/O error;
 * *@done is the number of bytes that were transferred before it.
 *
 * A device without a write op discards writes, and one without a read op reads
 * as zeros: there is no model to report an error.
 */
static igloo_blk_status_t igloo_blk_transfer(struct portal_devfs_entry *pe, struct request *req,
                                             unsigned int *done)
{
    bool is_write = rq_data_dir(req) == WRITE;
    loff_t start = (loff_t)blk_rq_pos(req) << 9;
    struct req_iterator iter;
    struct bio_vec bvec;

    *done = 0;
    rq_for_each_segment(bvec, req, iter) {
        char *kaddr = kmap_atomic(bvec.bv_page) + bvec.bv_offset;
        // Not every model advances the offset, so don't carry it over
        loff_t pos = start + *done;
        ssize_t ret = bvec.bv_len;

        if (is_write) {
            // Call the Python write directly: fops.write now points at the char-only
            // proxy (issue #77), which dereferences `file` to find its device. The
            // block path has no struct file, so bypass the proxy here.
            if (pe->python_write)
                ret = pe->python_write(NULL, (const char __user *)kaddr, bvec.bv_len, &pos);
        } else {
            if (pe->fops.read)
                ret = pe->fops.read(NULL, (char __user *)kaddr, bvec.bv_len, &pos);
            else
                memset(kaddr, 0, bvec.bv_len);
        }

        kunmap_atomic(kaddr);

        if (ret < 0 || (size_t)ret < bvec.bv_len)
            return IGLOO_BLK_IOERR;
        *done += bvec.bv_len;
    }
    return IGLOO_BLK_SUCCESS;
}

static igloo_blk_status_t igloo_queue_rq(struct blk_mq_hw_ctx *hctx, const struct blk_mq_queue_data *bd)
{
    struct request *req = bd->rq;
    struct portal_devfs_entry *pe;
    igloo_blk_status_t status;
    unsigned int done = 0;

    // API Break: rq_disk removed in 5.11
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
    pe = req->q->disk->private_data;
#else
    pe = req->rq_disk->private_data;
#endif

    blk_mq_start_request(req);

    switch (req_op(req)) {
    case REQ_OP_READ:
    case REQ_OP_WRITE:
        status = igloo_blk_transfer(pe, req, &done);
        break;
    case REQ_OP_FLUSH:
        // Nothing is cached here: a completed write has reached the model
        status = IGLOO_BLK_SUCCESS;
        break;
    default:
        // Discard and the like are not advertised, and carry no data to copy
        status = IGLOO_BLK_NOTSUPP;
        break;
    }

    // Requests can be merged from several bios: complete what was transferred,
    // so only the failed segment and what follows it get the error
    if (status != IGLOO_BLK_SUCCESS && done)
        blk_update_request(req, IGLOO_BLK_SUCCESS, done);

    blk_mq_end_request(req, status);
    return IGLOO_BLK_SUCCESS;
}

static const struct blk_mq_ops igloo_mq_ops = {
    .queue_rq = igloo_queue_rq,
};

static void igloo_convert_ops_to_bdops(const struct igloo_dev_ops *ops, struct block_device_operations *out)
{
    memset(out, 0, sizeof(*out));
    out->owner = THIS_MODULE;
    
    // Forward block IOCTLs (HDIO_GETGEO, BLKGETSIZE, etc) to Python
    out->ioctl = (void*)ops->ioctl;
#ifdef CONFIG_COMPAT
    out->compat_ioctl = (void*)ops->compat_ioctl;
#endif
}

/* * -------------------------------------------------------------------------
 * Initialization
 * -------------------------------------------------------------------------
 */

static void ensure_portal_class(void)
{
    if (portal_class) return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,4,0)
    portal_class = class_create("portal");
#else
    portal_class = class_create(THIS_MODULE, "portal");
#endif
    if (IS_ERR(portal_class)) {
        printk(KERN_ERR "portal_devfs: Failed to create portal class\n");
        portal_class = NULL;
    } else {
        portal_class->devnode = portal_devnode;
    }
}

/*
 * Shared dynamic char-device region.
 *
 * A device registered with major < 0 wants a kernel-assigned device number.
 * The naive approach — alloc_chrdev_region() per device — burns one whole
 * MAJOR each time, and the kernel only has ~234 free majors. Firmware that
 * models many /dev nodes (e.g. RouterOS opens /dev/log%d and we enumerate
 * /dev/log0..255) exhausted that pool, so every device past the limit failed
 * to register with "kernel returned 0".
 *
 * Instead, reserve majors in blocks and hand out one MINOR per device. A
 * single major then covers IGLOO_DYN_MINORS devices, and we allocate a fresh
 * block only when the current one fills, lifting the effective limit from
 * ~234 devices to ~234 * IGLOO_DYN_MINORS.
 */
#define IGLOO_DYN_MINORS 256
static DEFINE_MUTEX(igloo_dyn_lock);
static dev_t igloo_dyn_base;          /* MKDEV(major, 0) of the current block */
static unsigned int igloo_dyn_count;  /* minors reserved in the current block */
static unsigned int igloo_dyn_used;   /* minors handed out from the block     */

static int igloo_alloc_dynamic_devt(dev_t *out)
{
    int ret = 0;

    mutex_lock(&igloo_dyn_lock);
    if (igloo_dyn_used >= igloo_dyn_count) {
        dev_t base;

        ret = alloc_chrdev_region(&base, 0, IGLOO_DYN_MINORS, "igloo_devfs");
        if (ret < 0) {
            mutex_unlock(&igloo_dyn_lock);
            return ret;
        }
        igloo_dyn_base = base;
        igloo_dyn_count = IGLOO_DYN_MINORS;
        igloo_dyn_used = 0;
    }
    *out = MKDEV(MAJOR(igloo_dyn_base), MINOR(igloo_dyn_base) + igloo_dyn_used);
    igloo_dyn_used++;
    mutex_unlock(&igloo_dyn_lock);
    return 0;
}

/* * -------------------------------------------------------------------------
 * Directory Logic (New)
 * -------------------------------------------------------------------------
 */

void handle_op_devfs_create_or_lookup_dir(portal_region *mem_region)
{
    struct portal_devfs_dir_req *req = (struct portal_devfs_dir_req *)PORTAL_DATA(mem_region);
    struct portal_devfs_dir_entry *entry;
    char *parent_path = NULL;
    char *new_full_path = NULL;
    
    req->name[63] = '\0';

    // 1. Resolve Parent Path
    if (req->parent_id > 0) {
        parent_path = get_dir_path_by_id(req->parent_id);
        if (!parent_path) {
            // Parent ID requested but not found
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }
        // Format: "parent/current"
        new_full_path = kasprintf(GFP_KERNEL, "%s/%s", parent_path, req->name);
        kfree(parent_path);
    } else {
        // Format: "current"
        new_full_path = kstrdup(req->name, GFP_KERNEL);
    }

    if (!new_full_path) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    // Optional optimization: Check if path already exists to avoid duplicates?
    // For now, we just create a new ID tracking this string.

    // 2. Create Entry
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        kfree(new_full_path);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    entry->id = atomic_inc_return(&devfs_dir_id);
    entry->full_path = new_full_path;

    spin_lock(&devfs_dir_lock);
    list_add(&entry->list, &devfs_dir_list);
    spin_unlock(&devfs_dir_lock);

    // Return the new ID
    mem_region->header.size = entry->id;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

/* * -------------------------------------------------------------------------
 * Device Logic
 * -------------------------------------------------------------------------
 */

void handle_op_devfs_create_device(portal_region *mem_region)
{
    struct portal_devfs_create_req *req = (struct portal_devfs_create_req *)PORTAL_DATA(mem_region);
    struct portal_devfs_entry *pe;
    int ret = -ENOMEM, id;
    dev_t devt = 0;
    
    char *final_device_name = NULL;
    char *dir_path = NULL;

    ensure_portal_class();
    if (!portal_class) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    req->name[63] = '\0';
    if (!req->name[0]) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    // --- Path Construction ---
    // If parent_id is provided, we prepend the directory path to the device name.
    // e.g., dir="foo", name="bar" -> "foo/bar"
    // The kernel's device_create will see the slash and create the directory in devtmpfs.
    
    if (req->parent_id > 0) {
        dir_path = get_dir_path_by_id(req->parent_id);
        if (!dir_path) {
            printk(KERN_ERR "portal_devfs: Parent Dir ID %d not found for device %s\n", req->parent_id, req->name);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }
        final_device_name = kasprintf(GFP_KERNEL, "%s/%s", dir_path, req->name);
        kfree(dir_path);
    } else {
        final_device_name = kstrdup(req->name, GFP_KERNEL);
    }

    if (!final_device_name) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    pe = kzalloc(sizeof(*pe), GFP_KERNEL);
    if (!pe) {
        kfree(final_device_name);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    mutex_init(&pe->shm_lock);
    pe->name = kstrdup(req->name, GFP_KERNEL);
    pe->mmap_phys_addr = req->mmap_phys_addr;
    pe->python_release = req->ops.release;
    // issue #77: keep the Python-modeled poll/write so the proxies can forward to
    // them, and a wait queue for poll() blocking + wake-on-write.
    pe->python_poll = req->ops.poll;
    pe->python_write = req->ops.write;
    init_waitqueue_head(&pe->poll_wq);
    // periodic poll heartbeat cadence (0 = disabled); the timer itself is armed
    // only on the char-device path (block devices have no poll proxy).
    pe->poll_interval_ms = req->poll_interval_ms;
    atomic_set(&pe->poll_ready, 0);
    pe->is_block = req->is_block;
    pe->mode = req->mode ? req->mode : 0666;

    /* =====================================================================
     * BLOCK DEVICE REGISTRATION
     * ===================================================================== */
    if (pe->is_block) {
        int major = req->major;
        int minor = req->major >= 0 ? req->minor : 0;
        
        // 1. Register Major
        if (major >= 0) {
            ret = register_blkdev(major, final_device_name);
        } else {
            ret = register_blkdev(0, final_device_name);
            if (ret >= 0) major = ret;
        }
        if (ret < 0) goto fail_alloc;

        // 2. Setup Operations
        igloo_convert_ops_to_bdops(&req->ops, &pe->bdops);
        // We STILL populate fops so our queue_rq can invoke the Python pointers!
        igloo_convert_ops_to_fops(&req->ops, &pe->fops, false); 

        // 3. Initialize Multi-Queue
        // The (void *) cast gracefully silences the const warning on 4.10
        pe->tag_set.ops = (void *)&igloo_mq_ops;
        pe->tag_set.nr_hw_queues = 1;
        pe->tag_set.queue_depth = 128;
        pe->tag_set.numa_node = NUMA_NO_NODE;
        pe->tag_set.cmd_size = 0;
        pe->tag_set.flags = BLK_MQ_F_SHOULD_MERGE;
        blk_mq_alloc_tag_set(&pe->tag_set);

        // 4. Allocate Disk (The API changed fundamentally in 5.14 and again in 6.9)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
        {
            struct queue_limits lim;
            memset(&lim, 0, sizeof(lim));
            lim.logical_block_size = req->logical_block_size ? req->logical_block_size : 512;
            pe->gd = blk_mq_alloc_disk(&pe->tag_set, &lim, pe);
        }
        if (IS_ERR(pe->gd)) {
            ret = PTR_ERR(pe->gd);
            unregister_blkdev(major, final_device_name);
            goto fail_alloc;
        }
        pe->gd->minors = 1;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
        pe->gd = blk_mq_alloc_disk(&pe->tag_set, pe);
        if (IS_ERR(pe->gd)) {
            ret = PTR_ERR(pe->gd);
            unregister_blkdev(major, final_device_name);
            goto fail_alloc;
        }
        pe->gd->minors = 1;
#else
        pe->gd = alloc_disk(1); 
        if (!pe->gd) {
            ret = -ENOMEM;
            unregister_blkdev(major, final_device_name);
            goto fail_alloc;
        }
        pe->gd->queue = blk_mq_init_queue(&pe->tag_set);
#endif

        pe->gd->major = major;
        pe->gd->first_minor = minor;
        pe->gd->fops = &pe->bdops;
        pe->gd->private_data = pe;
        snprintf(pe->gd->disk_name, 32, "%s", req->name);
        
        // Block customizations (moved to queue_limits in 6.9+)
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
        blk_queue_logical_block_size(pe->gd->queue, req->logical_block_size ? req->logical_block_size : 512);
#endif
        set_capacity(pe->gd, req->size >> 9); // Size in 512-byte sectors

        // 5. Add Disk (Error handling became mandatory in 5.15)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
        ret = add_disk(pe->gd);
        if (ret) {
            printk(KERN_ERR "portal_devfs: failed to create block device /dev/%s: "
                   "add_disk error %d\n", final_device_name, ret);
            put_disk(pe->gd);
            unregister_blkdev(major, final_device_name);
            /*
             * Don't free pe here. The disk's queue points at pe->tag_set,
             * and disk_release() calls blk_mq_exit_queue() on it (the disk
             * was never added). put_disk() only drops our reference, so the
             * release can run after we return (it always does with
             * CONFIG_DEBUG_KOBJECT_RELEASE). Leak pe and the tag set. This
             * path is rare (e.g. a disk name that already exists).
             */
            kfree(final_device_name);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }
#else
        add_disk(pe->gd);
#endif
        
        devt = MKDEV(major, minor);
        
    } else {
        bool enable_default_mmap = (req->size > 0 || req->support_mmap);

        bool dynamic_chrdev_region = req->major < 0;

        if (dynamic_chrdev_region) {
            // Hand out a MINOR from a shared major block rather than burning a
            // whole major per device (see igloo_alloc_dynamic_devt).
            ret = igloo_alloc_dynamic_devt(&devt);
        } else {
            devt = MKDEV(req->major, req->minor);
            if (req->replace) unregister_chrdev_region(devt, 1);
            ret = register_chrdev_region(devt, 1, final_device_name);
        }

        if (ret < 0) goto fail_alloc;

        pe->devt = devt;
        igloo_convert_ops_to_fops(&req->ops, &pe->fops, enable_default_mmap);

        // issue #77: the poll/write proxies resolve their portal_devfs_entry via
        // inode->i_cdev, so they are only valid for char devices. Install them
        // here (not in the shared converter) so anon/sock files, which reuse the
        // converter with no cdev, keep their direct Python write/poll.
        pe->fops.write = igloo_devfs_proxy_write;
        pe->fops.poll = igloo_devfs_proxy_poll;

        cdev_init(&pe->cdev, &pe->fops);
        pe->cdev.owner = THIS_MODULE;

        ret = cdev_add(&pe->cdev, devt, 1);
        if (ret) {
            // Not live: cdev_add() takes no reference on failure, so pe can go.
            // A shared-region minor belongs to a larger reserved block; only
            // standalone (static-major) registrations own their region.
            if (!dynamic_chrdev_region) unregister_chrdev_region(devt, 1);
            goto fail_alloc;
        }

        id = atomic_inc_return(&devfs_entry_id);
        pe->id = id;

        spin_lock(&devfs_entry_lock);
        list_add(&pe->list, &devfs_entry_list);
        spin_unlock(&devfs_entry_lock);

        pe->device = device_create(portal_class, NULL, devt, NULL, "%s", final_device_name);
        if (IS_ERR(pe->device)) {
            printk(KERN_ERR "portal_devfs: failed to create char device /dev/%s: "
                   "device_create error %ld\n", final_device_name, PTR_ERR(pe->device));
            spin_lock(&devfs_entry_lock);
            list_del(&pe->list);
            spin_unlock(&devfs_entry_lock);
            cdev_del(&pe->cdev);
            if (!dynamic_chrdev_region) unregister_chrdev_region(devt, 1);
            /*
             * Don't free pe here. cdev_add() made pe->cdev live, so an
             * open in the meantime holds a reference to the cdev's kobject
             * and has file->f_op == &pe->fops, and cdev_del() only drops
             * our reference: the cdev's release (cdev_purge()) can still
             * run later, on pe. The cdev is embedded and its default ktype
             * frees nothing, so nothing tells us when pe is unused; leak it.
             * This path is rare (e.g. a name whose kobject form collides,
             * "a/b" vs "a!b").
             */
            kfree(final_device_name);
            mem_region->header.op = HYPER_RESP_WRITE_FAIL;
            return;
        }

        // Arm the periodic poll heartbeat now the entry is fully live. Never
        // cancelled: devfs entries persist for the module's lifetime (there is
        // no per-entry teardown), matching this timer's self-rearming lifetime.
        if (pe->poll_interval_ms > 0) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
            timer_setup(&pe->poll_timer, igloo_devfs_poll_timer_fn, 0);
#else
            setup_timer(&pe->poll_timer, igloo_devfs_poll_timer_fn, (unsigned long)pe);
#endif
            mod_timer(&pe->poll_timer, jiffies + msecs_to_jiffies(pe->poll_interval_ms));
        }
    }

    /* Track it */
    if (pe->is_block) {
        id = atomic_inc_return(&devfs_entry_id);
        pe->id = id;

        spin_lock(&devfs_entry_lock);
        list_add(&pe->list, &devfs_entry_list);
        spin_unlock(&devfs_entry_lock);
    }

    // printk(KERN_INFO "portal_devfs: Registered %s '%s' (%d:%d) id=%d\n", 
        //    pe->is_block ? "blkdev" : "chrdev", final_device_name, MAJOR(devt), MINOR(devt), id);

    kfree(final_device_name);
    mem_region->header.size = id;
    mem_region->header.op = HYPER_RESP_READ_NUM;
    return;

fail_alloc:
    printk(KERN_ERR "portal_devfs: failed to create %s /dev/%s: error %d\n",
           pe->is_block ? "block device" : "char device", final_device_name, ret);
    kfree(pe->name);
    kfree(pe);
    kfree(final_device_name);
    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
}

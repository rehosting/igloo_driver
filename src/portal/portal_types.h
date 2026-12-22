#ifndef __PORTAL_TYPES_H__
#define __PORTAL_TYPES_H__
#include "portal_op_list.h"
#include "portal_abi.h"
#include "portal_mmap.h"

#include <linux/types.h>

enum HYPER_OP {
    HYPER_OP_NONE = 0,
#define X(lower, upper) HYPER_OP_##upper,
    PORTAL_OP_LIST
#undef X
    HYPER_OP_MAX,

    HYPER_RESP_NONE = 0xf0000000,
    HYPER_RESP_READ_OK,
    HYPER_RESP_READ_FAIL,
    HYPER_RESP_READ_PARTIAL,
    HYPER_RESP_WRITE_OK,
    HYPER_RESP_WRITE_FAIL,
    HYPER_RESP_READ_NUM,
    /*
     * The op was not run: the call came from a probe handler, which must not
     * sleep, and the op may (or, for a lock it only tries, would have to
     * wait). Sent only to a host that set HYPER_OPF_WOULDBLOCK_OK in the op
     * word; other hosts get HYPER_RESP_READ_FAIL, as before.
     */
    HYPER_RESP_WOULDBLOCK,
    HYPER_RESP_MAX,

    /*
     * Flag the host ORs into the op word of a request: "I understand
     * HYPER_RESP_WOULDBLOCK". A host sets it only if this enum has
     * HYPER_RESP_WOULDBLOCK in the ISF, so a driver that predates it never
     * sees the bit, and the driver sends WOULDBLOCK only to a host that set
     * it. Not an op: the dispatcher strips it before the op is looked up.
     */
    HYPER_OPF_WOULDBLOCK_OK = 0x40000000,
};

enum portal_type {
	PORTAL_UPROBE_TYPE_ENTRY,
	PORTAL_UPROBE_TYPE_RETURN,
	PORTAL_UPROBE_TYPE_BOTH,
	PORTAL_KPROBE_TYPE_ENTRY,
	PORTAL_KPROBE_TYPE_RETURN,
	PORTAL_KPROBE_TYPE_BOTH,
};

#define CURRENT_PID_NUM 0xffffffff

typedef struct {
    uint32_t op;          // operation type
    uint32_t pid;         // target process for the OSI/per-task ops (CURRENT_PID_NUM = current); memory ops ignore it
    uint64_t addr;        // address
    uint64_t size;        // size
} region_header;

typedef union {
    region_header header;  // Changed from mem_region_header to region_header
    uint8_t raw[PAGE_SIZE - sizeof(region_header)]; // Raw data buffer
} portal_region;

/*
 * One kernel buffer the host can fill directly (it is kernel memory, so a
 * host write is safe) and hand over with HYPER_OP_WRITE_LAST, so a user
 * write larger than a portal region still costs one round trip. Its address
 * is the second argument of IGLOO_HYPER_REGISTER_MEM_REGION (0: none).
 *
 * owner: 0 when free. The host claims it only when it reads 0, by writing
 * the portal region address of the call it fills it for, and sends that
 * call's WRITE_LAST with header.size up to @size and no data in the region.
 * The guest copies data[] to header.addr with copy_to_user() and writes 0.
 * Each value has one writer, so neither side read-modify-writes it.
 */
struct portal_bounce {
    unsigned long owner;
    unsigned long size;     /* bytes of data[] */
    uint8_t data[];
};

/*
 * data[] holds at least a whole 64 KiB, so a 64 KiB read() (dd bs=64k,
 * stdio and many copy loops) fits in one hand-over. With the header on top
 * that needs one more page, so the buffer is 64 KiB + header rounded up to
 * a page, and data[] is the rest of it: 69,616 bytes with 4 KiB pages
 * (69,624 on 32-bit), more with larger pages. The host reads @size, not
 * this constant.
 */
#define PORTAL_BOUNCE_BYTES PAGE_ALIGN(sizeof(struct portal_bounce) + 64 * 1024)

// OSI data structures based on osi_types.h
struct osi_proc_handle {
	uint64_t pid;
	uint64_t taskd;
	uint64_t start_time;
};

struct osi_module {
    uint64_t base;
    uint64_t size;
    uint64_t file_offset;    // Offset of file string in data buffer
    uint64_t name_offset;    // Offset of name string in data buffer
    uint64_t offset;         // Module load offset
    uint64_t flags;          // Module flags
    uint64_t pgoff;
    uint64_t dev;
    uint64_t inode;
};

struct osi_proc {
    uint64_t taskd;
    uint64_t pgd;
    uint64_t pid;
    uint64_t ppid;
    uint64_t name_offset;    // Offset of name string in data buffer
    uint64_t create_time;
    uint64_t map_count;
    uint64_t start_brk;
    uint64_t brk;
    uint64_t start_stack;
    uint64_t start_code;
    uint64_t end_code;
    uint64_t start_data;
    uint64_t end_data;
    uint64_t arg_start;
    uint64_t arg_end;
    uint64_t env_start;
    uint64_t env_end;
    uint64_t saved_auxv;
    uint64_t mmap_base;
    uint64_t task_size;
    uint64_t uid;
    uint64_t gid;
    uint64_t euid;
    uint64_t egid;
    uint64_t start_time;
};

/*
 * Slim per-process record for the bulk process-tree walk
 * (handle_op_osi_proc_all). Purpose-built for slice-1 tree()/get(): identity
 * + genealogy + ids only, with comm inlined (no string pool) so records are
 * fixed-size and densely packed (~72 per page vs ~18 for full osi_proc).
 * TASK_COMM_LEN is 16; keep the field literal so the host ABI is stable
 * regardless of the guest kernel's TASK_COMM_LEN.
 */
struct osi_proc_node {
    uint64_t pid;
    uint64_t ppid;
    uint64_t create_time;   // task->start_time; stable across execve (identity)
    uint32_t uid;
    uint32_t gid;
    uint32_t euid;
    uint32_t egid;
    char comm[16];          // NUL-padded task->comm (truncated to 15 + NUL)
};

// File descriptor entry structure for handle_op_read_fds
struct osi_fd_entry {
    uint64_t fd;                 // File descriptor number
    uint64_t name_offset;        // Offset to the file name in the string buffer
};

/*
 * Sequential VFS read bridge (handle_op_vfs_open / _read / _close).
 *
 * Synthetic filesystems -- procfs, sysfs, debugfs -- generate their contents on
 * demand: the files report st_size 0 and only yield data through sequential
 * reads of ONE open file. A stateless "open, seek to offset, read, close" op
 * cannot read them coherently (each call re-generates the content, and for a
 * seq_file the byte offset is not a stable cursor), which is why reading /proc
 * through HYPER_OP_READ_FILE does not work. These ops keep the struct file open
 * across reads so the kernel's own f_pos advances, exactly like a guest process
 * cat-ing the file.
 *
 * Both results carry an explicit negative errno rather than signalling failure
 * by returning no data: "the read failed" must be distinguishable from "the
 * file is empty", on both sides of the portal.
 */
struct vfs_open_result {
    int32_t  error;         // 0 on success, else -errno from filp_open
    uint32_t handle;        // opaque read handle; 0 when error != 0
    uint64_t fs_magic;      // sb->s_magic, so the host can name the filesystem
};

struct vfs_read_result {
    int32_t  error;         // 0 on success, else -errno from kernel_read
    uint32_t nbytes;        // bytes of payload following this struct
    uint8_t  eof;           // 1 when the file returned 0 bytes (NOT an error)
    uint8_t  _pad[7];
};

struct vfs_close_result {
    int32_t  error;         // 0 on success, -EINVAL for an unknown handle
    uint32_t _pad;
};

// Generic header for OSI responses with pagination
struct osi_result_header {
    uint64_t result_count;      // Number of items returned in this response
    uint64_t total_count;       // Total number of items available
};

/*
 * An ffi_exec request (portal_ffi.c). The host lays out the call's argument
 * WORDS -- register-sized slots, in the order the C ABI assigns them -- and
 * the driver calls func_ptr through a prototype of PORTAL_FFI_MAX_WORDS
 * unsigned long parameters, so the compiler puts word n wherever the ABI puts
 * the n-th word-sized argument (register or stack). On a 32-bit kernel a
 * 64-bit integer is two words, in the order the ABI passes its halves, after
 * a zero pad word on arm, mips o32 and ppc32 when it would start at an odd
 * word; the host does that layout. args[] is u64 so the struct is the same
 * on 32- and 64-bit kernels; the driver passes each as an unsigned long.
 *
 * result is the callee's return as an unsigned long long: a 64-bit return on
 * a 32-bit kernel is its register pair; a narrower one is the first register
 * of that pair (the high half of result on a big-endian 32-bit kernel).
 *
 * status is an enum portal_ffi_status, set by the driver; result is only
 * meaningful when it is PORTAL_FFI_OK.
 */
struct portal_ffi_call {
    unsigned long func_ptr;                 /* the function to call */
    uint32_t num_words;                     /* argument words used */
    int32_t status;                         /* enum portal_ffi_status */
    uint64_t args[PORTAL_FFI_MAX_WORDS];    /* argument words */
    uint64_t result;                        /* return value */
};

/* Structure for trampoline generate operation */
struct portal_tramp_generate {
    uint32_t tramp_id;         /* Unique trampoline id */
    int status;                /* 0 = success, <0 = error */
    unsigned long tramp_addr;          /* Function address */
};


#define PROCFS_MAX_PATH 256
#define PROCFS_PID_PARENT_ID -1

// Universal proc ops struct
struct igloo_proc_ops {
	int     (*open)(struct inode *, struct file *);
	ssize_t (*read)(struct file *, char __user *, size_t, loff_t *);
	ssize_t (*read_iter)(struct kiocb *, struct iov_iter *);
	ssize_t (*write)(struct file *, const char __user *, size_t, loff_t *);
	loff_t  (*lseek)(struct file *, loff_t, int);
	int     (*release)(struct inode *, struct file *);
	unsigned int (*poll)(struct file *, struct poll_table_struct *);
	long     (*ioctl)(struct file *, unsigned int, unsigned long);
#ifdef CONFIG_COMPAT
	long     (*compat_ioctl)(struct file *, unsigned int, unsigned long);
#endif
	int      (*mmap)(struct file *, struct vm_area_struct *);
	unsigned long (*get_unmapped_area)(struct file *,
					   unsigned long,
					   unsigned long,
					   unsigned long,
					   unsigned long);
};

struct portal_procfs_create_req {
    char path[PROCFS_MAX_PATH];
    struct igloo_proc_ops fops;
    uint64_t size;
    uint64_t mmap_phys_addr;
    uint8_t support_mmap;
    int parent_id;
    umode_t mode;
    uint8_t replace;
    uint64_t mmap_size; // see portal_mmap.h; `size` is only what stat() reports
};

struct portal_procfs_entry {
    struct list_head list;
    int id;
    struct proc_dir_entry *entry;
    char *name;
    struct proc_dir_entry *parent;
    struct igloo_shm shm;
    struct mutex shm_lock;
    uint64_t mmap_phys_addr;
    uint64_t mmap_size;
    void *python_release;
};

struct portal_procfs_dir {
    struct list_head list;
    struct proc_dir_entry *entry;
    char *path;
    int id;
    uint8_t synthetic_pid;
};

#define SYSCTL_MAX_PATH 256
#define SYSCTL_MAX_NAME 64
#define SYSCTL_MAX_VAL  256

struct portal_sysctl_create_req {
    char dir_path[SYSCTL_MAX_PATH]; 
    char entry_name[SYSCTL_MAX_NAME]; 
    char initial_value[SYSCTL_MAX_VAL];
    umode_t mode;
    int maxlen;
    proc_handler *handler;
};

#endif /* __PORTAL_TYPES_H__ */

#include "portal_internal.h"
#include <linux/fdtable.h>
#include <linux/path.h>
#include <linux/version.h>
#include <linux/file.h>      // fput
#include <linux/mm.h>        // mm / vma list
#include <linux/fs.h>        // file_inode for older kernels
#include <linux/ktime.h> // Add this include for ktime_get_ns
#include <linux/version.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/dcache.h>
#include <linux/mm_types.h>
#include <linux/ptrace.h>
#include <linux/fcntl.h>     // For AT_FDCWD
#include <linux/fs_struct.h> // For task->fs and fs_struct layout
#include <linux/cred.h>      // __task_cred
#include <linux/rcupdate.h>
#include <linux/pid_namespace.h>  /* init_pid_ns / find_pid_ns */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
#include <linux/sched/mm.h>       /* get_task_mm / mmput (>=4.11) */
#endif

/* Compat helper for file inode access (changed ~5.15) */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
static inline struct inode *file_user_inode(struct file *file)
{
    return file_inode(file);
}
#endif

/* Compat helper for anon names (introduced 5.17) */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
static inline struct anon_vma_name *portal_anon_vma_name(struct vm_area_struct *vma)
{
    return anon_vma_name(vma);
}
#else
static inline void *portal_anon_vma_name(struct vm_area_struct *vma)
{
    return NULL;
}
#endif

static void portal_get_vma_name(struct vm_area_struct *vma, char *buf, size_t buf_size)
{
    struct mm_struct *mm = vma->vm_mm;
    char *path_buf = NULL;
    const char *arch_name = NULL;

    // Only declare anon_name on kernels that support it (5.17+)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    struct anon_vma_name *anon_name = mm ? portal_anon_vma_name(vma) : NULL;
#endif

    // Default to empty string
    buf[0] = '\0';

    // 1. File-backed mappings
    if (vma->vm_file) {
        // This block is only compiled on newer kernels
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
        if (anon_name) {
            snprintf(buf, buf_size, "[anon_shmem:%s]", anon_name->name);
            return;
        }
#endif

        // Standard file path (Compiles on all versions)
        path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
        if (path_buf) {
            char *path = d_path(&vma->vm_file->f_path, path_buf, PATH_MAX);
            if (!IS_ERR(path)) {
                strncpy(buf, path, buf_size - 1);
            } else {
                strncpy(buf, "[unknown file]", buf_size - 1);
            }
            buf[buf_size - 1] = '\0';
            kfree(path_buf);
        }
        return;
    }

    // 2. Specific VMA Operations
    if (vma->vm_ops && vma->vm_ops->name) {
        const char *name = vma->vm_ops->name(vma);
        if (name) {
            strncpy(buf, name, buf_size - 1);
            buf[buf_size - 1] = '\0';
            return;
        }
    }

    // 3. Architecture specific
    arch_name = arch_vma_name(vma);
    if (arch_name) {
        strncpy(buf, arch_name, buf_size - 1);
        buf[buf_size - 1] = '\0';
        return;
    }

    // 4. Special Mappings
    if (!mm) {
        strncpy(buf, "[vdso]", buf_size - 1);
        buf[buf_size - 1] = '\0';
        return;
    }

    // HEAP Check (Universal 4.10+ logic)
    if (vma->vm_start <= mm->brk && 
        vma->vm_end >= mm->start_brk) {
        strncpy(buf, "[heap]", buf_size - 1);
        buf[buf_size - 1] = '\0';
        return;
    }

    // STACK Check (Universal 4.10+ logic)
    if (vma->vm_start <= mm->start_stack && 
        vma->vm_end >= mm->start_stack) {
        strncpy(buf, "[stack]", buf_size - 1);
        buf[buf_size - 1] = '\0';
        return;
    }

    // 5. Named Anonymous (Only compiled on newer kernels)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    if (anon_name) {
        snprintf(buf, buf_size, "[anon:%s]", anon_name->name);
        return;
    }
#endif
}

/*
 * Returns the target task with a reference held (get_task_struct), or NULL.
 * Every caller must put_task_struct() the result on all paths.
 */
static struct task_struct *get_target_task_by_id(portal_region *mem_region)
{
    pid_t target_pid = (pid_t)(mem_region->header.pid);
    struct task_struct *task;
    // CURRENT_PID_NUM means the current process; otherwise look the pid up.
    if (target_pid == CURRENT_PID_NUM) {
        igloo_pr_debug("igloo: Using current task (pid=%d)\n", current->pid);
        task = current;
        get_task_struct(task);
    } else {
        igloo_pr_debug("igloo: Looking for task with pid=%d\n", target_pid);
        /*
         * Look up in init_pid_ns (the global / "root" PID namespace), not in
         * `current`'s namespace via find_vpid(). Callers pass us pid values
         * sourced from task_struct.pid (e.g. handle_op_osi_proc emits
         * real_parent->pid as proc.ppid), which are always init-namespace
         * (global) PIDs. find_vpid() interprets the number as a *virtual*
         * pid in current's NS, which silently fails when current is in a
         * child PID NS
         */
        rcu_read_lock();
        task = pid_task(find_pid_ns(target_pid, &init_pid_ns), PIDTYPE_PID);
        if (task)
            get_task_struct(task);
        rcu_read_unlock();
    }
    return task;
}

static struct mm_struct *get_target_task_mm(portal_region *mem_region, bool *is_current)
{
    pid_t target_pid = (pid_t)(mem_region->header.pid);
    struct task_struct *task;
    struct mm_struct *mm = NULL;

    /*
     * Callers that only need the mm should use this rather than
     * get_target_task_by_id() + task->mm. Reading task->mm directly and then
     * calling access_remote_vm() could fault -- the mm may be a
     * kernel-thread/exiting mm, or get reaped mid access (observed: access_remote_vm -> down_read on a stale mmap lock ->
     * kernel Oops that panics init on the kill/signal path). Mirror fs/proc:
     * hold rcu across both the pid lookup and get_task_mm(), which pins the mm
     * (mm_users ref) and returns NULL for kernel threads / already-exited tasks.
     * get_task_mm() only takes task_lock (a spinlock) and does not sleep, so it
     * is safe inside the rcu read-side critical section. The returned mm stays
     * live until the caller's mmput().
     */
    rcu_read_lock();
    if (target_pid == CURRENT_PID_NUM)
        task = current;
    else
        task = pid_task(find_pid_ns(target_pid, &init_pid_ns), PIDTYPE_PID);
    if (task) {
        if (is_current)
            *is_current = (task == current);
        mm = get_task_mm(task);
    }
    rcu_read_unlock();
    return mm;
}

void handle_op_osi_proc(portal_region *mem_region)
{
    struct task_struct *task;
    struct mm_struct *mm = NULL;
    struct osi_proc *proc;
    size_t name_len = 0;
    size_t total_size = sizeof(struct osi_proc);
    char *data_buf = PORTAL_DATA(mem_region);

    task = get_target_task_by_id(mem_region);

    // Check for NULL task immediately after getting it
    if (!task) {
        igloo_debug_osi("igloo: Handling HYPER_OP_OSI_PROC for NULL task\n");
        mem_region->header.op = (HYPER_RESP_READ_FAIL);
        goto cleanup;
    }

    // Now we can safely use task->pid
    igloo_debug_osi("igloo: Handling HYPER_OP_OSI_PROC for PID %d\n", task->pid);

    mm = get_task_mm(task);

    // Initialize the OSI proc structure at the beginning of data buffer
    proc = (struct osi_proc *)data_buf;
    proc->taskd = ((unsigned long)task);

    if (mm && mm->pgd) {
        proc->pgd = ((unsigned long)mm->pgd);
        proc->map_count = (mm->map_count);
        proc->start_brk = (mm->start_brk);
        proc->brk = (mm->brk);
        proc->start_stack = (mm->start_stack);
        proc->start_code = (mm->start_code);
        proc->end_code = (mm->end_code);
        proc->start_data = (mm->start_data);
        proc->end_data = (mm->end_data);
        proc->arg_start = (mm->arg_start);
        proc->arg_end = (mm->arg_end);
        proc->env_start = (mm->env_start);
        proc->env_end = (mm->env_end);
        // saved_auxv is now a pointer to an array, not an integer
        proc->saved_auxv = 0; // Don't try to cast pointer to integer
        proc->mmap_base = (mm->mmap_base);
        proc->task_size = (mm->task_size);
    } else {
        proc->pgd = 0;
    }
    proc->start_time = (task->start_time);
    proc->pid = (task->pid);
    /*
     * Our task reference keeps the task itself alive, but not its parent or
     * its creds: real_parent can be reparented and freed, and creds can be
     * replaced by commit_creds() (setuid, exec), both RCU-freed. Read them
     * under rcu_read_lock(), and only trust real_parent while the task is
     * still hashed (pid_alive), as fs/proc does.
     */
    rcu_read_lock();
    {
        const struct cred *cred = __task_cred(task);

        proc->ppid = pid_alive(task) ? rcu_dereference(task->real_parent)->tgid : 0;
        proc->uid = (cred->uid.val);
        proc->gid = (cred->gid.val);
        proc->euid = (cred->euid.val);
        proc->egid = (cred->egid.val);
    }
    rcu_read_unlock();

    // Put name after the struct
    proc->name_offset = (sizeof(struct osi_proc));
    name_len = strnlen(task->comm, TASK_COMM_LEN);
    // Ensure we don't overflow our buffer
    if (sizeof(struct osi_proc) + name_len + 1 > CHUNK_SIZE) {
        name_len = CHUNK_SIZE - sizeof(struct osi_proc) - 1;
    }
    strncpy(data_buf + sizeof(struct osi_proc), task->comm, name_len);
    data_buf[sizeof(struct osi_proc) + name_len] = '\0';
    igloo_debug_osi("igloo: proc name: %s\n", task->comm);
    igloo_debug_osi("igloo: proc name in buf: %s\n", data_buf + sizeof(struct osi_proc));

    total_size += name_len; // do not null terminator

    // Set create time
    proc->create_time = (task->start_time);

    mem_region->header.size = (total_size);
    mem_region->header.op = (HYPER_RESP_READ_OK);

cleanup:
    if (mm) mmput(mm);
    if (task) put_task_struct(task);
}


void handle_op_osi_proc_handles(portal_region *mem_region)
{
    struct task_struct *task;
    struct osi_proc_handle *handle;
    int count = 0;
    int total_count = 0;
    size_t max_handles;
    char *data_buf = PORTAL_DATA(mem_region);
    struct osi_result_header *header = (struct osi_result_header *)data_buf;

    igloo_debug_osi("igloo: Handling HYPER_OP_OSI_PROC_HANDLES\n");

    // Reserve space for count at beginning
    max_handles = (CHUNK_SIZE - sizeof(struct osi_result_header)) / sizeof(struct osi_proc_handle);

    igloo_debug_osi("osi_proc_handles: max_handles=%zu\n", max_handles);

    // Initialize header with zeros
    header->result_count = 0;
    header->total_count = 0;

    // Start filling handles after header
    handle = (struct osi_proc_handle *)(data_buf + sizeof(struct osi_result_header));

    // First pass: count total number of processes
    rcu_read_lock();
    for_each_process(task) {
        struct mm_struct *mm = task->mm;
        if (mm) {  // Only count user processes (with mm)
            total_count++;
        }
    }

    // Second pass: fill handles up to max_handles
    for_each_process(task) {
        struct mm_struct *mm;

        if (count >= max_handles) {
            break;  // Reached capacity
        }

        mm = task->mm;
        if (!mm) {
            continue; // Skip kernel threads
        }

        handle->pid = ((unsigned long)task->pid);
        handle->taskd = ((unsigned long)task);
        handle->start_time = (task->start_time);

        handle++;
        count++;
    }
    rcu_read_unlock();

    // Update counts
    header->result_count = (count);
    header->total_count = (total_count);

    igloo_debug_osi("igloo: Returning %d process handles (total processes: %d)\n", count, total_count);

    mem_region->header.size = (sizeof(struct osi_result_header) + (count * sizeof(struct osi_proc_handle)));
    mem_region->header.op = (HYPER_RESP_READ_OK);
}

/*
 * handle_op_osi_proc_all: kernel-side whole-process-tree walk.
 *
 * Returns a slim osi_proc_node (pid, ppid, create_time, ids, inline comm) for
 * every user process in a single RCU-consistent pass, instead of the host
 * issuing one HYPER_OP_OSI_PROC per pid. This turns a tree snapshot from 1+N
 * portal round-trips into ceil(N / nodes-per-page) and, because the walk holds
 * rcu_read_lock() throughout, yields a single coherent snapshot with no
 * host-side tear between per-pid reads.
 *
 * Response layout: [osi_result_header][osi_proc_node * result_count].
 * Records are fixed-size with comm inlined (no string pool), so ~72 fit a page.
 *
 * Pagination: mem_region->header.addr carries the number of user processes the
 * host has already consumed (skip); total_count is the true count so the host
 * knows when to stop. comm comes from task->comm (kernel memory) only -- like
 * HYPER_OP_OSI_PROC this never touches userspace, so it is safe against
 * exiting/mm-less contexts. Kernel threads (!mm) are skipped (that is slice 2).
 */
void handle_op_osi_proc_all(portal_region *mem_region)
{
    struct task_struct *task;
    int count = 0;         /* nodes filled into this page */
    int total_count = 0;   /* all user procs (for host pagination) */
    int skip = 0;          /* procs already consumed by the host */
    size_t max_nodes;
    char *data_buf = PORTAL_DATA(mem_region);
    struct osi_result_header *header = (struct osi_result_header *)data_buf;
    struct osi_proc_node *node_arr;

    skip = (int)(mem_region->header.addr);
    if (skip < 0) {
        skip = 0;
    }

    igloo_debug_osi("igloo: Handling HYPER_OP_OSI_PROC_ALL skip=%d\n", skip);

    max_nodes = (CHUNK_SIZE - sizeof(struct osi_result_header)) /
                sizeof(struct osi_proc_node);
    if (max_nodes == 0) {
        max_nodes = 1;
    }

    header->result_count = 0;
    header->total_count = 0;
    node_arr = (struct osi_proc_node *)(data_buf + sizeof(struct osi_result_header));

    rcu_read_lock();
    for_each_process(task) {
        struct mm_struct *mm = task->mm;
        struct osi_proc_node *node;
        const struct cred *cred;
        struct task_struct *parent;
        size_t name_len;
        int ord;

        if (!mm) {
            continue; /* user processes only; kthreads are slice 2 */
        }

        ord = total_count;   /* 0-based ordinal among user procs */
        total_count++;

        if (ord < skip || (size_t)count >= max_nodes) {
            continue;        /* already delivered, or this page is full */
        }

        node = &node_arr[count];
        /*
         * Snapshot the cred pointer once: each task->cred->X load could see a
         * different cred if commit_creds() runs concurrently (torn uid/euid).
         * Same objective creds and real_parent read as osi_proc.
         */
        cred = __task_cred(task);
        parent = rcu_dereference(task->real_parent);
        node->pid = (task->pid);
        node->ppid = (parent ? parent->tgid : 0);
        node->create_time = (task->start_time);
        node->uid = (cred->uid.val);
        node->gid = (cred->gid.val);
        node->euid = (cred->euid.val);
        node->egid = (cred->egid.val);

        name_len = strnlen(task->comm, sizeof(node->comm) - 1);
        memcpy(node->comm, task->comm, name_len);
        node->comm[name_len] = '\0';

        count++;
    }
    rcu_read_unlock();

    header->result_count = (count);
    header->total_count = (total_count);

    igloo_debug_osi("igloo: OSI_PROC_ALL returning %d procs (skip=%d total=%d)\n",
                    count, skip, total_count);

    mem_region->header.size = (sizeof(struct osi_result_header) +
                               (count * sizeof(struct osi_proc_node)));
    mem_region->header.op = (HYPER_RESP_READ_OK);
}

/*
 * Take a reference on mm->exe_file. The caller holds an mm_users reference.
 *
 * Without a file reference, mm->exe_file can be swapped by
 * prctl(PR_SET_MM_EXE_FILE / PR_SET_MM_MAP) and the old file fput() while we
 * are still in d_path() on it.
 *
 * This is get_mm_exe_file(), which is only exported before 5.15. It does not
 * rely on the mmap lock: from 5.15 to 6.5 replace_mm_exe_file() swaps the
 * pointer locklessly and fput()s the old file under mmap_read_lock(), which
 * a reader holding mmap_read_lock() does not exclude. Instead, take the
 * reference under RCU and only if f_count is still nonzero, as the kernel's
 * own get_mm_exe_file() does in each era:
 *   >= 6.7:  get_file_rcu(&ptr) (files are SLAB_TYPESAFE_BY_RCU; it rechecks
 *            the pointer after taking the reference). EXPORT_SYMBOL_GPL.
 *   < 6.7:   get_file_rcu(file) is a fs.h macro
 *            (atomic_long_inc_not_zero(&file->f_count)); files are freed
 *            after an RCU grace period.
 */
static struct file *portal_get_mm_exe_file(struct mm_struct *mm)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
    struct file *exe_file;

    rcu_read_lock();
    exe_file = get_file_rcu(&mm->exe_file);
    rcu_read_unlock();
    return exe_file;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
    struct file *exe_file;

    rcu_read_lock();
    exe_file = rcu_dereference(mm->exe_file);
    if (exe_file && !get_file_rcu(exe_file))
        exe_file = NULL;
    rcu_read_unlock();
    return exe_file;
#else
    return get_mm_exe_file(mm);
#endif
}

void handle_op_osi_proc_exe(portal_region *mem_region)
{
    struct task_struct *task;
    struct mm_struct *mm = NULL;
    struct file *exe_file = NULL;
    char *data_buf = PORTAL_DATA(mem_region);
    char *path;
    size_t pathlen = 0;

    task = get_target_task_by_id(mem_region);

    // Check for NULL task immediately after getting it
    if (!task) {
        igloo_debug_osi("igloo: Handling HYPER_OP_OSI_PROC_EXE for NULL task\n");
        mem_region->header.op = (HYPER_RESP_READ_FAIL);
        goto cleanup;
    }

    // Now we can safely use task->pid
    igloo_debug_osi("igloo: Handling HYPER_OP_OSI_PROC_EXE for PID %d\n", task->pid);

    mm = get_task_mm(task);
    if (mm)
        exe_file = portal_get_mm_exe_file(mm);
    if (exe_file) {
        char *path_buf = kmalloc(CHUNK_SIZE, GFP_KERNEL);
        if (!path_buf) {
            igloo_debug_osi("igloo: Failed to allocate memory for path buffer!\n");
            mem_region->header.op = (HYPER_RESP_READ_FAIL);
            goto cleanup;
        }
        path = d_path(&exe_file->f_path, path_buf, CHUNK_SIZE);
        if (!IS_ERR(path)) {
            strncpy(data_buf, path, CHUNK_SIZE-1);
            data_buf[CHUNK_SIZE-1] = '\0';
            pathlen = strlen(data_buf);
            mem_region->header.op = (HYPER_RESP_READ_OK);
        } else {
            igloo_debug_osi("igloo: d_path failed on HYPER_OP_OSI_PROC_EXE!\n");
            data_buf[0] = '\0';
            mem_region->header.op = (HYPER_RESP_READ_FAIL);
        }
        kfree(path_buf);
    } else {
        igloo_debug_osi("igloo: no mm or mm->exe_file HYPER_OP_OSI_PROC_EXE, not reading a user process?\n");
        data_buf[0] = '\0';
        mem_region->header.op = (HYPER_RESP_READ_FAIL);
    }

    mem_region->header.size = pathlen;

cleanup:
    if (exe_file) fput(exe_file);
    if (mm) mmput(mm);
    if (task) put_task_struct(task);
}


void handle_op_osi_mappings(portal_region *mem_region)
{
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    struct osi_module *mapping;
    int count = 0;
    int total_count = 0;
    int skip_count;
    size_t max_mappings;
    char *data_buf = PORTAL_DATA(mem_region);
    struct osi_result_header *header = (struct osi_result_header *)data_buf;
    char *string_buf;
    size_t string_offset;
    const struct inode *inode;
    unsigned int major, minor;
    dev_t dev;  // moved outside inner block

    igloo_debug_osi("igloo: Handling HYPER_OP_OSI_MAPPINGS for pid %llu\n",
                    (unsigned long long)(mem_region->header.pid));

    // Reserve space for count at beginning (now two counts: returned mappings and total mappings)
    max_mappings = (CHUNK_SIZE / 2) / sizeof(struct osi_module);

    // Initialize the header with zeros
    header->result_count = 0;
    header->total_count = 0;

    /*
     * Pin the mm (mm_users) rather than reading task->mm: the task may exit
     * concurrently, and exit_mm() can drop the last reference while we walk
     * the VMAs. This also takes no task_struct reference, so there is nothing
     * to put on any return path below other than the mm.
     */
    mm = get_target_task_mm(mem_region, NULL);

    // No such task, kernel thread, or task already past exit_mm()
    if (!mm) {
        mem_region->header.size = (sizeof(struct osi_result_header));
        mem_region->header.op = (HYPER_RESP_READ_OK);
        return;
    }

    // Store total number of VMAs in the process
    header->total_count = (mm->map_count);
    igloo_debug_osi("igloo: Process has %d total VMAs\n", mm->map_count);

    // Start filling mappings after the header
    mapping = (struct osi_module *)(data_buf + sizeof(struct osi_result_header));

    // String buffer starts after module structures
    string_offset = sizeof(struct osi_result_header) + (max_mappings * sizeof(struct osi_module));
    string_buf = data_buf + string_offset;

    // Get skip count from the header - this is how many VMAs we've already processed
    skip_count = (mem_region->header.addr);
    igloo_debug_osi("igloo: Starting VMA scan, skipping first %d entries\n", skip_count);

    // Iterate through the process memory mappings
    /*
     * mmap_read_lock() exists from 5.8, when mmap_sem was renamed mmap_lock.
     * This was an #if defined(mmap_read_lock_killable) chain, but those are
     * functions, not macros, so every kernel took the plain down_read()
     * fallback. Keep that (non-killable) behaviour, through the wrapper.
     */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    mmap_read_lock(mm);
    #define IGLOO_MMAP_UNLOCK(mm) mmap_read_unlock(mm)
#else
    down_read(&mm->mmap_sem);
    #define IGLOO_MMAP_UNLOCK(mm) up_read(&mm->mmap_sem)
#endif

#ifdef VMA_ITERATOR
    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, vma) {
#else
    for (vma = mm->mmap; vma; vma = vma->vm_next) {
#endif
        char mapping_name[256] = "";
        size_t name_len;
        char *curr_str;

        // Skip already processed VMAs
        if (total_count < skip_count) {
            total_count++;
            continue;
        }
        if (count >= max_mappings || string_offset >= CHUNK_SIZE - 256) {
            mem_region->header.addr = (total_count);
            igloo_debug_osi("igloo: Buffer full, processed %d VMAs total\n", total_count);
            break;
        }

        // Get mapping name using our helper function
        portal_get_vma_name(vma, mapping_name, sizeof(mapping_name));

        // Fill mapping info
        mapping->base = (vma->vm_start);
        mapping->size = (vma->vm_end - vma->vm_start);

        // Add mapping name to string buffer
        curr_str = string_buf;
        name_len = strlen(mapping_name);

        // Check if we have enough space for the name
        if (string_offset + name_len + 1 > CHUNK_SIZE) {
            // Not enough space for this entry's name, don't increment total_count
            // so we'll process this VMA in the next call
            break;
        }

        strncpy(curr_str, mapping_name, name_len);
        curr_str[name_len] = '\0';

        mapping->name_offset = (string_offset);
        string_offset += name_len + 1;
        string_buf += name_len + 1;

        // Use the same string for file path
        mapping->file_offset = mapping->name_offset;

        // Additional fields
        mapping->offset = (vma->vm_pgoff << PAGE_SHIFT);
        mapping->flags = (vma->vm_flags);
        if (vma->vm_file){
            inode = file_user_inode(vma->vm_file);
            mapping->pgoff = (((loff_t)vma->vm_pgoff) << PAGE_SHIFT);
            dev = inode->i_sb->s_dev;
            major = MAJOR(dev);
            minor = MINOR(dev);
            mapping->dev = (dev);
            mapping->inode = (inode->i_ino);
            igloo_debug_osi("igloo: VMA mapping: %s, file: %s\n",
                   mapping_name, mapping_name);
            igloo_debug_osi("igloo: VMA mapping: %s, offset: %llx, flags: %llx\n",
                   mapping_name, (unsigned long long)vma->vm_pgoff << PAGE_SHIFT, (unsigned long long)vma->vm_flags);
            igloo_debug_osi("igloo: VMA mapping: %s, dev: %x:%x (major:minor), raw: %llx, inode: %llx\n",
                   mapping_name, major, minor, (unsigned long long)dev, (unsigned long long)mapping->inode);
        } else {
            mapping->pgoff = 0;
            mapping->dev = 0;
            mapping->inode = 0;
        }

        mapping++;
        count++;
        total_count++;
    }

    // If we processed all VMAs, set next count to 0 to indicate completion
    if (total_count >= mm->map_count) {
        mem_region->header.addr = 0;
        igloo_debug_osi("igloo: All VMAs processed\n");
    }

    IGLOO_MMAP_UNLOCK(mm);
    #undef IGLOO_MMAP_UNLOCK

    // Update count of mappings we're returning
    header->result_count = (count);

    mem_region->header.size = (string_offset);
    mem_region->header.op = (HYPER_RESP_READ_OK);

    igloo_debug_osi("igloo: Returned %d VMA mappings (total VMAs: %d), buffer used: %zu bytes\n",
                  count, mm->map_count, string_offset);

    mmput(mm);
}

void handle_op_read_procargs(portal_region *mem_region)
{
    bool is_current = false;
    /* Pin the target's mm (get_task_mm) so access_remote_vm never runs against
     * a kernel-thread/exiting/reaped mm -- see get_target_task_mm(). */
    struct mm_struct *mm = get_target_task_mm(mem_region, &is_current);
    char *buf = PORTAL_DATA(mem_region);
    unsigned long arg_start, arg_end;
    size_t len = 0;
    int i;
    int ret;

    igloo_debug_osi("igloo: Handling HYPER_OP_READ_PROCARGS (pid=%llu, is_current=%d)\n",
                   (unsigned long long)(mem_region->header.pid), is_current);

    if (!mm || !mm->arg_end || !mm->arg_start || mm->arg_end <= mm->arg_start) {
        igloo_debug_osi("igloo: Invalid memory area for procargs\n");
        goto fail;
    }

    /* Implementation inspired by fs/proc/base.c:get_mm_cmdline() */
    arg_start = mm->arg_start;
    arg_end = mm->arg_end;

    /* Calculate max length to read, similar to get_mm_cmdline */
    len = min_t(size_t, arg_end - arg_start, CHUNK_SIZE - 1);

    if (len <= 0) {
        igloo_debug_osi("igloo: Zero-length arguments area\n");
        goto fail;
    }

    /* Read the arguments data - use different methods based on whether it's current task */
    if (!is_current) {
        /* For other processes, use access_remote_vm */
        igloo_debug_osi("igloo: Using access_remote_vm for target process\n");
        if (access_remote_vm(mm, arg_start, buf, len, FOLL_FORCE) != len) {
            igloo_debug_osi("igloo: Failed to read arguments area\n");
            goto fail;
        }
    } else {
        /* For current process, use copy_from_user */
        igloo_debug_osi("igloo: Using copy_from_user for current process\n");
        /* Check access permissions before copying */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
        #ifndef VERIFY_READ
        #define VERIFY_READ 0
        #endif
        if (!access_ok(VERIFY_READ, (void __user *)arg_start, len)) {
#else
        if (!access_ok((void __user *)arg_start, len)) {
#endif
            igloo_debug_osi("igloo: access_ok failed for procargs at %#lx (len %zu)\n", arg_start, len);
            goto fail;
        }

        /* Copy argument data from user space */
        ret = copy_from_user(buf, (const void __user *)arg_start, len);
        if (ret != 0) {
            igloo_debug_osi("igloo: copy_from_user failed for procargs, ret %d\n", ret);
            goto fail;
        }
    }

    /* In Linux, arguments in the memory are already null-terminated.
     * For our use, we need to convert these null terminators to spaces,
     * except for the final one. This matches get_mm_cmdline behavior.
     */
    for (i = 0; i < len - 1; i++) {
        if (buf[i] == '\0')
            buf[i] = ' ';
    }

    /* Ensure the buffer is null-terminated */
    buf[len] = '\0';

    mem_region->header.size = (len);
    mem_region->header.op = (HYPER_RESP_READ_OK);
    igloo_debug_osi("igloo: Read procargs: len=%zu\n", len);
    mmput(mm);
    return;

fail:
    if (mm)
        mmput(mm);
    snprintf(PORTAL_DATA(mem_region), CHUNK_SIZE, "UNKNOWN_PROCARGS");
    mem_region->header.size = (strlen(PORTAL_DATA(mem_region)));
    mem_region->header.op = (HYPER_RESP_READ_FAIL);
    igloo_debug_osi("igloo: procargs failure, returning '%s'\n", PORTAL_DATA(mem_region));
}

/*
 * HYPER_OP_READ_PROCARGV: the argv block exactly as the kernel laid it out.
 *
 * READ_PROCARGS above rewrites the NUL separators to spaces and caps the read
 * at one chunk, so the host can recover neither the argument boundaries nor
 * whether anything was cut off. This op does neither:
 *
 *   request:  header.pid  = target (CURRENT_PID_NUM for current)
 *             header.addr = byte offset into [arg_start, arg_end)
 *   reply:    READ_OK, header.size = bytes copied, at most CHUNK_SIZE.
 *             The bytes are verbatim, NULs included. A reply shorter than
 *             CHUNK_SIZE is the end of the block; a full one means "ask again
 *             at offset + size". An offset equal to the block length gets an
 *             empty READ_OK, so the host never has to know the length.
 *             READ_FAIL for no mm, an empty block, an offset past the end,
 *             or a fault.
 *
 * READ_PROCARGS is left as it was, so a host that predates this op sees no
 * change. A host detects this op by its presence in the ISF's HYPER_OP enum.
 */
void handle_op_read_procargv(portal_region *mem_region)
{
    bool is_current = false;
    struct mm_struct *mm = get_target_task_mm(mem_region, &is_current);
    char *buf = PORTAL_DATA(mem_region);
    unsigned long offset = mem_region->header.addr;
    unsigned long arg_start, arg_end, total, src;
    size_t len;

    if (!mm || !mm->arg_start || mm->arg_end <= mm->arg_start) {
        igloo_debug_osi("igloo: procargv: no argv area (pid=%llu)\n",
                        (unsigned long long)mem_region->header.pid);
        goto fail;
    }

    arg_start = mm->arg_start;
    arg_end = mm->arg_end;
    total = arg_end - arg_start;
    if (offset > total) {
        igloo_debug_osi("igloo: procargv: offset %lu past end %lu\n", offset, total);
        goto fail;
    }

    src = arg_start + offset;
    len = min_t(size_t, total - offset, CHUNK_SIZE);

    if (len) {
        if (!is_current) {
            if (access_remote_vm(mm, src, buf, len, FOLL_FORCE) != len) {
                igloo_debug_osi("igloo: procargv: access_remote_vm failed at %#lx (len %zu)\n",
                                src, len);
                goto fail;
            }
        } else {
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
            #ifndef VERIFY_READ
            #define VERIFY_READ 0
            #endif
            if (!access_ok(VERIFY_READ, (void __user *)src, len) ||
#else
            if (!access_ok((void __user *)src, len) ||
#endif
                copy_from_user(buf, (const void __user *)src, len)) {
                igloo_debug_osi("igloo: procargv: copy_from_user failed at %#lx (len %zu)\n",
                                src, len);
                goto fail;
            }
        }
    }

    mem_region->header.size = len;
    mem_region->header.op = HYPER_RESP_READ_OK;
    igloo_debug_osi("igloo: procargv: offset %lu, %zu of %lu bytes\n", offset, len, total);
    mmput(mm);
    return;

fail:
    if (mm)
        mmput(mm);
    mem_region->header.size = 0;
    mem_region->header.op = HYPER_RESP_READ_FAIL;
}

void handle_op_read_procenv(portal_region *mem_region)
{
    bool is_current = false;
    /* Pin the target's mm (get_task_mm) so access_remote_vm never runs against
     * a kernel-thread/exiting/reaped mm -- see get_target_task_mm(). */
    struct mm_struct *mm = get_target_task_mm(mem_region, &is_current);
    unsigned long env_start, env_end, len;
    char *buf = PORTAL_DATA(mem_region);
    int ret;

    igloo_debug_osi("igloo: Handling HYPER_OP_READ_PROCENV (pid=%llu, is_current=%d)\n",
                   (unsigned long long)(mem_region->header.pid), is_current);

    if (!mm || !mm->env_end || !mm->env_start || mm->env_end <= mm->env_start) {
        goto fail;
    }

    env_start = mm->env_start;
    env_end = mm->env_end;
    len = env_end - env_start;

    // Ensure we don't overflow our buffer, leave space for null terminator
    if (len >= CHUNK_SIZE) {
        len = CHUNK_SIZE - 1;
        igloo_debug_osi("igloo: procenv truncated to %lu bytes\n", len);
    }

    // Use different methods based on whether we're accessing current task or another task
    if (!is_current) {
        // For other processes, use access_remote_vm
        igloo_debug_osi("igloo: Using access_remote_vm for target process\n");
        ret = 0;
        if (access_remote_vm(mm, env_start, buf, len, FOLL_FORCE) != len) {
            igloo_debug_osi("igloo: access_remote_vm failed for procenv at %#lx (len %lu)\n",
                         env_start, len);
            ret = -EFAULT;
        }
    } else {
        // For current process, use the standard copy_from_user
        igloo_debug_osi("igloo: Using copy_from_user for current process\n");
        // Check access permissions before copying
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
        #ifndef VERIFY_READ
        #define VERIFY_READ 0
        #endif
        if (!access_ok(VERIFY_READ, (void __user *)env_start, len)) {
#else
        if (!access_ok((void __user *)env_start, len)) {
#endif
             igloo_debug_osi("igloo: access_ok failed for procenv at %#lx (len %lu)\n", env_start, len);
             goto fail;
        }

        // Copy environment variables from user space
        ret = copy_from_user(buf, (const void __user *)env_start, len);
    }

    if (ret != 0) {
        igloo_debug_osi("igloo: memory access failed for procenv at %#lx (len %lu), ret %d\n",
                       env_start, len, ret);
        goto fail;
    }
    // Ensure final null termination
    buf[len] = '\0';

    mem_region->header.size = (len);
    mem_region->header.op = (HYPER_RESP_READ_OK);
    igloo_debug_osi("igloo: Read procenv from stack: '%s' (len=%lu)\n", buf, len);
    mmput(mm);
    return;

fail:
    if (mm)
        mmput(mm);
    snprintf(PORTAL_DATA(mem_region), CHUNK_SIZE, "UNKNOWN_PROCENV");
    mem_region->header.size = (strlen(PORTAL_DATA(mem_region)));
    mem_region->header.op = (HYPER_RESP_READ_FAIL);
    igloo_debug_osi("igloo: procenv failure, returning '%s'\n", PORTAL_DATA(mem_region));
}

/*
 * Return the next open file at or after *fd with a reference held, or NULL.
 * The exported helper changed name and semantics over time:
 *   >= 6.13:       fget_task_next() (takes the reference, handles RCU itself)
 *   6.7 .. 6.12:   task_lookup_next_fdget_rcu() (takes the reference; caller
 *                  holds rcu_read_lock)
 *   6.1 .. 6.6:    task_lookup_next_fd_rcu() (no reference; caller holds
 *                  rcu_read_lock and takes it with get_file_rcu(), skipping a
 *                  file whose f_count already reached zero)
 * It exists in 6.0 but is not exported until 6.1; older kernels use the
 * fdtable walk under files->file_lock in read_fds instead.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static struct file *portal_fget_task_next(struct task_struct *task, unsigned int *fd)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
    return fget_task_next(task, fd);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
    struct file *file;

    rcu_read_lock();
    file = task_lookup_next_fdget_rcu(task, fd);
    rcu_read_unlock();
    return file;
#else
    struct file *file;

    rcu_read_lock();
    for (;; (*fd)++) {
        file = task_lookup_next_fd_rcu(task, fd);
        if (!file || get_file_rcu(file))
            break;
    }
    rcu_read_unlock();
    return file;
#endif
}
#endif

void handle_op_read_fds(portal_region *mem_region)
{
    struct task_struct *task;
    struct file *file = NULL;
    struct files_struct *files;
    struct fdtable *fdt;
    int count = 0;
    int total_count = 0;
    int start_fd = 0;
    int i;
    size_t max_fds;
    bool reached_end = false;
    char *data_buf = PORTAL_DATA(mem_region);
    struct osi_result_header *header = (struct osi_result_header *)data_buf;
    struct osi_fd_entry *fd_entry;
    char *string_buf;
    size_t string_offset;
    char *path_buf = NULL;
    struct path pwd;

    // Cast the start_fd to signed int to capture negative edgecases like AT_FDCWD
    start_fd = (int)(mem_region->header.addr);

    task = get_target_task_by_id(mem_region);

    igloo_debug_osi("igloo: Handling HYPER_OP_READ_FDS starting at fd=%d for task %d\n",
                  start_fd, task ? task->pid : -1);

    if (!task) {
        igloo_debug_osi("igloo: No task found\n");
        header->result_count = 0;
        header->total_count = 0;
        mem_region->header.size = (sizeof(struct osi_result_header));
        mem_region->header.op = (HYPER_RESP_READ_FAIL);
        goto cleanup;
    }

    // -------------------------------------------------------------
    // EDGECASE: Current Working Directory (AT_FDCWD)
    // -------------------------------------------------------------
    if (start_fd == AT_FDCWD) {
        igloo_debug_osi("igloo: Resolving AT_FDCWD for task\n");
        
        header->result_count = 0;
        header->total_count = 0;

        /*
         * task->fs is cleared and freed by exit_fs() under task_lock(), so
         * it must be read and its pwd pinned under task_lock() too (same as
         * fs/proc's proc_cwd_link). Checking task->fs and then locking it
         * unlocked races with the target exiting.
         */
        task_lock(task);
        if (!task->fs) {
            task_unlock(task);
            mem_region->header.size = sizeof(struct osi_result_header);
            mem_region->header.op = HYPER_RESP_READ_OK;
            goto cleanup;
        }
        get_fs_pwd(task->fs, &pwd);
        task_unlock(task);

        path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
        if (path_buf) {
            char *path = d_path(&pwd, path_buf, PATH_MAX);
            if (!IS_ERR(path)) {
                size_t name_len = strlen(path);
                
                // Ensure it fits
                if (sizeof(struct osi_result_header) + sizeof(struct osi_fd_entry) + name_len + 1 <= CHUNK_SIZE) {
                    fd_entry = (struct osi_fd_entry *)(data_buf + sizeof(struct osi_result_header));
                    string_offset = sizeof(struct osi_result_header) + sizeof(struct osi_fd_entry);
                    string_buf = data_buf + string_offset;
                    
                    fd_entry->fd = AT_FDCWD;
                    fd_entry->name_offset = string_offset;
                    
                    strncpy(string_buf, path, name_len);
                    string_buf[name_len] = '\0';
                    
                    header->result_count = 1;
                    header->total_count = 1;
                    
                    mem_region->header.addr = 0; // Signals we are done
                    mem_region->header.size = string_offset + name_len + 1;
                    mem_region->header.op = HYPER_RESP_READ_OK;
                } else {
                    mem_region->header.op = HYPER_RESP_READ_FAIL;
                }
            } else {
                mem_region->header.op = HYPER_RESP_READ_FAIL;
            }
            kfree(path_buf);
        } else {
            mem_region->header.op = HYPER_RESP_READ_FAIL;
        }
        
        path_put(&pwd);
        goto cleanup;
    }

    // -------------------------------------------------------------
    // EDGECASE: Reject Bad File Descriptors
    // -------------------------------------------------------------
    if (start_fd < 0) {
        igloo_debug_osi("igloo: Invalid negative file descriptor: %d\n", start_fd);
        header->result_count = 0;
        header->total_count = 0;
        mem_region->header.size = sizeof(struct osi_result_header);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        goto cleanup;
    }

    // -------------------------------------------------------------
    // STANDARD BEHAVIOR: File Descriptor Loop
    // -------------------------------------------------------------
    max_fds = (CHUNK_SIZE / 2) / sizeof(struct osi_fd_entry);
    header->result_count = 0;
    header->total_count = 0;

    fd_entry = (struct osi_fd_entry *)(data_buf + sizeof(struct osi_result_header));
    string_offset = sizeof(struct osi_result_header) + (max_fds * sizeof(struct osi_fd_entry));
    string_buf = data_buf + string_offset;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    /*
     * Modern fd tables must be walked through the exported helper. Raw fdtable
     * entries are RCU-managed and can be stale by the time d_path() consumes
     * them.
     */
    {
        unsigned int fd_cursor;

        for (fd_cursor = 0; ; fd_cursor++) {
            file = portal_fget_task_next(task, &fd_cursor);
            if (!file) {
                break;
            }
            total_count++;
            fput(file);
        }
        header->total_count = total_count;

        for (fd_cursor = (unsigned int)start_fd; ; fd_cursor++) {
            file = portal_fget_task_next(task, &fd_cursor);
            if (!file) {
                reached_end = true;
                break;
            }
            i = (int)fd_cursor;

            if (count >= max_fds || string_offset >= CHUNK_SIZE - PATH_MAX) {
                mem_region->header.addr = i;
                fput(file);
                break;
            }

            // Fill in fd entry
            fd_entry->fd = (i);
            fd_entry->name_offset = (string_offset);

            // Move to temporary string buffer for path
            path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
            if (path_buf) {
                char *path = d_path(&file->f_path, path_buf, PATH_MAX);
                if (!IS_ERR(path)) {
                    size_t name_len = strlen(path);

                    // Check if we have enough space for this name
                    if (string_offset + name_len + 1 <= CHUNK_SIZE) {
                        // Copy path to string buffer
                        strncpy(string_buf, path, name_len);
                        string_buf[name_len] = '\0';

                        // Update string buffer position
                        string_buf += name_len + 1;
                        string_offset += name_len + 1;

                        // Increment counts
                        fd_entry++;
                        count++;

                        igloo_debug_osi("igloo: Processed fd %d: %s\n", i, path);
                    } else {
                        // Not enough space for this entry's name
                        mem_region->header.addr = (i);
                        igloo_debug_osi("igloo: Not enough space for fd %d path, will continue from here next time\n", i);
                        kfree(path_buf);
                        fput(file);
                        break;
                    }
                }
                kfree(path_buf);
                path_buf = NULL;
            }
            fput(file);
        }
    }
#else
    task_lock(task);
    files = task->files;
    if (!files) {
        task_unlock(task);
        mem_region->header.size = (sizeof(struct osi_result_header));
        mem_region->header.op = (HYPER_RESP_READ_OK);
        goto cleanup;
    }

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);

    // Count total number of open files
    for (i = 0; i < fdt->max_fds; i++) {
        if (fdt->fd[i])
            total_count++;
    }

    // Store total count in header
    header->total_count = (total_count);
    spin_unlock(&files->file_lock);
    task_unlock(task);

    // Start filling fd entries from start_fd
    for (i = start_fd; ; i++) {
        task_lock(task);
        files = task->files;
        if (!files) {
            reached_end = true;
            task_unlock(task);
            break;
        }

        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        if (i >= fdt->max_fds) {
            reached_end = true;
            spin_unlock(&files->file_lock);
            task_unlock(task);
            break;
        }

        file = fdt->fd[i];

        if (!file){
            spin_unlock(&files->file_lock);
            task_unlock(task);
            igloo_debug_osi("igloo: No file for fd %d\n", i);
            continue;
        }

        if (count >= max_fds || string_offset >= CHUNK_SIZE - PATH_MAX) {
            // Store the next fd number to start from in the next call
            mem_region->header.addr = i;
            spin_unlock(&files->file_lock);
            task_unlock(task);
            break;
        }

        // Get a reference to the file
        get_file(file);
        spin_unlock(&files->file_lock);
        task_unlock(task);

        // Fill in fd entry
        fd_entry->fd = (i);
        fd_entry->name_offset = (string_offset);

        // Move to temporary string buffer for path
        path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
        if (path_buf) {
            char *path = d_path(&file->f_path, path_buf, PATH_MAX);
            if (!IS_ERR(path)) {
                size_t name_len = strlen(path);

                // Check if we have enough space for this name
                if (string_offset + name_len + 1 <= CHUNK_SIZE) {
                    // Copy path to string buffer
                    strncpy(string_buf, path, name_len);
                    string_buf[name_len] = '\0';

                    // Update string buffer position
                    string_buf += name_len + 1;
                    string_offset += name_len + 1;

                    // Increment counts
                    fd_entry++;
                    count++;

                    igloo_debug_osi("igloo: Processed fd %d: %s\n", i, path);
                } else {
                    // Not enough space for this entry's name
                    mem_region->header.addr = (i);
                    igloo_debug_osi("igloo: Not enough space for fd %d path, will continue from here next time\n", i);
                    kfree(path_buf);
                    path_buf = NULL;
                    fput(file);
                    break;
                }
            }
            kfree(path_buf);
            path_buf = NULL;
        }
        // Release the file reference
        fput(file);
    }
#endif

    // If we processed all FDs, set next count to 0 to indicate completion
    if (reached_end) {
        mem_region->header.addr = 0;
    }

    // Update count of FDs we're returning
    header->result_count = (count);

    mem_region->header.size = (string_offset);
    mem_region->header.op = (HYPER_RESP_READ_OK);

    igloo_debug_osi("igloo: Returned %d file descriptors (total: %d), buffer used: %zu bytes\n",
                  count, total_count, string_offset);

cleanup:
    if (task) put_task_struct(task);
}

#include "portal_internal.h"
#include <linux/slab.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include "syscalls_hc.h"
#include <linux/workqueue.h>

// Import functions and variables from syscalls_hc.c
extern struct hlist_head syscall_hook_table[1024];
extern struct hlist_head syscall_name_table[1024];
extern struct hlist_head syscall_all_hooks;
extern spinlock_t syscall_hook_lock;
extern atomic_t global_syscall_hook_count;
extern atomic_t global_syscall_enter_hook_count;
extern atomic_t global_syscall_return_hook_count;
extern atomic_t global_syscall_str_filter_hook_count;

// Using normalize_syscall_name and syscall_name_hash from syscalls_hc.h

// Using direct pointer addressing instead of ID lookup

// Handler for registering a new syscall hook
void handle_op_register_syscall_hook(portal_region *mem_region)
{
    struct syscall_hook *hook;
    struct kernel_syscall_hook *kernel_hook;
    
    igloo_pr_debug("igloo: Handling HYPER_OP_REGISTER_SYSCALL_HOOK\n");
    
    // Map the data buffer to our hook structure
    hook = (struct syscall_hook *)PORTAL_DATA(mem_region);
    
    // Allocate a new kernel hook structure
    kernel_hook = kzalloc(sizeof(*kernel_hook), GFP_KERNEL);
    if (!kernel_hook) {
        igloo_pr_debug("igloo: Failed to allocate kernel_hook structure\n");
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        return;
    }
    
    // Copy the hook configuration
    memcpy(&kernel_hook->hook, hook, sizeof(struct syscall_hook));
    kernel_hook->in_use = true;
    kernel_hook->match_all = syscall_hook_matches_all(&kernel_hook->hook);
    // Cache the normalized syscall name for fast matching
    if (kernel_hook->hook.name[0] != '\0') {
        strncpy(kernel_hook->normalized_name,
                normalize_syscall_name(kernel_hook->hook.name),
                SYSCALL_NAME_MAX_LEN - 1);
        kernel_hook->normalized_name[SYSCALL_NAME_MAX_LEN - 1] = '\0';
        kernel_hook->normalized_name_hash =
            syscall_normalized_name_hash(kernel_hook->normalized_name);
        kernel_hook->normalized_name_len =
            strnlen(kernel_hook->normalized_name, SYSCALL_NAME_MAX_LEN);
    } else {
        kernel_hook->normalized_name[0] = '\0';
        kernel_hook->normalized_name_hash = 0;
        kernel_hook->normalized_name_len = 0;
    }
    
    // Count string-filter hooks before the hook becomes visible, so a syscall
    // that can see it also copies the guest strings it needs (syscalls_hc.c,
    // prefetch_user_strings()).
    if (syscall_hook_has_str_filter(&kernel_hook->hook)) {
        atomic_inc(&global_syscall_str_filter_hook_count);
    }

    // Add to the main hook table indexed by pointer address
    spin_lock(&syscall_hook_lock);
    hash_add_rcu(syscall_hook_table, &kernel_hook->hlist, (unsigned long)kernel_hook);
    
    // Also add to name-based hash table for faster lookups
    if (kernel_hook->hook.on_all) {
        // Special case for hooks that want all syscalls
        hlist_add_head_rcu(&kernel_hook->name_hlist, &syscall_all_hooks);
    } else if (kernel_hook->hook.name[0] != '\0') {
        // Add to hash table based on syscall name
        u32 name_hash = syscall_name_hash(kernel_hook->hook.name);
        hash_add_rcu(syscall_name_table, &kernel_hook->name_hlist, name_hash);
    }
    
    spin_unlock(&syscall_hook_lock);
    atomic_inc(&global_syscall_hook_count);
    if (kernel_hook->hook.on_enter) {
        atomic_inc(&global_syscall_enter_hook_count);
    }
    if (kernel_hook->hook.on_return) {
        atomic_inc(&global_syscall_return_hook_count);
    }
    
    // Return the hook's memory address in the size field
    mem_region->header.size = (unsigned long)kernel_hook;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}
// RCU callback: free a hook and its filter patterns once no reader can see it.
// The patterns are read under rcu_read_lock() by the matchers
// (syscalls_hc.c, check_str_*), so they must outlive the grace period too.
static void free_syscall_hook_rcu(struct rcu_head *head)
{
    struct kernel_syscall_hook *hook_ptr =
        container_of(head, struct kernel_syscall_hook, rcu);
    int i;

    for (i = 0; i < IGLOO_SYSCALL_MAXARGS; i++)
        kfree(hook_ptr->hook.arg_filters[i].pattern);
    kfree(hook_ptr->hook.retval_filter.pattern);
    kfree(hook_ptr);
}

// Worker function for deferred unregistration
static void unregister_syscall_deferred(struct work_struct *work)
{
    struct kernel_syscall_hook *hook_ptr = container_of(work, struct kernel_syscall_hook, unregister_work);
    // 1. Immediately disable the hook (redundant but safe)
    hook_ptr->hook.enabled = false;

    // 2. Remove from hash tables under lock
    spin_lock(&syscall_hook_lock);

    // Always remove from the main pointer table
    hash_del_rcu(&hook_ptr->hlist);

    // Remove from name_hlist if it was added
    if (hook_ptr->hook.on_all || hook_ptr->hook.name[0] != '\0') {
        hlist_del_rcu(&hook_ptr->name_hlist);
    }

    spin_unlock(&syscall_hook_lock);

    // 3. Decrement global count
    atomic_dec(&global_syscall_hook_count);
    if (hook_ptr->hook.on_enter) {
        atomic_dec(&global_syscall_enter_hook_count);
    }
    if (hook_ptr->hook.on_return) {
        atomic_dec(&global_syscall_return_hook_count);
    }
    if (syscall_hook_has_str_filter(&hook_ptr->hook)) {
        atomic_dec(&global_syscall_str_filter_hook_count);
    }

    // 4. Free the hook and its filter patterns after the grace period. A
    // syscall already inside the RCU walk may still be matching against the
    // patterns, so they cannot be freed here.
    call_rcu(&hook_ptr->rcu, free_syscall_hook_rcu);

    // printk(KERN_INFO "IGLOO: Unregistered syscall hook %p (deferred)\n", hook_ptr);
}

void handle_op_unregister_syscall_hook(portal_region *mem_region)
{
    struct kernel_syscall_hook *kernel_hook;
    
    // Retrieve the hook pointer from the portal data buffer
    kernel_hook = (struct kernel_syscall_hook *)(unsigned long)mem_region->header.addr;

    if (!kernel_hook) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    // Initialize and schedule the work
    INIT_WORK(&kernel_hook->unregister_work, unregister_syscall_deferred);
    schedule_work(&kernel_hook->unregister_work);

    // Return success immediately
    mem_region->header.op = HYPER_RESP_READ_OK;
}

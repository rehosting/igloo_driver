int igloo_portal(unsigned long num, unsigned long arg1,
			unsigned long arg2);
/* For callers that must not sleep (kprobe, kretprobe, ftrace, fprobe handlers) */
int igloo_portal_atomic(unsigned long num, unsigned long arg1,
			unsigned long arg2);
/* True when the caller can't sleep and must use igloo_portal_atomic(). */
bool igloo_portal_context_atomic(void);
/* igloo_portal()/igloo_portal_atomic() that also reports whether a user-memory
 * write the call ended with (HYPER_OP_WRITE_LAST) faulted. */
int igloo_portal_fault(unsigned long num, unsigned long arg1,
			unsigned long arg2, bool atomic, bool *user_write_fault);
int igloo_portal_init(void);
void igloo_portal_netdev_init(void);
void igloo_portal_netdev_exit(void);
int igloo_procfs_compat_init(void);
void check_portal_interrupt(void);

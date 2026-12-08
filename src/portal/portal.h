int igloo_portal(unsigned long num, unsigned long arg1,
			unsigned long arg2);
/* For callers that must not sleep (kprobe, kretprobe, ftrace, fprobe handlers) */
int igloo_portal_atomic(unsigned long num, unsigned long arg1,
			unsigned long arg2);
int igloo_portal_init(void);
void igloo_portal_netdev_init(void);
void igloo_portal_netdev_exit(void);
int igloo_procfs_compat_init(void);
void check_portal_interrupt(void);

int igloo_portal(unsigned long num, unsigned long arg1,
			unsigned long arg2);
int igloo_portal_fault(unsigned long num, unsigned long arg1,
			unsigned long arg2, bool *user_write_fault);
int igloo_portal_init(void);
void igloo_portal_netdev_init(void);
void igloo_portal_netdev_exit(void);
int igloo_procfs_compat_init(void);
void check_portal_interrupt(void);

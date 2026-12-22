#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include "igloo_hypercall.h"
#include "igloo.h"
#include <linux/binfmts.h>
#include <trace/syscall.h>
#include <linux/utsname.h>
#include "igloo_hypercall_consts.h"

void igloo_hc_newuname(struct new_utsname *name);

/*
 * Apply the host's override: comma-separated fields in struct new_utsname
 * order, where "none" keeps the kernel's value. The host ends the string with a
 * comma too, so there is one more (empty) token than there are fields.
 */
static void make_igloo_utsname(char *buf, struct new_utsname *name)
{
	char *const fields[] = {
		name->sysname, name->nodename, name->release,
		name->version, name->machine, name->domainname,
	};
	char *token;
	int i;

	for (i = 0; i < ARRAY_SIZE(fields) && (token = strsep(&buf, ",")) != NULL; i++) {
		if (strcmp(token, "none") == 0)
			continue;
		/* All of *name goes to user space: leave nothing after the NUL. */
		memset(fields[i], 0, __NEW_UTS_LEN + 1);
		memcpy(fields[i], token, strnlen(token, __NEW_UTS_LEN));
	}
}

/**
 * Called from newuname in kernel/sys.c
 */
void igloo_hc_newuname(struct new_utsname *name){
	int i, rv, idx, x;
	char buf[395];
    for (i = 0; i < 10; i++) {
	    rv = igloo_hypercall2(IGLOO_HYP_UNAME, (unsigned long)&buf, 0);
	    if (rv != 0xDEADBEEF)
		    break;
        
        // probably unnecessary
	    x = 0;
	    for (idx = 0; idx < sizeof(buf); idx++) {
		    x += (int)buf[idx];
	    }
    }
	if (rv == 1) {
		buf[sizeof(buf) - 1] = '\0';
		make_igloo_utsname(buf, name);
	}
	if (rv == 0xDEADBEEF)
		printk_once(KERN_INFO "Failed to create custom igloo utsname string");
}

int uname_hc_init(void);
int uname_hc_init(void)
{
	void (**newuname_mod_ptr)(struct new_utsname *);
    // printk(KERN_EMERG "IGLOO: Initializing uname hypercalls\n");
    newuname_mod_ptr = (void (**)(struct new_utsname *))kallsyms_lookup_name("igloo_hc_newuname_module");
    if (newuname_mod_ptr) {
        *newuname_mod_ptr = igloo_hc_newuname;
        // printk(KERN_INFO "IGLOO: Set igloo_hc_newuname_module via kallsyms\n");
    } else {
        printk(KERN_ERR "IGLOO: Failed to find igloo_hc_newuname_module symbol via kallsyms\n");
    }
    return 0;
}
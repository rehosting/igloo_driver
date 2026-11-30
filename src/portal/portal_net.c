#include "portal_internal.h"
#include <linux/if.h>
#include <linux/string.h>
#include <linux/version.h>
#include "../netdevs/igloonet.h"

#include <linux/ctype.h>
#include <linux/rtnetlink.h>

/* A kernel-lift build (KL_HAVE_NETDEVS) may not have the kernel's
 * net_device.pcpu_refcnt offset, and dev_put()/dev_hold() are inline: look
 * devices up under rtnl_lock with __dev_get_by_name (no reference taken;
 * the device cannot go away while rtnl is held). */
#ifdef KL_HAVE_NETDEVS
#define NETDEV_GET(name)	({ rtnl_lock(); __dev_get_by_name(&init_net, name); })
#define NETDEV_PUT(ndev)	rtnl_unlock()
#define NETDEV_LOCKED		1
#else
#define NETDEV_GET(name)	dev_get_by_name(&init_net, name)
#define NETDEV_PUT(ndev)	dev_put(ndev)
#define NETDEV_LOCKED		0
#endif

static void trim_name(char *s)
{
    char *p = s;
    int l = strlen(p);
    while (l > 0 && isspace(p[l - 1])) p[--l] = 0;
    while (*p && isspace(*p)) p++, l--;
    memmove(s, p, l + 1);
}

void handle_op_register_netdev(portal_region *mem_region)
{
    struct net_device *ndev;
    char *devname = (char *)PORTAL_DATA(mem_region);
    char safe_name[IFNAMSIZ];
    
    // Read the boolean flag sent from the Python side
    bool allow_delete = (bool)mem_region->header.size;

    // Truncate to maximum allowed kernel netdev name length (15 chars)
    strncpy(safe_name, devname, IFNAMSIZ - 1);
    safe_name[IFNAMSIZ - 1] = '\0';
    
    trim_name(safe_name);

    if (!dev_valid_name(safe_name)) {
        printk(KERN_EMERG "igloo: invalid netdev name '%s'\n", safe_name);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        mem_region->header.size = 0;
        return;
    }

    // Pass the flag down to igloonet_init_one
    ndev = igloonet_init_one(safe_name, allow_delete);
    
    if (ndev) {
        mem_region->header.op = HYPER_RESP_READ_NUM;
        mem_region->header.size = (uintptr_t)ndev;
    } else {
        printk(KERN_EMERG "igloo: failed to register netdev '%s'\n", safe_name);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        mem_region->header.size = (uintptr_t)ndev;
    }
}

void handle_op_lookup_netdev(portal_region *mem_region)
{
    char *devname = (char *)PORTAL_DATA(mem_region);
    struct net_device *ndev = NETDEV_GET(devname);

    // printk(KERN_EMERG "igloo: lookup_netdev request for '%s'\n", devname);

    if (ndev) {
        // printk(KERN_EMERG "igloo: found netdev '%s' at %p\n", devname, ndev);
        mem_region->header.op = HYPER_RESP_READ_NUM;
        mem_region->header.size = (uintptr_t)ndev;
    }
    NETDEV_PUT(ndev);
    if (!ndev) {
        printk(KERN_EMERG "igloo: netdev '%s' not found\n", devname);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        mem_region->header.size = 0;
    }
}

void handle_op_set_netdev_state(portal_region *mem_region)
{
    char *devname = (char *)PORTAL_DATA(mem_region);
    struct net_device *ndev;
    int ret = 0;
    unsigned long requested_state = mem_region->header.size;

    // printk(KERN_EMERG "igloo: set_netdev_state request for '%s' state=%lu\n", devname, requested_state);

    ndev = NETDEV_GET(devname);
    if (!ndev) {
        NETDEV_PUT(ndev);
        printk(KERN_EMERG "igloo: netdev '%s' not found\n", devname);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        mem_region->header.size = 0;
        return;
    }

    if (!NETDEV_LOCKED)
        rtnl_lock();
    if (requested_state) {
        if (!(ndev->flags & IFF_UP)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,12,0)
            ret = dev_change_flags(ndev, ndev->flags | IFF_UP, NULL);
#else
            ret = dev_change_flags(ndev, ndev->flags | IFF_UP);
#endif
        }
    } else {
        if (ndev->flags & IFF_UP) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,12,0)
            ret = dev_change_flags(ndev, ndev->flags & ~IFF_UP, NULL);
#else
            ret = dev_change_flags(ndev, ndev->flags & ~IFF_UP);
#endif
        }
    }
    if (!NETDEV_LOCKED)
        rtnl_unlock();

    if (ret == 0) {
        // printk(KERN_EMERG "igloo: netdev '%s' state set to %lu\n", devname, requested_state);
        mem_region->header.op = HYPER_RESP_READ_NUM;
        mem_region->header.size = requested_state;
    } else {
        printk(KERN_EMERG "igloo: failed to set netdev '%s' state to %lu\n", devname, requested_state);
        mem_region->header.op = HYPER_RESP_READ_NUM;
        mem_region->header.size = ret;
    }
    NETDEV_PUT(ndev);
}

void handle_op_get_netdev_state(portal_region *mem_region)
{
    char *devname = (char *)PORTAL_DATA(mem_region);
    struct net_device *ndev;
    unsigned int state = 0;

    // printk(KERN_EMERG "igloo: get_netdev_state request for '%s'\n", devname);

    ndev = NETDEV_GET(devname);
    if (!ndev) {
        NETDEV_PUT(ndev);
        printk(KERN_EMERG "igloo: netdev '%s' not found\n", devname);
        mem_region->header.op = HYPER_RESP_READ_FAIL;
        mem_region->header.size = 0;
        return;
    }

    state = !!(ndev->flags & IFF_UP);
    // printk(KERN_EMERG "igloo: netdev '%s' state is %u\n", devname, state);

    mem_region->header.op = HYPER_RESP_READ_NUM;
    mem_region->header.size = state;
    NETDEV_PUT(ndev);
}
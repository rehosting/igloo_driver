#ifndef IGLOO_DEVTMPFS_H
#define IGLOO_DEVTMPFS_H

#include <linux/types.h>

/*
 * @name is relative to /dev and may contain slashes. Both calls look at
 * devtmpfs itself, whatever the calling process has mounted on /dev, and can
 * sleep. Both return 0 or a negative errno.
 */

/*
 * Can device @devt be given the node @name? Yes if the name is free, if its
 * node already is @devt (pass 0 when the number is not known yet), or if it is
 * another device node and @replace is set. Otherwise -EEXIST.
 */
int igloo_devnode_check(const char *name, umode_t type, dev_t devt, bool replace);

/*
 * Make sure the node @name is character device @devt after device_create(),
 * which doesn't report that it couldn't make the node. Another device's node
 * is unlinked and replaced if @replace is set.
 */
int igloo_devnode_claim(const char *name, umode_t mode, dev_t devt, bool replace);

#endif

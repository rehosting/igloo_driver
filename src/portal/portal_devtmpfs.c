/*
 * The node behind a modeled /dev device.
 *
 * device_create() asks devtmpfs for a node and ignores the answer. When the
 * name is taken (/dev/mem, /dev/net/tun, or a node the firmware made), devtmpfs
 * returns -EEXIST, device_add() drops it, and the path keeps leading to the
 * device that was there first.
 */
#include "portal_internal.h"
#include "portal_devtmpfs.h"
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/workqueue.h>

/* In fs/internal.h on 4.10, although it is exported there too */
extern int vfs_path_lookup(struct dentry *, struct vfsmount *, const char *,
                           unsigned int, struct path *);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#define IGLOO_IDMAP &nop_mnt_idmap,
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#define IGLOO_IDMAP &init_user_ns,
#else
#define IGLOO_IDMAP
#endif

struct devnode_work {
    struct work_struct work;
    const char *name;
    umode_t mode;   /* type and permissions */
    dev_t devt;
    bool replace;
    bool claim;
    int ret;
};

/*
 * A private mount of devtmpfs, kept for good. There is one devtmpfs instance,
 * so this is the one the kernel makes its nodes in. Only used from the work
 * function, which devnode_lock serializes.
 */
static DEFINE_MUTEX(devnode_lock);
static struct vfsmount *devtmpfs_mnt;

static struct vfsmount *devtmpfs_get(void)
{
    struct file_system_type *type;
    struct vfsmount *mnt;

    if (devtmpfs_mnt)
        return devtmpfs_mnt;
    type = get_fs_type("devtmpfs");
    if (!type)
        return ERR_PTR(-ENODEV);
    mnt = kern_mount(type);
    if (!IS_ERR(mnt))
        devtmpfs_mnt = mnt;
    return mnt;
}

static bool is_node(struct dentry *dentry, umode_t mode, dev_t devt)
{
    struct inode *inode = d_inode(dentry);

    return (inode->i_mode & S_IFMT) == (mode & S_IFMT) && inode->i_rdev == devt;
}

static int make_node(struct inode *dir, struct dentry *dentry, umode_t mode, dev_t devt)
{
    struct iattr attr = { .ia_valid = ATTR_MODE, .ia_mode = mode };
    int ret = vfs_mknod(IGLOO_IDMAP dir, dentry, mode, devt);

    if (ret)
        return ret;
    /* mknod can apply the worker's umask */
    inode_lock(d_inode(dentry));
    ret = notify_change(IGLOO_IDMAP dentry, &attr, NULL);
    inode_unlock(d_inode(dentry));
    return ret;
}

/* Called with the parent directory locked */
static int devnode_do_locked(struct devnode_work *w, struct dentry *parent, const char *base)
{
    struct inode *dir = d_inode(parent);
    struct dentry *dentry = lookup_one_len(base, parent, strlen(base));
    struct inode *old;
    dev_t old_devt;
    int ret = 0;

    if (IS_ERR(dentry))
        return PTR_ERR(dentry);

    if (d_really_is_positive(dentry)) {
        if (is_node(dentry, w->mode, w->devt))
            goto out;
        old = d_inode(dentry);
        /* Never a directory, symlink, socket or regular file */
        if (!w->replace || !(S_ISCHR(old->i_mode) || S_ISBLK(old->i_mode))) {
            ret = -EEXIST;
            goto out;
        }
        if (!w->claim)
            goto out;

        old_devt = old->i_rdev;
        ret = vfs_unlink(IGLOO_IDMAP dir, dentry, NULL);
        if (ret)
            goto out;
        printk(KERN_INFO "portal_devfs: /dev/%s: the model replaces device %u:%u\n",
               w->name, MAJOR(old_devt), MINOR(old_devt));
        /* The unlinked dentry can still be in use; get a new one */
        dput(dentry);
        dentry = lookup_one_len(base, parent, strlen(base));
        if (IS_ERR(dentry))
            return PTR_ERR(dentry);
    }

    if (w->claim)
        ret = make_node(dir, dentry, w->mode, w->devt);
out:
    dput(dentry);
    return ret;
}

static int devnode_do(struct devnode_work *w)
{
    struct vfsmount *mnt = devtmpfs_get();
    const char *base = strrchr(w->name, '/');
    struct path parent;
    char *dir;
    int ret;

    if (IS_ERR(mnt)) {
        /* No devtmpfs to look at: leave the node to the kernel, as before */
        printk(KERN_WARNING "portal_devfs: can't check /dev/%s: no devtmpfs (%ld)\n",
               w->name, PTR_ERR(mnt));
        return 0;
    }

    if (base) {
        dir = kstrndup(w->name, base - w->name, GFP_KERNEL);
        if (!dir)
            return -ENOMEM;
        ret = vfs_path_lookup(mnt->mnt_root, mnt, dir,
                              LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &parent);
        kfree(dir);
        if (ret == -ENOENT && !w->claim)
            return 0;   /* devtmpfs will make the directory */
        if (ret)
            return ret;
        base++;
    } else {
        parent.mnt = mnt;
        parent.dentry = mnt->mnt_root;
        path_get(&parent);
        base = w->name;
    }

    ret = mnt_want_write(parent.mnt);
    if (!ret) {
        inode_lock_nested(d_inode(parent.dentry), I_MUTEX_PARENT);
        ret = devnode_do_locked(w, parent.dentry, base);
        inode_unlock(d_inode(parent.dentry));
        mnt_drop_write(parent.mnt);
    }
    path_put(&parent);
    return ret;
}

static void devnode_work_fn(struct work_struct *work)
{
    struct devnode_work *w = container_of(work, struct devnode_work, work);

    w->ret = devnode_do(w);
}

/*
 * Portal ops run in whatever guest process hit the portal. Do the work in a
 * kworker, so that process's user, device cgroup and mount namespace don't
 * decide whether it is allowed.
 */
static int devnode_run(struct devnode_work *w)
{
    mutex_lock(&devnode_lock);
    INIT_WORK_ONSTACK(&w->work, devnode_work_fn);
    queue_work(system_unbound_wq, &w->work);
    flush_work(&w->work);
    destroy_work_on_stack(&w->work);
    mutex_unlock(&devnode_lock);
    return w->ret;
}

int igloo_devnode_check(const char *name, umode_t type, dev_t devt, bool replace)
{
    struct devnode_work w = {
        .name = name, .mode = type, .devt = devt, .replace = replace,
    };

    return devnode_run(&w);
}

int igloo_devnode_claim(const char *name, umode_t mode, dev_t devt, bool replace)
{
    struct devnode_work w = {
        .name = name, .mode = S_IFCHR | (mode & S_IALLUGO), .devt = devt,
        .replace = replace, .claim = true,
    };

    return devnode_run(&w);
}

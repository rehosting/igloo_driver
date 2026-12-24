#include "portal_internal.h"
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/kernfs.h> /* Explicitly include for kernfs_node definition */
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/device.h>
#include <linux/platform_device.h>
#include <linux/rtnetlink.h>

/*
 * Portal sysfs: host-modelled files and dirs in /sys.
 *
 * The host walks a path one component at a time
 * (HYPER_OP_SYSFS_CREATE_OR_LOOKUP_DIR, then HYPER_OP_SYSFS_CREATE_FILE for
 * the leaf) and gets back an id per component. Most components already exist
 * and belong to the kernel (/sys/class, /sys/devices/..., a netdev); the portal
 * "borrows" those and only creates what is missing. Every lookup goes through
 * portal_sysfs_resolve_child(), which knows the four shapes a kernel dir can
 * take:
 *
 *   - namespaced dirs (/sys/class/net, the .../net glue dirs, ieee80211, and
 *     on 6.x /sys/fs/nfs and /sys/kernel/sunrpc/...): children are tagged with
 *     a network namespace, so the lookup must pass init_net's tag. Creating a
 *     child there is refused: it would be a fake netdev/wiphy that makes the
 *     real one fail to register later (EEXIST on its class link). The host is
 *     told -EAGAIN and retries when a netdev appears.
 *   - KERNFS_LINK entries (/sys/class/<cls>/<dev>, /sys/bus/<bus>/devices/<dev>,
 *     /sys/class/net/<if>): followed one level to the device dir.
 *   - attribute-group dirs (statistics/, power/, queues/...): kn->priv is the
 *     OWNING kobject, so files go in with sysfs_add_file_to_group().
 *   - files used as a dir: -ENOTDIR.
 *
 * A netdev's dir is visible before the kernel has filled it: register_netdevice()
 * adds the kobject, then its attributes and groups (address, statistics/,
 * bonding/), then queues/, and a bridge adds bridge/ from the NETDEV_REGISTER
 * notifier. A portal entry that takes one of those names first makes the
 * kernel's own creation fail with -EEXIST. All of that, and the removal, runs
 * under rtnl, so the portal takes rtnl to look up or add anything below a
 * netdev: it sees the dir complete or gone, never in between.
 *
 * Refusals reach the host as -errno (portal_reply_errno(); the values are in
 * portal_abi.h). Every failure the host can act on has its own errno, so
 * "refused by design" is logged as a warning rather than an error.
 *
 * Based on igloo_driver #94 (portal-owned ktype with a .namespace op) and #110
 * by be32826 (link-follow borrow, (parent_id, name) dedup, file-vs-dir check).
 */

/* -------------------------------------------------------------------------
 * Kernel internals we need that are not exported.
 * -------------------------------------------------------------------------
 */
typedef struct kernfs_node *(*kernfs_find_and_get_ns_t)(struct kernfs_node *parent, const char *name, const void *ns);
typedef void (*kernfs_put_t)(struct kernfs_node *kn);
typedef void (*kernfs_remove_t)(struct kernfs_node *kn);
typedef struct kernfs_node *(*kernfs_get_active_t)(struct kernfs_node *kn);
typedef void (*kernfs_put_active_t)(struct kernfs_node *kn);

/*
 * fs/sysfs/sysfs.h: sysfs_add_file_mode_ns(), the function behind
 * sysfs_create_file() and sysfs_add_file_to_group(), but taking the parent
 * kernfs node instead of re-reading kobj->sd (see portal_sysfs_add_file()).
 * Its signature changed over time; only the two forms checked against the
 * shipped kernels are used, and anything else falls back to the public API.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
#define PORTAL_HAVE_ADD_FILE_MODE_NS 1
typedef int (*sysfs_add_file_mode_ns_t)(struct kernfs_node *parent,
                                        const struct attribute *attr, umode_t amode,
                                        kuid_t uid, kgid_t gid, const void *ns);
#elif LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0)
#define PORTAL_HAVE_ADD_FILE_MODE_NS 1
typedef int (*sysfs_add_file_mode_ns_t)(struct kernfs_node *parent,
                                        const struct attribute *attr, bool is_bin,
                                        umode_t amode, const void *ns);
#endif

static struct kernfs_node **internal_sysfs_root_kn;
static kernfs_find_and_get_ns_t internal_kernfs_find_and_get_ns;
static kernfs_put_t internal_kernfs_put;
static kernfs_remove_t internal_kernfs_remove;
static kernfs_get_active_t internal_kernfs_get_active;
static kernfs_put_active_t internal_kernfs_put_active;
#ifdef PORTAL_HAVE_ADD_FILE_MODE_NS
static sysfs_add_file_mode_ns_t internal_sysfs_add_file_mode_ns;
#endif

/* sysfs_ops whose show/store call attr->show(obj, attr, buf) with a 3-arg,
 * kobj_attribute-compatible layout; resolved once. */
static const struct sysfs_ops *portal_dev_sysfs_ops;
static const struct sysfs_ops *portal_class_sysfs_ops;
static const struct sysfs_ops *portal_module_sysfs_ops;

static bool portal_sysfs_have_add_file(void);

static int resolve_sysfs_symbols(void)
{
    if (internal_kernfs_remove)
        return 0;

    /* sysfs_root_kn is a plain (non-static) global in fs/sysfs/mount.c in
     * every supported kernel; using it avoids guessing struct kernfs_root's
     * layout, which changed in 5.x. */
    internal_sysfs_root_kn = (struct kernfs_node **)kallsyms_lookup_name("sysfs_root_kn");
    internal_kernfs_find_and_get_ns = (kernfs_find_and_get_ns_t)kallsyms_lookup_name("kernfs_find_and_get_ns");
    internal_kernfs_put = (kernfs_put_t)kallsyms_lookup_name("kernfs_put");
    /* Global (non-static) in fs/kernfs/dir.c on every supported kernel. */
    internal_kernfs_get_active = (kernfs_get_active_t)kallsyms_lookup_name("kernfs_get_active");
    internal_kernfs_put_active = (kernfs_put_active_t)kallsyms_lookup_name("kernfs_put_active");

    if (!internal_sysfs_root_kn || !internal_kernfs_find_and_get_ns ||
        !internal_kernfs_put || !internal_kernfs_get_active ||
        !internal_kernfs_put_active) {
        pr_err("portal_sysfs: failed to resolve kernfs symbols\n");
        return -ENOENT;
    }

    /* dev_sysfs_ops / class_sysfs_ops are static; KALLSYMS_ALL is on in every
     * igloo config. platform_bus (exported) is a struct device, so its ktype
     * gives dev_sysfs_ops even without KALLSYMS_ALL. */
    portal_dev_sysfs_ops = (const struct sysfs_ops *)kallsyms_lookup_name("dev_sysfs_ops");
    if (!portal_dev_sysfs_ops && get_ktype(&platform_bus.kobj))
        portal_dev_sysfs_ops = get_ktype(&platform_bus.kobj)->sysfs_ops;
    portal_class_sysfs_ops = (const struct sysfs_ops *)kallsyms_lookup_name("class_sysfs_ops");
    /* Static in kernel/params.c; without it, files under /sys/module/<m>/ are
     * refused (fails closed). */
    portal_module_sysfs_ops = (const struct sysfs_ops *)kallsyms_lookup_name("module_sysfs_ops");
    if (!portal_dev_sysfs_ops || !portal_class_sysfs_ops || !portal_module_sysfs_ops)
        pr_info("portal_sysfs: device/class/module sysfs_ops not resolved "
                "(dev=%p class=%p module=%p); files under those kobjects will be refused\n",
                portal_dev_sysfs_ops, portal_class_sysfs_ops, portal_module_sysfs_ops);

#ifdef PORTAL_HAVE_ADD_FILE_MODE_NS
    internal_sysfs_add_file_mode_ns =
        (sysfs_add_file_mode_ns_t)kallsyms_lookup_name("sysfs_add_file_mode_ns");
#endif
    if (!portal_sysfs_have_add_file())
        pr_info("portal_sysfs: sysfs_add_file_mode_ns not available; files are added "
                "through sysfs_create_file(), which races with the kernel removing "
                "the parent kobject\n");

    /* Last, so the early return above means "all resolved". */
    internal_kernfs_remove = (kernfs_remove_t)kallsyms_lookup_name("kernfs_remove");
    if (!internal_kernfs_remove) {
        pr_err("portal_sysfs: failed to resolve kernfs_remove\n");
        return -ENOENT;
    }
    return 0;
}

static struct kernfs_node *portal_sysfs_root(void)
{
    return internal_sysfs_root_kn ? *internal_sysfs_root_kn : NULL;
}

/* -------------------------------------------------------------------------
 * Data Structures
 * -------------------------------------------------------------------------
 */

// Function pointers passed from Hypervisor/Host
struct igloo_sysfs_ops {
    ssize_t (*show)(struct kobject *kobj, struct kobj_attribute *attr, char *buf);
    ssize_t (*store)(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count);
};

// Mirrors the request structure from the host (read by Penguin via DWARF;
// keep the layout).
struct portal_sysfs_create_req {
    char path[PROCFS_MAX_PATH];
    struct igloo_sysfs_ops ops; // Ops passed from hypervisor
    uint64_t mmap_phys_addr;
    int parent_id;
    int replace;
    umode_t mode;
    int host_abi;   /* PORTAL_PSEUDOFILE_ABI from hosts that decode errnos; 0 from older ones */
};

/*
 * A tracked directory component.
 *
 * Refcounts: every entry holds ONE kernfs reference on ->kn, taken when the
 * entry is created and never dropped (there is no removal op; entries live as
 * long as the kernel). A portal-created dir also keeps its kobject's initial
 * reference in ->created.
 *
 * A borrowed kernel kobject is NOT referenced between ops. A kernfs node ref
 * doesn't keep the kobject alive or delay its release, so the portal never
 * holds up its owner: rmmod waits for the module kobject's last put
 * (mod_kobject_put()), CPU offline for the cpufreq policy's
 * (cpufreq_policy_put_kobj()), and a pin would make either hang forever. Each
 * op that needs the kobject takes a short reference through the node
 * (portal_kn_kobj_get()) and drops it before returning.
 *
 * ->kn is the dir node itself (the kobject's own dir, or the group dir). It is
 * what every later op works on, so nothing re-reads kobj->sd, which the kernel
 * clears and puts when it removes the object. A removed node can no longer be
 * made active (kernfs_get_active() fails), which is how an entry is detected
 * as stale and refused with -ENOENT. Lookups that hit an existing entry (dedup
 * by (parent_id, name)) never take another ref.
 */
struct portal_sysfs_dir {
    int id;
    int parent_id;
    struct kobject *created; /* portal-created: our kobject (initial ref); else NULL */
    struct kernfs_node *kn;  /* the dir node (one kernfs ref held) */
    char *group;             /* non-NULL: attribute-group dir of the node's kobject */
    bool netdev;             /* a netdev's dir or below one: add entries under rtnl */
    char *name;             /* requested component name, for dedup */
    struct list_head list;
};

struct portal_sysfs_entry {
    int id;
    struct kobj_attribute kattr; // Embedded standard attribute
    char *name;
    struct list_head list;
};

/* One mutex serialises every portal sysfs op: lookups, the dedup check and
 * the create must be atomic with respect to each other. Ops run in process
 * context (portal hypercalls), so sleeping is fine.
 *
 * Lock order: portal_sysfs_lock, then rtnl, then the kernfs locks (the kernel
 * takes those under rtnl too). The host sends these ops only in portal windows,
 * whose callers hold no locks (see check_portal_interrupt()), so nothing waits
 * for portal_sysfs_lock with rtnl held. */
static DEFINE_MUTEX(portal_sysfs_lock);
static LIST_HEAD(sysfs_entry_list);
static atomic_t sysfs_entry_id = ATOMIC_INIT(1);
static LIST_HEAD(sysfs_dir_list);
static atomic_t sysfs_dir_id = ATOMIC_INIT(1);

/* -------------------------------------------------------------------------
 * Helpers
 * -------------------------------------------------------------------------
 */

static struct portal_sysfs_dir *find_sysfs_dir_by_id(int id)
{
    struct portal_sysfs_dir *dir;

    list_for_each_entry(dir, &sysfs_dir_list, list) {
        if (dir->id == id)
            return dir;
    }
    return NULL;
}

static struct portal_sysfs_entry *portal_sysfs_entry_by_attr(const void *attr)
{
    struct portal_sysfs_entry *pe;

    list_for_each_entry(pe, &sysfs_entry_list, list) {
        if (&pe->kattr.attr == attr)
            return pe;
    }
    return NULL;
}

static bool portal_sysfs_name_ok(const char *name)
{
    return name[0] && !strchr(name, '/') &&
           strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

/* The kernel removed (or is removing) this dir: it can't be made active. */
static bool portal_kn_live(struct kernfs_node *kn)
{
    if (!kn || !internal_kernfs_get_active(kn))
        return false;
    internal_kernfs_put_active(kn);
    return true;
}

static bool portal_dir_stale(struct portal_sysfs_dir *dir)
{
    return !portal_kn_live(dir->kn);
}

/*
 * Reference the kobject behind a sysfs dir node found by lookup (kn->priv: the
 * kobject of its own dir, or the owner of a group dir).
 *
 * A kernfs node reference keeps the node, not the kobject. The active
 * reference does: a kobject in sysfs is freed only after kobject_del() ->
 * kernfs_remove() has drained its dir's active references, so while we hold
 * one, ->priv is valid memory. Its refcount may already be zero, though (its
 * last put is blocked in that drain, waiting for us), so the kobject is taken
 * with kref_get_unless_zero(), never kobject_get(), which would resurrect it
 * and leave us a pointer to freed memory once the release runs. 4.10 has no
 * kobject_get_unless_zero() export, but kref_get_unless_zero() is a header
 * inline everywhere.
 *
 * The active reference is dropped before returning, so the portal never holds
 * one across kernfs_mutex / kernfs_rwsem or an allocation.
 */
static struct kobject *portal_kn_kobj_get(struct kernfs_node *kn, bool *gone)
{
    struct kobject *kobj = NULL;

    *gone = false;
    if (!internal_kernfs_get_active(kn)) {
        *gone = true;
        return NULL;
    }
    if (kernfs_type(kn) == KERNFS_DIR && kn->priv) {
        kobj = (struct kobject *)kn->priv;
        if (!kref_get_unless_zero(&kobj->kref)) {
            kobj = NULL;
            *gone = true;
        }
    }
    internal_kernfs_put_active(kn);
    return kobj;
}


/*
 * The namespace tag children of @parent carry, from the parent's own ktype.
 * Uses ops->initial_ns() (init_net for KOBJ_NS_TYPE_NET), not the calling
 * task's namespace: the portal runs in whatever task made the hypercall, and
 * Penguin's netdevs live in init_net. init_net is never freed, so no
 * reference is needed. Returns false if @parent is namespaced but the ns ops
 * can't be found; *@type gets the ns type (KOBJ_NS_TYPE_NONE if none).
 */
static bool portal_child_ns(struct kobject *parent, const void **ns,
                            enum kobj_ns_type *type)
{
    const struct kobj_ns_type_operations *ops = NULL;

    *ns = NULL;
    *type = KOBJ_NS_TYPE_NONE;
    if (parent && get_ktype(parent) && get_ktype(parent)->child_ns_type)
        ops = get_ktype(parent)->child_ns_type(parent);
    if (!ops || ops->type == KOBJ_NS_TYPE_NONE || !ops->initial_ns)
        return false;
    *type = ops->type;
    *ns = ops->initial_ns();
    return true;
}

/*
 * Portal-created dirs get this ktype instead of dynamic_kobj_ktype (from #94).
 * dynamic_kobj_ktype has no .namespace op; kobject_add under a parent with
 * child_ns_type calls it unconditionally and jumps to NULL. The portal refuses
 * to create under namespaced parents, so this op should never run; it is here
 * so a missed refusal path degrades to "created in init_net" instead of an
 * Oops. .sysfs_ops stays kobj_sysfs_ops so kobj_attribute files dispatch.
 *
 * Not const: kobject_init_and_add() takes a non-const kobj_type before 6.3
 * (passing a pointer to non-const to a const parameter is fine on 6.x).
 */
static void portal_dir_release(struct kobject *kobj)
{
    kfree(kobj);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
static const void *portal_dir_namespace(const struct kobject *kobj)
#else
static const void *portal_dir_namespace(struct kobject *kobj)
#endif
{
    const void *ns;
    enum kobj_ns_type type;

    portal_child_ns(kobj->parent, &ns, &type);
    return ns;
}

static struct kobj_type portal_dir_ktype = {
    .release   = portal_dir_release,
    .sysfs_ops = &kobj_sysfs_ops,
    .namespace = portal_dir_namespace,
};

static int portal_create_dir_kobj(const char *name, struct kobject *parent,
                                  struct kobject **out)
{
    struct kobject *kobj;
    int ret;

    kobj = kzalloc(sizeof(*kobj), GFP_KERNEL);
    if (!kobj)
        return -ENOMEM;

    ret = kobject_init_and_add(kobj, &portal_dir_ktype, parent, "%s", name);
    if (ret) {
        kobject_put(kobj); /* drops the last ref -> portal_dir_release() frees it */
        return ret;
    }
    *out = kobj;
    return 0;
}


/*
 * The kernfs dir node behind a tracked dir (the sysfs root for NULL), with a
 * reference the caller drops with internal_kernfs_put(). NULL if it is gone
 * (the kernel removed the borrowed kobject, or the group).
 *
 * This used to read dir->kobj->sd and then kernfs_get() it, while
 * sysfs_remove_dir() could clear and put ->sd in between. The entry now holds
 * its own reference on the node, taken when it was tracked.
 */
static struct kernfs_node *portal_dir_kn_get(struct portal_sysfs_dir *dir)
{
    struct kernfs_node *kn;

    if (!dir) {
        kn = portal_sysfs_root();
        if (kn)
            kernfs_get(kn);
        return kn;
    }
    if (portal_dir_stale(dir))
        return NULL;
    kernfs_get(dir->kn);
    return dir->kn;
}

/*
 * S7: files are kobj_attributes, and sysfs dispatches reads and writes through
 * the PARENT kobject's ktype->sysfs_ops. Only ops that end in a call with
 * the model's buf (and count) in the same argument slots as
 * kobj_attribute's show(kobj, attr, buf) / store(kobj, attr, buf, count), on
 * an attribute that starts with the same {attr, show, store} layout, are safe:
 *   - kobj_sysfs_ops (exported), dev_sysfs_ops (device_attribute) and
 *     class_sysfs_ops (class_attribute): same layout and slots;
 *   - module_sysfs_ops (module_attribute): module_attr_show() calls
 *     show(mattr, mk, buf) and store(mattr, mk, buf, count) (4.10
 *     kernel/params.c:939, 6.13 :905). The first two arguments are swapped
 *     and typed differently, but buf and count are where the model reads
 *     them, and module_attribute begins {attr, show, store}. Portal models
 *     only use buf/count, so this is what main did and it is kept (M1 first
 *     refused it).
 * Others call show(obj, buf) (bus, driver, block queue, cpufreq) or
 * container_of() into a bigger attribute (ext4 and friends); with those the
 * model's buf argument is a stale register and show() writes a page to it.
 * Refuse them.
 *
 * Alternative considered: give portal files their own kernfs_ops via
 * __kernfs_create_file(), so the parent's sysfs_ops never run. It would let
 * files live anywhere, but __kernfs_create_file's signature changed (uid/gid
 * in 4.15, others since), it isn't part of the sysfs API, and the kernel's own
 * sysfs_remove_file()/group code would then meet a file that isn't a sysfs
 * attribute. The allowlist keeps the portal on the sysfs API, covers every
 * dir firmware normally reads (/sys/kernel, /sys/class/..., /sys/devices/...,
 * /sys/module/...), and fails closed.
 */
static bool portal_sysfs_ops_compatible(struct kobject *kobj)
{
    const struct sysfs_ops *ops;

    if (!get_ktype(kobj))
        return false;
    ops = get_ktype(kobj)->sysfs_ops;
    if (!ops)
        return false;
    return ops == &kobj_sysfs_ops ||
           (portal_dev_sysfs_ops && ops == portal_dev_sysfs_ops) ||
           (portal_class_sysfs_ops && ops == portal_class_sysfs_ops) ||
           (portal_module_sysfs_ops && ops == portal_module_sysfs_ops);
}

/* The kobject of a loadable module (/sys/module/<m> after insmod). Built-in
 * modules' kobjects (made for their parameters) have mk->mod == NULL and are
 * never released. */
static bool portal_kobj_is_loadable_module(struct kobject *kobj)
{
    if (!portal_module_sysfs_ops || !get_ktype(kobj) ||
        get_ktype(kobj)->sysfs_ops != portal_module_sysfs_ops)
        return false;
    return container_of(kobj, struct module_kobject, kobj)->mod != NULL;
}

static bool portal_sysfs_have_add_file(void)
{
#ifdef PORTAL_HAVE_ADD_FILE_MODE_NS
    return internal_sysfs_add_file_mode_ns != NULL;
#else
    return false;
#endif
}

/*
 * Add @attr in @kn_dir, the dir node we already hold (the kobject's own dir
 * or one of its attribute-group dirs).
 *
 * sysfs_create_file() and sysfs_add_file_to_group() take the kobject and read
 * kobj->sd again. The kernel clears kobj->sd at the start of removing the
 * object (sysfs_remove_dir(), before kernfs_remove()), so if `ip link del`
 * runs between our checks and the create, 4.10 hits
 * BUG_ON(!kobj->sd) in sysfs_create_file_ns() and both kernels NULL-deref in
 * sysfs_add_file_to_group() (kernfs_find_and_get(NULL, group)). Adding to the
 * node we hold has no such window: if the dir is being removed,
 * kernfs_add_one() sees an inactive parent and returns -ENOENT, which the
 * host treats as "parent gone". The caller keeps a reference on @kobj, which
 * sysfs_add_file_mode_ns() reads through kn_dir->priv for its sysfs_ops.
 *
 * Ownership is root: portal files live in init_net objects, where
 * kobject_get_ownership() (not exported) gives root too.
 */
static int portal_sysfs_add_file(struct kernfs_node *kn_dir, struct kobject *kobj,
                                 const char *group, const struct attribute *attr)
{
#ifdef PORTAL_HAVE_ADD_FILE_MODE_NS
    if (internal_sysfs_add_file_mode_ns) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
        return internal_sysfs_add_file_mode_ns(kn_dir, attr, attr->mode,
                                               GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, NULL);
#else
        return internal_sysfs_add_file_mode_ns(kn_dir, attr, false, attr->mode, NULL);
#endif
    }
#endif
    if (group)
        return sysfs_add_file_to_group(kobj, attr, group);
    return sysfs_create_file(kobj, attr);
}

/* A struct net_device's kobject. Only struct device's ktype uses
 * dev_sysfs_ops, so the container_of() is safe. */
static bool portal_kobj_is_netdev(struct kobject *kobj)
{
    struct device *dev;

    if (!portal_dev_sysfs_ops || !get_ktype(kobj) ||
        get_ktype(kobj)->sysfs_ops != portal_dev_sysfs_ops)
        return false;
    dev = container_of(kobj, struct device, kobj);
    return dev->class && dev->class->name && strcmp(dev->class->name, "net") == 0;
}

static bool portal_kobj_is_ours(struct kobject *kobj)
{
    return get_ktype(kobj) == &portal_dir_ktype;
}

/*
 * May the portal add a (permanent) child dir under @kobj? kobject_add() makes
 * the child hold a reference on its parent, so the parent's release can never
 * run. That is harmless where release just frees (devices, classes, plain and
 * kset kobjects: the kobj/dev/class sysfs_ops, and built-in modules, which are
 * never released), but some owners block until the last put:
 * mod_kobject_put() on rmmod, cpufreq_policy_put_kobj() on CPU offline,
 * ext4/f2fs/btrfs/cpuidle on unmount or teardown. Apart from loadable
 * modules, those kobjects all have their own sysfs_ops, so the file allowlist
 * doubles as the dir rule. Files are fine anywhere on the allowlist: a file
 * holds no reference on its kobject.
 */
static bool portal_may_parent_dir(struct kobject *kobj)
{
    if (portal_kobj_is_ours(kobj))
        return true;
    return portal_sysfs_ops_compatible(kobj) && !portal_kobj_is_loadable_module(kobj);
}

/* Result of resolving one path component. */
struct portal_sysfs_lookup {
    struct kernfs_node *kn;    /* found: the dir node (link target), referenced */
    bool ours;                 /* found: a portal-created dir */
    bool group;                /* found: an attribute-group dir of ->kobj */
    bool netdev;               /* found: a netdev's dir, or a group in it */
    bool parent_ns;            /* parent kernfs dir is namespaced */
    enum kobj_ns_type ns_type; /* ... and its ns type */
};

/*
 * The one lookup every path takes (dir lookup, the create guard, file
 * replace). Returns:
 *   0            found a dir; res->kn holds a reference
 *   -ENOENT      no such child, or it is being removed (res->parent_ns/ns_type
 *                say what kind of parent)
 *   -ENOTDIR     the child is a file
 *   -EOPNOTSUPP  a dir without a kobject (kernfs mount point such as
 *                /sys/kernel/debug), a link to something other than a kobject
 *                dir, or a namespaced parent whose ns ops are unknown
 */
static int portal_sysfs_resolve_child(struct portal_sysfs_dir *pdir,
                                      const char *name,
                                      struct portal_sysfs_lookup *res)
{
    struct kernfs_node *kn_parent, *kn, *target;
    struct kobject *kobj;
    const void *ns = NULL;
    int ret;

    memset(res, 0, sizeof(*res));
    kn_parent = portal_dir_kn_get(pdir);
    if (!kn_parent)
        return -ENOENT;

    if (kernfs_ns_enabled(kn_parent)) {
        struct kobject *pkobj;
        bool gone, known;

        res->parent_ns = true;
        /* Only a kobject's own dir is ever namespaced (sysfs_enable_ns()),
         * never a group or the root, so the node's kobject is the right ktype. */
        if (!pdir || pdir->group) {
            ret = -EOPNOTSUPP;
            goto out_parent;
        }
        pkobj = portal_kn_kobj_get(kn_parent, &gone);
        if (!pkobj) {
            ret = gone ? -ENOENT : -EOPNOTSUPP;
            goto out_parent;
        }
        known = portal_child_ns(pkobj, &ns, &res->ns_type);
        kobject_put(pkobj);
        if (!known) {
            ret = -EOPNOTSUPP;
            goto out_parent;
        }
    }

    kn = internal_kernfs_find_and_get_ns(kn_parent, name, ns);
    if (!kn) {
        ret = -ENOENT;
        goto out_parent;
    }

    /* /sys/class/<cls>/<dev>, /sys/bus/<bus>/devices/<dev> and
     * /sys/class/net/<if> are symlinks to the device dir. Follow one level;
     * target_kn is pinned by the link node, which we hold. (#110) */
    target = kn;
    if (kernfs_type(kn) == KERNFS_LINK)
        target = kn->symlink.target_kn;

    if (!target) {
        ret = -EOPNOTSUPP;
    } else if (kernfs_type(target) == KERNFS_FILE) {
        ret = -ENOTDIR;
    } else if (kernfs_type(target) != KERNFS_DIR || !target->priv) {
        ret = -EOPNOTSUPP;
    } else if (!internal_kernfs_get_active(target)) {
        /* Being removed. The node ref we hold keeps target_kn and ->priv the
         * pointer, but not the kobject behind it: don't touch it. */
        ret = -ENOENT;
    } else {
        /* Active: the kobject can't be freed until we put this (see
         * portal_kn_kobj_get()). In sysfs a dir's priv is a kobject: its own
         * dir (kobj->sd == kn), or an attribute group's dir, whose priv is
         * the OWNING kobject. ->sd is NULL from the moment removal starts. */
        struct kernfs_node *sd;

        kobj = (struct kobject *)target->priv;
        sd = READ_ONCE(kobj->sd);
        ret = 0;
        if (!sd)
            ret = -ENOENT;
        else if (sd == target)
            res->group = false;
        else if (target == kn && target->parent == sd)
            res->group = true;
        else
            ret = -EOPNOTSUPP;
        if (!ret) {
            /* Only the node is kept: see struct portal_sysfs_dir. */
            res->ours = portal_kobj_is_ours(kobj);
            res->netdev = portal_kobj_is_netdev(kobj);
            kernfs_get(target);
            res->kn = target;
        }
        internal_kernfs_put_active(target);
    }
    internal_kernfs_put(kn);
out_parent:
    internal_kernfs_put(kn_parent);
    return ret;
}

/* Tracks @kn (and @created, if the portal made it; both references pass to
 * the entry) as dir @name. */
static int portal_sysfs_track_dir(int parent_id, const char *name,
                                  struct kobject *created, struct kernfs_node *kn,
                                  bool group, bool netdev, int *id)
{
    struct portal_sysfs_dir *dir;

    dir = kzalloc(sizeof(*dir), GFP_KERNEL);
    if (!dir)
        return -ENOMEM;
    dir->name = kstrdup(name, GFP_KERNEL);
    if (!dir->name)
        goto nomem;
    if (group) {
        dir->group = kstrdup(name, GFP_KERNEL);
        if (!dir->group)
            goto nomem;
    }
    dir->netdev = netdev;
    dir->created = created;
    dir->kn = kn;
    dir->parent_id = parent_id;
    dir->id = atomic_inc_return(&sysfs_dir_id);
    list_add(&dir->list, &sysfs_dir_list);
    *id = dir->id;
    return 0;
nomem:
    kfree(dir->name);
    kfree(dir);
    return -ENOMEM;
}

/* -------------------------------------------------------------------------
 * Create File Logic
 * -------------------------------------------------------------------------
 */

static int portal_sysfs_create_file_in(struct portal_sysfs_create_req *req,
                                       struct portal_sysfs_dir *pdir, int *id_out)
{
    struct kernfs_node *kn_dir, *kn_old;
    struct kobject *kobj;
    bool gone;
    struct portal_sysfs_entry *pe, *pe_old = NULL;
    char *entry_name = req->path;
    int ret;

    kn_dir = portal_dir_kn_get(pdir);
    if (!kn_dir) {
        pr_info("portal_sysfs: parent of '%s' was removed by the kernel\n", entry_name);
        return -ENOENT;
    }
    /* Held until the file is added: sysfs_add_file_mode_ns() reads the
     * sysfs_ops through kn_dir->priv. */
    kobj = portal_kn_kobj_get(kn_dir, &gone);
    if (!kobj) {
        internal_kernfs_put(kn_dir);
        if (gone) {
            pr_info("portal_sysfs: parent of '%s' was removed by the kernel\n", entry_name);
            return -ENOENT;
        }
        return -EOPNOTSUPP;
    }

    /* A namespaced dir (/sys/class/net) holds only tagged entries; kernfs
     * WARNs and refuses an untagged file there. */
    if (kernfs_ns_enabled(kn_dir)) {
        pr_info("portal_sysfs: refusing file '%s' in namespaced dir '%s'\n",
                entry_name, kn_dir->name);
        ret = -EOPNOTSUPP;
        goto out_dir;
    }

    if (!portal_sysfs_ops_compatible(kobj)) {
        pr_info("portal_sysfs: refusing file '%s' in '%s': its kobject's sysfs_ops "
                "would call the model with a different signature\n",
                entry_name, kn_dir->name);
        ret = -EOPNOTSUPP;
        goto out_dir;
    }

    /* Allocate before touching an existing file, so running out of memory
     * can't leave a replaced kernel file removed with nothing in its place. */
    pe = kzalloc(sizeof(*pe), GFP_KERNEL);
    if (!pe) {
        ret = -ENOMEM;
        goto out_dir;
    }
    // sysfs doesn't manage the lifetime of the name pointer
    pe->name = kstrdup(entry_name, GFP_KERNEL);
    if (!pe->name) {
        kfree(pe);
        ret = -ENOMEM;
        goto out_dir;
    }

    sysfs_attr_init(&pe->kattr.attr);
    pe->kattr.attr.name = pe->name;
    pe->kattr.attr.mode = req->mode & 0777;
    // These pointers MUST be valid in the kernel's address space.
    pe->kattr.show = req->ops.show;
    pe->kattr.store = req->ops.store;

    /* Replace only files. An existing dir or link named as a file is a
     * config error; removing it would tear a kernel object out of sysfs. */
    kn_old = internal_kernfs_find_and_get_ns(kn_dir, entry_name, NULL);
    if (kn_old) {
        if (kernfs_type(kn_old) != KERNFS_FILE) {
            pr_info("portal_sysfs: refusing file '%s': a kernel dir/link has that name\n",
                    entry_name);
            ret = -EOPNOTSUPP;
        } else if (!req->replace) {
            ret = -EEXIST;
        } else {
            /* A sysfs file's priv is its attribute: if it is one of ours,
             * forget that entry once the file is gone. kernfs_remove()
             * drains the file's active references, so no show()/store() is
             * running on it when we free it. */
            pe_old = portal_sysfs_entry_by_attr(kn_old->priv);
            pr_info("portal_sysfs: replacing existing %sfile '%s'\n",
                    pe_old ? "portal " : "", entry_name);
            internal_kernfs_remove(kn_old);
            ret = 0;
        }
        internal_kernfs_put(kn_old);
        if (ret) {
            kfree(pe->name);
            kfree(pe);
            goto out_dir;
        }
        if (pe_old) {
            list_del(&pe_old->list);
            kfree(pe_old->name);
            kfree(pe_old);
        }
    }

    ret = portal_sysfs_add_file(kn_dir, kobj, pdir->group, &pe->kattr.attr);
    if (ret) {
        pr_warn("portal_sysfs: failed to create sysfs file '%s' (err: %d)\n", entry_name, ret);
        kfree(pe->name);
        kfree(pe);
        goto out_dir;
    }

    pe->id = atomic_inc_return(&sysfs_entry_id);
    list_add(&pe->list, &sysfs_entry_list);
    *id_out = pe->id;
out_dir:
    kobject_put(kobj);
    internal_kernfs_put(kn_dir);
    return ret;
}

static int portal_sysfs_create_file(struct portal_sysfs_create_req *req, int *id_out)
{
    struct portal_sysfs_dir *pdir;
    int ret;

    if (!portal_sysfs_name_ok(req->path))
        return -EINVAL;
    if (resolve_sysfs_symbols() < 0)
        return -ENODEV;

    /* The sysfs root has no kobject, so there is nothing to hang a
     * kobj_attribute on (main used kernel_kobj->parent, which is NULL). */
    if (req->parent_id == 0) {
        pr_info("portal_sysfs: refusing '%s' at the sysfs root\n", req->path);
        return -EOPNOTSUPP;
    }
    pdir = find_sysfs_dir_by_id(req->parent_id);
    if (!pdir)
        return -ENOENT;

    /* Not between a netdev's kobject_add() and the attribute this file
     * replaces: the kernel's would then collide with ours. */
    if (pdir->netdev)
        rtnl_lock();
    ret = portal_sysfs_create_file_in(req, pdir, id_out);
    if (pdir->netdev)
        rtnl_unlock();
    return ret;
}

void handle_op_sysfs_create_file(portal_region *mem_region)
{
    struct portal_sysfs_create_req *req = (struct portal_sysfs_create_req *)PORTAL_DATA(mem_region);
    int id = 0;
    int ret;

    req->path[PROCFS_MAX_PATH - 1] = '\0';
    portal_check_host_abi(req->host_abi, "portal_sysfs");
    mutex_lock(&portal_sysfs_lock);
    ret = portal_sysfs_create_file(req, &id);
    mutex_unlock(&portal_sysfs_lock);

    if (ret) {
        portal_reply_pseudofile_error(mem_region, ret, req->host_abi);
        return;
    }
    mem_region->header.size = id;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

/* -------------------------------------------------------------------------
 * Directory lookup / creation
 * -------------------------------------------------------------------------
 */

/* Find the child dir req->path of @pdir (NULL: the sysfs root), or create it. */
static int portal_sysfs_lookup_dir_in(struct portal_sysfs_create_req *req,
                                      struct portal_sysfs_dir *pdir, int *id_out)
{
    struct portal_sysfs_dir *dir;
    struct portal_sysfs_lookup res;
    struct kobject *new_kobj = NULL, *pkobj = NULL;
    struct kernfs_node *kn_new;
    char *dir_name = req->path;
    int ret;

    if (pdir && portal_dir_stale(pdir)) {
        pr_info("portal_sysfs: parent of '%s' was removed by the kernel\n", dir_name);
        return -ENOENT;
    }

    /* Dedup on the requested (parent_id, name), not on kobj->parent: a
     * borrowed link target lives elsewhere in the tree (#110). Skip stale
     * entries so a recreated interface is resolved afresh. */
    list_for_each_entry(dir, &sysfs_dir_list, list) {
        if (dir->parent_id == req->parent_id && strcmp(dir->name, dir_name) == 0 &&
            !portal_dir_stale(dir)) {
            *id_out = dir->id;
            return 0;
        }
    }

    ret = portal_sysfs_resolve_child(pdir, dir_name, &res);
    if (ret == 0) {
        /* replace=1 asks to recreate the dir. The portal never removes a
         * kernel object's dir (its kobject would keep a dangling ->sd). */
        if (req->replace && !res.ours) {
            pr_info("portal_sysfs: not replacing kernel-owned dir '%s'\n", dir_name);
            internal_kernfs_put(res.kn);
            return -EEXIST;
        }
        ret = portal_sysfs_track_dir(req->parent_id, dir_name, NULL, res.kn,
                                     res.group, res.netdev || (pdir && pdir->netdev),
                                     id_out);
        if (ret) {
            internal_kernfs_put(res.kn);
            return ret;
        }
        if (!res.ours)
            pr_info("portal_sysfs: borrowing existing %s '%s'\n",
                    res.group ? "attribute group" : "kobject", dir_name);
        return 0;
    }
    if (ret != -ENOENT)
        return ret;

    /* Missing: decide whether the portal may create it. Same rules for
     * replace=0 and replace=1. */
    if (pdir && pdir->group) {
        /* Attribute groups are one level deep; a kobject added "under" one
         * would land beside it, in the owning kobject's dir. */
        pr_info("portal_sysfs: refusing dir '%s' inside attribute group '%s'\n",
                dir_name, pdir->group);
        return -EOPNOTSUPP;
    }
    if (res.parent_ns) {
        /* S1/S3: children of a namespaced dir are kernel registrations
         * (netdevs, wiphys, NFS clients). A portal dir here would take the
         * name and make the real registration fail. For net-namespaced
         * parents the object may appear later: tell the host to retry. */
        if (res.ns_type == KOBJ_NS_TYPE_NET) {
            pr_info("portal_sysfs: '%s' does not exist (yet) in a namespaced dir; deferring\n",
                    dir_name);
            return -EAGAIN;
        }
        return -EOPNOTSUPP;
    }

    if (pdir) {
        bool gone;

        pkobj = portal_kn_kobj_get(pdir->kn, &gone);
        if (!pkobj)
            return gone ? -ENOENT : -EOPNOTSUPP;
        /* A child kobject references its parent for as long as it exists,
         * and portal dirs are never removed: that is a pin. Only create
         * under parents whose owners don't wait for the last put. */
        if (!portal_may_parent_dir(pkobj)) {
            pr_info("portal_sysfs: refusing dir '%s': its parent's owner waits for "
                    "the last reference on teardown (module/cpufreq/fs-style kobject)\n",
                    dir_name);
            kobject_put(pkobj);
            return -EOPNOTSUPP;
        }
    }
    /* kobject_add() takes its own reference on the parent. */
    ret = portal_create_dir_kobj(dir_name, pkobj, &new_kobj);
    if (pkobj)
        kobject_put(pkobj);
    if (ret) {
        pr_warn("portal_sysfs: failed to create dir '%s' (err: %d)\n", dir_name, ret);
        return ret;
    }
    /* Our own kobject: nothing else clears its ->sd (an ancestor's removal
     * deactivates the node but leaves our pointer), so this read is safe. */
    kn_new = new_kobj->sd;
    kernfs_get(kn_new);
    ret = portal_sysfs_track_dir(req->parent_id, dir_name, new_kobj, kn_new, false,
                                 pdir && pdir->netdev, id_out);
    if (ret) {
        internal_kernfs_put(kn_new);
        kobject_put(new_kobj); /* last ref: removes the dir and frees it */
    }
    return ret;
}

static int portal_sysfs_lookup_dir(struct portal_sysfs_create_req *req, int *id_out)
{
    struct portal_sysfs_dir *pdir = NULL;
    int ret;

    if (!portal_sysfs_name_ok(req->path))
        return -EINVAL;
    if (resolve_sysfs_symbols() < 0)
        return -ENODEV;

    if (req->parent_id) {
        pdir = find_sysfs_dir_by_id(req->parent_id);
        if (!pdir)
            return -ENOENT;
    }

    /* "Missing" is only final once registration is over (see the top). */
    if (pdir && pdir->netdev)
        rtnl_lock();
    ret = portal_sysfs_lookup_dir_in(req, pdir, id_out);
    if (pdir && pdir->netdev)
        rtnl_unlock();
    return ret;
}

void handle_op_sysfs_create_or_lookup_dir(portal_region *mem_region)
{
    struct portal_sysfs_create_req *req = (struct portal_sysfs_create_req *)PORTAL_DATA(mem_region);
    int id = 0;
    int ret;

    req->path[PROCFS_MAX_PATH - 1] = '\0';
    portal_check_host_abi(req->host_abi, "portal_sysfs");
    mutex_lock(&portal_sysfs_lock);
    ret = portal_sysfs_lookup_dir(req, &id);
    mutex_unlock(&portal_sysfs_lock);

    if (ret) {
        portal_reply_pseudofile_error(mem_region, ret, req->host_abi);
        return;
    }
    mem_region->header.size = id;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

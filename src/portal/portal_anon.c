#include "portal_internal.h"
#include <linux/anon_inodes.h>
#include <linux/slab.h>
#include <linux/net.h>
#include <linux/file.h>
#include <linux/version.h>
#include <net/sock.h>
#include "portal_devfs.h"
#include "portal_mmap.h"


struct portal_anonfs_create_req {
    char name[32];
    int hf_id;
    uint64_t mmap_phys_addr;
    struct igloo_dev_ops ops;
};

struct portal_anonfs_entry {
    int hf_id;
    uint64_t mmap_phys_addr;
    struct file_operations fops;
    int (*python_release)(struct inode *, struct file *);
};

static struct proto igloo_dummy_proto = {
    .name       = "IGLOO_SOCK",
    .owner      = THIS_MODULE,
    .obj_size   = sizeof(struct sock),
};

/*
 * An anon file's f_op is pe->fops, but __fput() keeps using f_op after
 * ->release returns: fops_put(file->f_op) reads f_op->owner to drop the module
 * reference anon_inode_getfd() took. So before pe is freed, point the file at
 * this static table, which has the same owner (igloo_convert_ops_to_fops()
 * sets THIS_MODULE), and the module reference is dropped as before.
 *
 * Nothing else reads file->f_op here: ->release runs from __fput() after the
 * last reference is gone. (replace_fops() is the same move, made at open.)
 */
static const struct file_operations igloo_anonfs_released_fops = {
    .owner = THIS_MODULE,
};

static int igloo_anonfs_proxy_release(struct inode *inode, struct file *file) {
    struct portal_anonfs_entry *pe = file->private_data;
    int ret = 0;
    
    if (pe) {
        if (pe->python_release) {
            ret = pe->python_release(inode, file);
        }
        WARN_ON_ONCE(pe->fops.owner != igloo_anonfs_released_fops.owner);
        file->f_op = &igloo_anonfs_released_fops;
        kfree(pe); 
    }
    return ret;
}

static int igloo_anonfs_proxy_mmap(struct file *file, struct vm_area_struct *vma) {
    struct portal_anonfs_entry *pe = file->private_data;
    size_t size = vma->vm_end - vma->vm_start;

    if (pe && pe->mmap_phys_addr) {
        vma->vm_page_prot = igloo_mmap_phys_pgprot(vma->vm_page_prot);
        return remap_pfn_range(vma, vma->vm_start, pe->mmap_phys_addr >> PAGE_SHIFT,
                               size, vma->vm_page_prot);
    }
    return -ENODEV;
}

void handle_op_anonfs_create_file(portal_region *mem_region) {
    struct portal_anonfs_create_req *req = (void *)PORTAL_DATA(mem_region);
    struct portal_anonfs_entry *pe;
    int fd;

    pe = kzalloc(sizeof(*pe), GFP_KERNEL);
    if (!pe) {
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    req->name[31] = '\0';
    pe->hf_id = req->hf_id;
    pe->mmap_phys_addr = req->mmap_phys_addr;
    pe->python_release = req->ops.release;

    // Use the shared converter to wire up Python trampolines
    igloo_convert_ops_to_fops(&req->ops, &pe->fops, false);
    
    // Route release through our cleanup proxy
    pe->fops.release = igloo_anonfs_proxy_release;

    if (pe->mmap_phys_addr) {
        pe->fops.mmap = igloo_anonfs_proxy_mmap;
    }

    fd = anon_inode_getfd(req->name, &pe->fops, pe, O_RDWR);
    
    if (fd < 0) {
        kfree(pe);
        mem_region->header.op = HYPER_RESP_WRITE_FAIL;
        return;
    }

    mem_region->header.size = fd;
    mem_region->header.op = HYPER_RESP_READ_NUM;
}

/* =========================================================================
 * 2. SOCKFS (True Kernel Sockets)
 * ========================================================================= */

// Defines the Python Trampolines for Socket-Specific Operations
struct igloo_proto_ops {
    int (*bind)(struct socket *sock, struct sockaddr *myaddr, int sockaddr_len);
    int (*connect)(struct socket *sock, struct sockaddr *vaddr, int sockaddr_len, int flags);
    int (*sendmsg)(struct socket *sock, struct msghdr *m, size_t total_len);
    int (*recvmsg)(struct socket *sock, struct msghdr *m, size_t total_len, int flags);
    int (*release)(struct socket *sock);
    unsigned int (*poll)(struct file *file, struct socket *sock, struct poll_table_struct *wait);
};

struct portal_sockfs_create_req {
    int hf_id;
    int family;
    int type;
    int protocol;
    struct igloo_proto_ops ops;
};

struct portal_sockfs_entry {
    int hf_id;
    struct proto_ops pops;
    int (*python_release)(struct socket *);
    unsigned int (*python_poll)(struct file *, struct socket *, struct poll_table_struct *);
};

static unsigned int igloo_sockfs_proxy_poll(struct file *file, struct socket *sock, struct poll_table_struct *wait) {
    struct portal_sockfs_entry *pe = sock->sk ? sock->sk->sk_user_data : NULL;
    
    if (pe && pe->python_poll) {
        return pe->python_poll(file, sock, wait);
    }
    
    // Fallback: If python doesn't define poll, return immediately readable/writable 
    // to prevent the guest daemon from permanently hanging in select().
    return POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;
}

/*
 * The sock this file's socket owns came from sk_alloc() in
 * handle_op_sockfs_create_socket(), which also took a reference on
 * igloo_dummy_proto's owner (this module). Nothing else frees it: there is no
 * real protocol behind it, and sock_release() only clears sock->sk after
 * ->release. So free it here, which drops that module reference; otherwise
 * every socket the host hands out leaks its struct sock and pins the module.
 */
static int igloo_sockfs_proxy_release(struct socket *sock) {
    struct sock *sk = sock->sk;
    struct portal_sockfs_entry *pe = sk ? sk->sk_user_data : NULL;
    int ret = 0;

    if (pe) {
        if (pe->python_release) {
            ret = pe->python_release(sock);
        }
        kfree(pe);
    }
    if (sk) {
        sk->sk_user_data = NULL;
        sock->sk = NULL;
        sk_free(sk);
    }
    return ret;
}

/*
 * Unknown ioctls must return -ENOIOCTLCMD, as inet and unix sockets do:
 * sock_do_ioctl() hands only that errno on to dev_ioctl(), so interface
 * ioctls (SIOCGIFFLAGS, SIOCGIFADDR, ...) work on any socket fd and other
 * commands (TCGETS from isatty()) end in -ENOTTY. sock_no_ioctl() returns
 * -EOPNOTSUPP, which stops that fallthrough.
 */
static int igloo_sockfs_ioctl(struct socket *sock, unsigned int cmd,
                              unsigned long arg)
{
    return -ENOIOCTLCMD;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
/* sock_no_setsockopt/getsockopt were removed in 5.9 (the core now checks for
 * NULL), but give the ops table a real stub anyway so no slot is ever NULL. */
static int igloo_sockfs_no_setsockopt(struct socket *sock, int level, int optname,
                                      sockptr_t optval, unsigned int optlen)
{
    return -EOPNOTSUPP;
}

static int igloo_sockfs_no_getsockopt(struct socket *sock, int level, int optname,
                                      char __user *optval, int __user *optlen)
{
    return -EOPNOTSUPP;
}
#endif

/*
 * Every proto_ops slot the socket layer may call without a NULL check gets
 * the kernel's "not supported" stub, so a guest program that calls an op the
 * Python model does not provide (setsockopt, getsockname, listen, accept,
 * ioctl, shutdown, mmap, socketpair, ...) gets an error instead of a jump to
 * address 0. The model's handlers are then laid over these.
 * Slots the core checks for NULL before use (compat_ioctl, gettstamp,
 * splice_read, set_peek_off, peek_len, read_sock, ...) stay NULL, which is
 * how the core spells "not supported" for them.
 */
static void igloo_sockfs_default_ops(struct proto_ops *ops, int family)
{
    ops->family     = family;
    ops->release    = igloo_sockfs_proxy_release;
    ops->bind       = sock_no_bind;
    ops->connect    = sock_no_connect;
    ops->socketpair = sock_no_socketpair;
    ops->accept     = sock_no_accept;
    ops->getname    = sock_no_getname;
    ops->poll       = igloo_sockfs_proxy_poll;
    ops->ioctl      = igloo_sockfs_ioctl;
    ops->listen     = sock_no_listen;
    ops->shutdown   = sock_no_shutdown;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
    ops->setsockopt = igloo_sockfs_no_setsockopt;
    ops->getsockopt = igloo_sockfs_no_getsockopt;
#else
    ops->setsockopt = sock_no_setsockopt;
    ops->getsockopt = sock_no_getsockopt;
#endif
    ops->sendmsg    = sock_no_sendmsg;
    ops->recvmsg    = sock_no_recvmsg;
    ops->mmap       = sock_no_mmap;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
    ops->sendpage   = sock_no_sendpage;
#endif
}

void handle_op_sockfs_create_socket(portal_region *mem_region) {
    struct portal_sockfs_create_req *req = (void *)PORTAL_DATA(mem_region);
    struct portal_sockfs_entry *pe;
    struct socket *sock;
    struct sock *sk;
    struct file *sfile;
    int fd;

    pe = kzalloc(sizeof(*pe), GFP_KERNEL);
    if (!pe) goto fail;

    pe->hf_id = req->hf_id;

    // 1. Start from a complete ops table of "not supported" stubs, then map
    //    the operations the Python model provides onto its FFI trampolines.
    //    The model may leave any of them NULL.
    igloo_sockfs_default_ops(&pe->pops, req->family);
    if (req->ops.bind)
        pe->pops.bind = req->ops.bind;
    if (req->ops.connect)
        pe->pops.connect = req->ops.connect;
    if (req->ops.sendmsg)
        pe->pops.sendmsg = req->ops.sendmsg;
    if (req->ops.recvmsg)
        pe->pops.recvmsg = req->ops.recvmsg;

    // 2. Reserve the fd first: failing here needs no socket teardown.
    fd = get_unused_fd_flags(O_RDWR);
    if (unlikely(fd < 0)) {
        kfree(pe);
        goto fail;
    }

    // 3. Allocate a true kernel socket object
    sock = sock_alloc();
    if (!sock) {
        put_unused_fd(fd);
        kfree(pe);
        goto fail;
    }

    sock->type = req->type;
    sock->ops = &pe->pops;

    // Allocate the internal networking struct to hold our private data pointer
    sk = sk_alloc(&init_net, req->family, GFP_KERNEL, &igloo_dummy_proto, 1);
    if (!sk) {
        // sock->sk is NULL, so the release proxy does nothing with pe.
        sock_release(sock);
        put_unused_fd(fd);
        kfree(pe);
        goto fail;
    }
    sock->sk = sk;
    sk->sk_user_data = pe;
    // From here on pe belongs to the socket: sock_release() calls
    // igloo_sockfs_proxy_release(), which frees it. Do not kfree(pe) below.

    // 4. Map the socket object to a file
    sfile = sock_alloc_file(sock, O_RDWR, NULL);
    if (IS_ERR(sfile)) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0)
        // Before 4.16 sock_alloc_file() leaves the socket to the caller on
        // failure (4.10 net/socket.c sock_map_fd() releases it itself).
        sock_release(sock);
#endif
        // From 4.16 sock_alloc_file() has already called sock_release().
        put_unused_fd(fd);
        goto fail;
    }

    // The model's release and poll are wired only once the socket can reach
    // the guest, so the error paths above never call into the model for a
    // socket the guest never saw. A model without poll keeps the
    // always-ready fallback in igloo_sockfs_proxy_poll().
    pe->python_release = req->ops.release;
    pe->python_poll = req->ops.poll;

    fd_install(fd, sfile);

    mem_region->header.size = fd;
    mem_region->header.op = HYPER_RESP_READ_NUM;
    return;

fail:
    mem_region->header.op = HYPER_RESP_WRITE_FAIL;
}

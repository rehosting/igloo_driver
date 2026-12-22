#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include "igloo_hypercall.h"
#include <linux/unistd.h>
#include <linux/socket.h>
#include <linux/ipv6.h>
#include <net/ipv6.h>
#include <net/inet_sock.h>
#include <net/tcp_states.h>
#include "igloo.h"
#include "portal/igloo_ring.h"
#include <linux/kallsyms.h>
#include <linux/version.h>
#include "igloo_hypercall_consts.h"


#if LINUX_VERSION_CODE > KERNEL_VERSION(4,10,0)
void igloo_sock_bind(struct socket *sock, struct sockaddr_storage *address);
void igloo_sock_release(struct socket *sock);
int sock_hc_init(void);
#endif


DEFINE_MUTEX(bind_mutex);
DEFINE_MUTEX(release_mutex);


/*
 * The kernel calls igloo_sock_bind() after ->bind() whether or not it worked,
 * and does not pass the result. Read the result off the socket instead: a
 * successful bind leaves the requested address and port on it, and a failed one
 * leaves them clear, or as an earlier bind of the same socket set them.
 */
static bool bind_took_effect(const struct socket *sock,
			     const struct sockaddr_storage *address)
{
	const struct sock *sk = sock->sk;
	__be16 port;

	/* Only then is sk an inet socket. IPv4 and IPv6 sockets both refuse an
	 * address of the other family. */
	if (!sk || sk->sk_family != address->ss_family)
		return false;

	if (address->ss_family == AF_INET) {
		const struct sockaddr_in *in = (const struct sockaddr_in *)address;

		if (inet_sk(sk)->inet_rcv_saddr != in->sin_addr.s_addr)
			return false;
		port = in->sin_port;
	} else if (address->ss_family == AF_INET6) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)address;

		if (!ipv6_addr_equal(&sk->sk_v6_rcv_saddr, &in6->sin6_addr))
			return false;
		port = in6->sin6_port;
	} else {
		return false;
	}

	/* A raw socket's inet_num is its protocol; bind() ignores the port. */
	if (sk->sk_type == SOCK_RAW)
		return true;
	/* Port 0 asks the kernel to pick one. */
	return port ? inet_sk(sk)->inet_num == ntohs(port) : inet_sk(sk)->inet_num != 0;
}

/**
 * Called from __sys_bind_socket (6.13) and sys_bind (4.10) in net/socket.c
 */
void igloo_sock_bind(struct socket *sock, struct sockaddr_storage *address){
	// First hypercall to tell us process name, second the bind details.
	char buffer[32];
	int hrv = 1;
	int i;
	// netbinds always reports, for every process (including Penguin
	// infrastructure such as vpnguin/console/gdbserver) -- bind visibility is
	// not scoped to the firmware subtree.
	if (!bind_took_effect(sock, address))
		return;

	mutex_lock(&bind_mutex);

	if (address->ss_family == AF_INET) {
		// IPv4: hypercall 200
		struct sockaddr_in *addr_in = (struct sockaddr_in *)address;
		short port = addr_in->sin_port;
		short is_stream = (sock->type == SOCK_STREAM);
	
		if (igloo_ring_socket(false, is_stream, ntohs(addr_in->sin_port), &addr_in->sin_addr, false))
			goto out;
		// report procname + address
		while (hrv == 1) {
			// Read current->comm to ensure it's paged in and try again
			for (i=0; i<strlen(current->comm); i++) {
				asm volatile("" : : "r" (current->comm[i]) : "memory");
			}
			hrv = igloo_hypercall2(IGLOO_IPV4_SETUP, (unsigned long)current->comm,  (unsigned long)addr_in->sin_addr.s_addr);
		}
		snprintf(buffer, sizeof(buffer), "%hu:%d:%d", port, current->pid, current->tgid);
		igloo_hypercall2(IGLOO_IPV4_BIND, (unsigned long)&buffer, (unsigned long)is_stream);
	
	} else if (address->ss_family == AF_INET6) {
		// IPv6: hypercall 201
		struct sockaddr_in6 *addr_in6 = (struct sockaddr_in6 *)address;
		short port = addr_in6->sin6_port;
		short is_stream = (sock->type == SOCK_STREAM);

		if (igloo_ring_socket(false, is_stream, ntohs(addr_in6->sin6_port), &addr_in6->sin6_addr, true))
			goto out;
	
		while (hrv == 1) {
			// Read current->comm and addr_in6->sin6_addr to ensure it's paged in and try again
			for (i=0; i<strlen(current->comm); i++) {
				asm volatile("" : : "r" (current->comm[i]) : "memory");
			}
			for (i=0; i<16; i++) {
				asm volatile("" : : "r" (addr_in6->sin6_addr.s6_addr[i]) : "memory");
			}
			hrv = igloo_hypercall2(IGLOO_IPV6_SETUP, (unsigned long)current->comm, (unsigned long)&addr_in6->sin6_addr);
		}
		snprintf(buffer, sizeof(buffer), "%hu:%d:%d", port, current->pid, current->tgid);
		igloo_hypercall2(IGLOO_IPV6_BIND, (unsigned long)&buffer, (unsigned long)is_stream);
	}
out:
	mutex_unlock(&bind_mutex);
}

/**
 * Called from sock_release in net/socket.c
 */
void igloo_sock_release(struct socket *sock){
	struct sock *sk = sock->sk;
	// Releases always report too, mirroring igloo_sock_bind (no scope gate).
	mutex_lock(&release_mutex);

	if (sk) {
		int e;
		unsigned short port;

		if (sk->sk_family == AF_INET) {
			char buffer[23];
			struct inet_sock *inet = inet_sk(sk);
			short is_stream = (sk->sk_type == SOCK_STREAM);
			port = ntohs(inet->inet_sport);
			// For TCP, only report listening sockets closing. Accepted and
			// connected sockets share the listener's local port, so reporting
			// their teardown would emit spurious release events for a service
			// that is still listening.
			if (port != 0 && (!is_stream || sk->sk_state == TCP_LISTEN)){
				__be32 ip = inet->inet_saddr;
				if (igloo_ring_socket(true, is_stream, port, &ip, false))
					goto out;
				snprintf(buffer, sizeof(buffer), "%pI4:%u", &ip, port);
				e = igloo_hypercall2(IGLOO_IPV4_RELEASE, (unsigned long)&buffer, (unsigned long)is_stream);
			}
		}
		else if (sk->sk_family == AF_INET6) {
			char buffer[49];
			struct inet_sock *inet = inet_sk(sk);
			struct ipv6_pinfo *ipv6_s = inet6_sk(sk);
			short is_stream = (sk->sk_type == SOCK_STREAM);
			port = ntohs(inet->inet_sport);

			// As above: for TCP only report listeners, not accepted/connected
			// sockets that share the listener's local port.
			if (port != 0 && (!is_stream || sk->sk_state == TCP_LISTEN)){
				struct in6_addr *ip6 = &ipv6_s->saddr;
				if (igloo_ring_socket(true, is_stream, port, ip6, true))
					goto out;

				snprintf(buffer, sizeof(buffer), "[%pI6c]:%u", ip6, port);

				e = igloo_hypercall2(IGLOO_IPV6_RELEASE, (unsigned long)&buffer, (unsigned long)is_stream);
			}
		}
	}
out:
	mutex_unlock(&release_mutex);
}

int sock_hc_init(void){
    void (**release_mod_ptr)(struct socket *);
    void (**bind_mod_ptr)(struct socket *, struct sockaddr_storage *);
    // printk(KERN_EMERG "IGLOO: Initializing sock hypercalls\n");
    release_mod_ptr = (void (**)(struct socket *))kallsyms_lookup_name("igloo_sock_release_module");
    if (release_mod_ptr) {
        *release_mod_ptr = igloo_sock_release;
        // printk(KERN_INFO "IGLOO: Set igloo_sock_release_module via kallsyms\n");
    } else {
        printk(KERN_ERR "IGLOO: Failed to find igloo_sock_release_module symbol via kallsyms\n");
    }
    bind_mod_ptr = (void (**)(struct socket *, struct sockaddr_storage *))kallsyms_lookup_name("igloo_sock_bind_module");
    if (bind_mod_ptr) {
        *bind_mod_ptr = igloo_sock_bind;
        // printk(KERN_INFO "IGLOO: Set igloo_sock_bind_module via kallsyms\n");
    } else {
        printk(KERN_ERR "IGLOO: Failed to find igloo_sock_bind_module symbol via kallsyms\n");
    }
    return 0;
}

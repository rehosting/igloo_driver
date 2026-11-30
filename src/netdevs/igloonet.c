#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/init.h>
#include <linux/moduleparam.h>
#include <linux/rtnetlink.h>
#include <net/rtnetlink.h>
#include <linux/u64_stats_sync.h>
#include <linux/version.h>
#include <linux/ethtool.h>
#include <linux/net_tstamp.h>
#include <linux/string.h>
#include "igloonet.h"
#include "portal.h"
#include "igloo_hypercall_consts.h"

/* A kernel-lift build (KL_HAVE_NETDEVS) compiles against a stock tree for a
 * kernel whose net_device layout may differ from it. Keep igloonet off what
 * is not reliably placed there:
 *  - sizeof(struct net_device): no netdev_priv(); priv is its own allocation
 *  - dev->dev_addr: the MAC goes in through the kernel's eth_mac_addr()
 *  - net_device_ops: only ndo_init/ndo_uninit/ndo_start_xmit, the leading
 *    slots; the others are optional (the kernel falls back to dev->stats)
 *  - ->destructor and ->rtnl_link_ops: set only when both slots read zero
 *    after alloc_netdev; otherwise userspace delete is not offered.
 * A zero check cannot catch a wrong offset that lands on another zero field;
 * it does catch one that lands on a pointer the kernel set (nd_net). */
#ifdef KL_HAVE_NETDEVS
#define IGLOONET_GUARDED 1
#include <linux/slab.h>
#endif

/* fake multicast ability */
static void __maybe_unused set_multicast_list(struct net_device *dev) {}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
// 6.13+ uses dev_lstats for stats (returns void)
static void __maybe_unused igloonet_get_stats64(struct net_device *dev, struct rtnl_link_stats64 *stats)
{
	dev_lstats_read(dev, &stats->tx_packets, &stats->tx_bytes);
}
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
// 4.11 to 6.12 uses per-cpu dstats (returns void)
struct pcpu_dstats {
	u64			tx_packets;
	u64			tx_bytes;
	struct u64_stats_sync	syncp;
};

static void __maybe_unused igloonet_get_stats64(struct net_device *dev,
				 struct rtnl_link_stats64 *stats)
{
	int i;
	for_each_possible_cpu(i) {
		const struct pcpu_dstats *dstats;
		u64 tbytes, tpackets;
		unsigned int start;
		dstats = per_cpu_ptr(dev->dstats, i);
		do {
			start = u64_stats_fetch_begin_irq(&dstats->syncp);
			tbytes = dstats->tx_bytes;
			tpackets = dstats->tx_packets;
		} while (u64_stats_fetch_retry_irq(&dstats->syncp, start));
		stats->tx_bytes += tbytes;
		stats->tx_packets += tpackets;
	}
}
#else
// 4.10 and older fall back to dev->stats (returns struct rtnl_link_stats64 *)
static __maybe_unused struct rtnl_link_stats64 *igloonet_get_stats64(struct net_device *dev,
						   struct rtnl_link_stats64 *stats)
{
	stats->tx_packets = dev->stats.tx_packets;
	stats->tx_bytes = dev->stats.tx_bytes;
	stats->rx_packets = dev->stats.rx_packets;
	stats->rx_bytes = dev->stats.rx_bytes;
	return stats;
}
#endif

static netdev_tx_t igloonet_xmit(struct sk_buff *skb, struct net_device *dev)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
	dev_lstats_add(dev, skb->len);
	skb_tx_timestamp(skb);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
	struct pcpu_dstats *dstats = this_cpu_ptr(dev->dstats);
	u64_stats_update_begin(&dstats->syncp);
	dstats->tx_packets++;
	dstats->tx_bytes += skb->len;
	u64_stats_update_end(&dstats->syncp);
#else
	/* 4.10 and older fallback - kernel will auto-report dev->stats */
	dev->stats.tx_packets++;
	dev->stats.tx_bytes += skb->len;
#endif
	dev_kfree_skb(skb);
	return NETDEV_TX_OK;
}

static int igloonet_dev_init(struct net_device *dev)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_LSTATS;
	netdev_lockdep_set_classes(dev);
	return 0;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
	dev->dstats = netdev_alloc_pcpu_stats(struct pcpu_dstats);
	if (!dev->dstats)
		return -ENOMEM;
	return 0;
#else
	return 0;
#endif
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6,13,0) && LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
static void igloonet_dev_uninit(struct net_device *dev)
{
	free_percpu(dev->dstats);
}
#endif

static int __maybe_unused igloonet_change_carrier(struct net_device *dev, bool new_carrier)
{
	if (new_carrier)
		netif_carrier_on(dev);
	else
		netif_carrier_off(dev);
	return 0;
}

static const struct net_device_ops igloonet_netdev_ops = {
	.ndo_init		= igloonet_dev_init,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6,13,0) && LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
	.ndo_uninit		= igloonet_dev_uninit,
#endif
	.ndo_start_xmit		= igloonet_xmit,
#ifndef IGLOONET_GUARDED
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_set_rx_mode	= set_multicast_list,
	.ndo_get_stats64	= igloonet_get_stats64,
	.ndo_set_mac_address	= eth_mac_addr,
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,9,0)
	.ndo_change_carrier	= igloonet_change_carrier,
#endif
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
static const struct ethtool_ops igloonet_ethtool_ops = {
	.get_ts_info		= ethtool_op_get_ts_info,
};
#else
static void igloonet_get_drvinfo(struct net_device *dev,
			      struct ethtool_drvinfo *info)
{
	snprintf(info->driver, sizeof(info->driver), "igloonet");
	snprintf(info->version, sizeof(info->version), "1.0");
}
static const struct ethtool_ops igloonet_ethtool_ops = {
	.get_drvinfo            = igloonet_get_drvinfo,
};
#endif

static void igloonet_setup(struct net_device *dev)
{
#ifndef IGLOONET_GUARDED
	struct igloonet_priv *priv = netdev_priv(dev);
#endif

	ether_setup(dev);

#ifndef IGLOONET_GUARDED
	/* Copy the static global templates into this device's private memory */
	memcpy(&priv->netdev_ops, &igloonet_netdev_ops, sizeof(struct net_device_ops));
	memcpy(&priv->ethtool_ops, &igloonet_ethtool_ops, sizeof(struct ethtool_ops));

	/* Point this device to its OWN private copies */
	dev->netdev_ops = &priv->netdev_ops;
	dev->ethtool_ops = &priv->ethtool_ops;
#endif

	/* Destructor assignment intentionally removed from here to prevent Use-After-Free */

	dev->flags |= IFF_NOARP;
	dev->flags &= ~IFF_MULTICAST;
	
#ifdef IFF_LIVE_ADDR_CHANGE
	dev->priv_flags |= IFF_LIVE_ADDR_CHANGE;
#endif
#ifdef IFF_NO_QUEUE
	dev->priv_flags |= IFF_NO_QUEUE;
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
	dev->lltx = true;
	dev->features	|= NETIF_F_SG | NETIF_F_FRAGLIST;
	dev->features	|= NETIF_F_GSO_SOFTWARE;
	dev->features	|= NETIF_F_HW_CSUM | NETIF_F_HIGHDMA;
	dev->features	|= NETIF_F_GSO_ENCAP_ALL;
	dev->hw_features |= dev->features;
	dev->hw_enc_features |= dev->features;
	dev->min_mtu = 0;
	dev->max_mtu = 0;
#else
	dev->features	|= NETIF_F_SG | NETIF_F_FRAGLIST;
	dev->features	|= NETIF_F_ALL_TSO;
#ifdef NETIF_F_UFO
	dev->features	|= NETIF_F_UFO;
#endif
	dev->features	|= NETIF_F_HW_CSUM | NETIF_F_HIGHDMA | NETIF_F_LLTX;
#ifdef NETIF_F_GSO_ENCAP_ALL
	dev->features	|= NETIF_F_GSO_ENCAP_ALL;
#endif
	dev->hw_features |= dev->features;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,8,0)
	dev->hw_enc_features |= dev->features;
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,10,0)
	dev->min_mtu = 0;
	dev->max_mtu = ETH_MAX_MTU;
#endif
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,4,0)
	eth_hw_addr_random(dev);
#elif !defined(IGLOONET_GUARDED)
	random_ether_addr(dev->dev_addr);
#endif
}

static void igloonet_dellink(struct net_device *dev, struct list_head *head)
{
    pr_info("igloonet: interface %s is being deleted by userspace as allowed on setup\n", dev->name);
    unregister_netdevice_queue(dev, head);
}

#ifdef IGLOONET_GUARDED
/* priv is a separate allocation; netdev_ops points into it */
static struct igloonet_priv *igloonet_priv_of(struct net_device *dev)
{
	return container_of(dev->netdev_ops, struct igloonet_priv, netdev_ops);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,12,0)
/* ->priv_destructor runs before free_netdev (needs_free_netdev) */
static void igloonet_destructor_priv(struct net_device *dev)
{
	kfree(igloonet_priv_of(dev));
}
#else
static void igloonet_destructor(struct net_device *dev)
{
	struct igloonet_priv *priv = igloonet_priv_of(dev);

	free_netdev(dev);
	kfree(priv);
}
#endif
#endif

static struct rtnl_link_ops igloonet_link_ops __read_mostly = {
	.kind		= "igloonet",
    .dellink    = igloonet_dellink,
};

struct net_device* igloonet_init_one(const char *devname, bool allow_delete)
{
	struct net_device *dev_igloonet;
	struct igloonet_priv *priv;
	int err;
#ifdef IGLOONET_GUARDED
	bool destructor_ok;
	struct sockaddr sa;

	/* no private area in the net_device: our sizeof may not be the kernel's */
	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,17,0)
	dev_igloonet = alloc_netdev(0, devname, NET_NAME_USER, igloonet_setup);
#else
	dev_igloonet = alloc_netdev(0, devname, igloonet_setup);
#endif
	if (!dev_igloonet) {
		kfree(priv);
		return NULL;
	}
	memcpy(&priv->netdev_ops, &igloonet_netdev_ops, sizeof(struct net_device_ops));
	memcpy(&priv->ethtool_ops, &igloonet_ethtool_ops, sizeof(struct ethtool_ops));
	dev_igloonet->netdev_ops = &priv->netdev_ops;
	dev_igloonet->ethtool_ops = &priv->ethtool_ops;
#if LINUX_VERSION_CODE < KERNEL_VERSION(3,4,0)
	/* the kernel's own eth_mac_addr writes dev_addr at its real offset */
	memset(&sa, 0, sizeof(sa));
	random_ether_addr((u8 *)sa.sa_data);
	if (eth_mac_addr(dev_igloonet, &sa))
		pr_warn("igloonet: %s: could not set a MAC address\n", devname);
#endif
	/* alloc_netdev zeroes the device and nothing above sets these: a
	 * non-zero slot means our offset lands on another field */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,12,0)
	destructor_ok = dev_igloonet->destructor == NULL &&
			dev_igloonet->rtnl_link_ops == NULL;
#else
	destructor_ok = dev_igloonet->rtnl_link_ops == NULL;
#endif
	if (allow_delete && !destructor_ok) {
		pr_warn("igloonet: %s: destructor/rtnl_link_ops slots in use (layout "
			"differs); not offering userspace delete\n", devname);
		allow_delete = false;
	}
#else
	/* allocate passing sizeof(struct igloonet_priv) to properly allocate private memory */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,17,0)
	dev_igloonet = alloc_netdev(sizeof(struct igloonet_priv), devname, NET_NAME_USER, igloonet_setup);
#else
	dev_igloonet = alloc_netdev(sizeof(struct igloonet_priv), devname, igloonet_setup);
#endif
	if (!dev_igloonet)
		return NULL;

	/* Get the private data block */
	priv = netdev_priv(dev_igloonet);
#endif

	/* Copy the static template into our per-interface private data */
	memcpy(&priv->link_ops, &igloonet_link_ops, sizeof(struct rtnl_link_ops));

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0)
	/* copy the requested name into the netdev so igloonet_setup can use it */
	memcpy(dev_igloonet->name, devname, IFNAMSIZ - 1);
	dev_igloonet->name[IFNAMSIZ - 1] = '\0';
#else
	snprintf(dev_igloonet->name, IFNAMSIZ, "%s", devname);
#endif

    // Conditionally apply the link ops so userspace can delete it
	if (allow_delete) {
		dev_igloonet->rtnl_link_ops = &priv->link_ops;
	}
	err = register_netdev(dev_igloonet);
	if (err < 0)
		goto netdev_error;

	/* Destructor is safely assigned ONLY after successful registration.
	 * net_device->destructor was replaced by ->priv_destructor + the
	 * ->needs_free_netdev flag in 4.12, so anything >= 4.12 (incl. the
	 * faithful 5.6.3 target) must use needs_free_netdev, not ->destructor. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,12,0)
	dev_igloonet->needs_free_netdev = true;
#ifdef IGLOONET_GUARDED
	dev_igloonet->priv_destructor = igloonet_destructor_priv;
#endif
#elif defined(IGLOONET_GUARDED)
	if (destructor_ok)
		dev_igloonet->destructor = igloonet_destructor;
#else
	dev_igloonet->destructor = free_netdev;
#endif

	return dev_igloonet;

netdev_error:
	rcu_barrier(); /* Wait for asynchronous network un-registration callbacks to finish */
	free_netdev(dev_igloonet);
#ifdef IGLOONET_GUARDED
	kfree(priv);
#endif
	return NULL;
}


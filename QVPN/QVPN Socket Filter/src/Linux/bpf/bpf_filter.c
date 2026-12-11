typedef unsigned short __sum16;
typedef unsigned int __wsum;


#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define REJECT 0
#define ACCEPT -1

struct filter_value {

	// TODO: добавить сюда поля для ipv6

	__u8 net_proto;
	__u8 transport_proto;

	__u32 src_ip;
	__u16 src_port;

	__u32 dst_ip;
	__u16 dst_port;

	__u8 allow;

} __attribute__((packed));

// TODO: переделать на hash map hash map с ключом по юзеру + сокету
// map applied to user
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536); // max socket per user
	__type(key, __u64);
	__type(value, struct filter_value);

} filter_map SEC(".maps");


int filter_by_addr_port_ipv4(struct __sk_buff* skb)
{
	struct iphdr ip;

	if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) < 0)
		return 0;

	__u64 socket_cookie = bpf_get_socket_cookie(skb);

	__u8 net = ip.version;
	__u8 transport = ip.protocol;

	__u32 src = ip.saddr;
	__u32 dst = ip.daddr;
	__u16 src_port;
	__u16 dst_port;

	struct tcphdr tcp;
	struct udphdr udp;

	switch (transport)
	{
	case IPPROTO_TCP:
		if (bpf_skb_load_bytes(skb, sizeof(ip), &tcp, sizeof(tcp)) < 0)
			return 0;
		src_port = tcp.source;
		dst_port = tcp.dest;
		break;
	case IPPROTO_UDP:
		if (bpf_skb_load_bytes(skb, sizeof(ip), &udp, sizeof(udp)) < 0)
			return 0;
		src_port = udp.source;
		dst_port = udp.dest;
		break;
	default:
		src_port = 0;
		dst_port = 0;
		break;
	}

	struct filter_value val = {
		.net_proto = net,
		.transport_proto = transport,

		.src_ip = src,
		.src_port = src_port,

		.dst_ip = dst,
		.dst_port = dst_port,

		.allow = 1,
	};

	bpf_printk("Packet received: protocol=%d, src=%u, dst=%u",
		ip.protocol, val.src_ip, val.dst_ip);
	bpf_printk(" src_port=%u, dst_port=%u\n\n",
		src_port, dst_port);

	struct filter_value *filter_val = bpf_map_lookup_elem(&filter_map, &socket_cookie);

	if (!filter_val)
		return REJECT;

	__u8 valid = 0;

	if (filter_val->src_ip == val.src_ip && filter_val->dst_ip == val.dst_ip && filter_val->src_port == val.src_port && filter_val->dst_port == val.dst_port && filter_val->allow == val.allow)
		valid = 1;

	if (valid)
		bpf_printk("+++ Packet is valid +++");
	else
		bpf_printk("--- Packet is invalid---");

	if (valid)
		return ACCEPT; // accept
	return REJECT; // reject
}

int filter_by_addr_port_ipv6(struct __sk_buff* skb)
{
	return 0; // reject
}

SEC("socket")
int filter_by_addr_port(struct __sk_buff* skb)
{
	struct iphdr ip;
	if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) < 0)
		return 0;
	
	switch (ip.version)
	{
	case 4:
		return filter_by_addr_port_ipv4(skb);
		break;
	case 6:
		return filter_by_addr_port_ipv6(skb);; // reject
		break;
	default:
		return 0; // reject
		break;
	}

}

char _license[] SEC("license") = "GPL";
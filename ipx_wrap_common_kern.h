#ifndef __IPX_WRAP_COMMON_KERN_H__
#define __IPX_WRAP_COMMON_KERN_H__

#define TC_ACT_UNSPEC (-1)
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

enum cb_mark {
	CB_MARK_NONE = 0, /* used to clear any mark */
	CB_MARK_BASE = 0x47744700,
	CB_MARK_F_IGN_INGRESS = (1 << 0), /* ignore this packet on interface
					     ingress */
	CB_MARK_F_IGN_EGRESS = (1 << 1), /* ignore this packet on interface
					    egress */
	CB_MARK_F_IGN_DEMUX = (1 << 2), /* ignore this packet on local
					   reception */
	CB_MARK_F_IGN_MUX = (1 << 3), /* ignore this packet on local
					 transmission */
	CB_MARK_F_HAS_SPX_CONN = (1 << 4), /* this packet has already been
					      matched to an SPX connection, the
					      connection key is attached */
	CB_MARK_F_REINJECTED_INGRESS = (1 << 5), /* this packet has been
						    reinjected into the ingress
						    path */
	CB_MARK_F_REINJECTED_EGRESS = (1 << 6), /* this packet has been
						   reinjected into the egress
						   path */
	IPX_TO_IPV6_REINJECT_MARK = (CB_MARK_BASE | CB_MARK_F_IGN_INGRESS |
			CB_MARK_F_IGN_DEMUX | CB_MARK_F_REINJECTED_INGRESS),
					/* The egress interface program marks
					   constructed IPv6 Neighbor
					   Advertisements with this before
					   reinjecting them into the ingress
					   path. The ingress interface program
					   is expected to let these packets
					   pass through. */
	IPX_TO_IPV6UDP_REINJECT_MARK = (CB_MARK_BASE | CB_MARK_F_IGN_INGRESS |
			CB_MARK_F_REINJECTED_INGRESS),
					/* After wrapping an IPX packet in IPv6
					   and UDP, the ingress interface
					   program reinjects it into the
					   ingress path. A packet marked with
					   this has to be allowed to pass
					   through the ingress interface
					   program. */
	SPX_TO_SCTP_MARK = (CB_MARK_BASE | CB_MARK_F_IGN_INGRESS |
			CB_MARK_F_IGN_DEMUX | CB_MARK_F_REINJECTED_INGRESS),
					/* If the SPX state machine creates an
					   SCTP packet (either by reflecting an
					   SCTP packet or by passing along a
					   modified SPX packet), it is marked
					   with this. The ingress interface
					   program is expected to let these
					   packets pass through. */
	SPX_INGRESS_MARK = (CB_MARK_BASE | CB_MARK_F_HAS_SPX_CONN),
					/* If an incoming SPX packet can be
					   matched to an SPX connection, it is
					   marked with this in the ingress path
					   and also has the connection key
					   attached. */
	SCTP_HEAD_REINJECT_MARK = (CB_MARK_BASE | CB_MARK_F_HAS_SPX_CONN |
			CB_MARK_F_REINJECTED_EGRESS)
					/* Set in the egress path, indicates
					   that this is a reinjected SCTP
					   packet. Required to match split up
					   SCTP chunks to an SPX connection.
					   The connection key is attached if
					   this is set. */
};

#define IS_CB_MARKED(mark) ((mark & CB_MARK_BASE) == CB_MARK_BASE)

struct bpf_cb_mark_info {
	union {
		__u32 cb[5];
		struct {
			enum cb_mark mark;
			struct spx_conn_key spx_conn_key;
		} __attribute__((packed));
	};
} __attribute__((packed));

_Static_assert(sizeof(struct bpf_cb_mark_info) == (sizeof(__u32) * 5),
		"bpf_cb_mark_info has invalid size");

#define SCTP_MAX_CHUNKSIZE 4096 // FIXME: this will do for our purposes but is
				// very ugly
#define SCTP_MAX_PKT_LEN (((MAX_DGRAM_LEN - (sizeof(struct ipv6hdr) + \
					sizeof(struct ethhdr))) / 4) * 4)
#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_IPX 0x8137

#ifdef NDEBUG
#define DBG_printk(...)
#else
#define DBG_printk(...) bpf_printk(__VA_ARGS__)
#endif

#define IPX_TC_MAX 16
#define IPX_PROP_TC_MAX 8

struct hdr_cursor {
	void *pos;
};

static __always_inline int parse_ethhdr(struct hdr_cursor *cur, void *data_end, struct
		ethhdr **ethhdr)
{
	struct ethhdr *eth = cur->pos;
	if (eth + 1 > data_end)
		return -1;

	cur->pos = eth + 1;
	*ethhdr = eth;

	return eth->h_proto;
}

static __always_inline int parse_ip6hdr(struct hdr_cursor *cur, void *data_end,
		struct ipv6hdr **ip6hdr)
{
	struct ipv6hdr *ip6h = cur->pos;
	if (ip6h + 1 > data_end)
		return -1;

	cur->pos = ip6h + 1;
	*ip6hdr = ip6h;

	return ip6h->nexthdr;
}

static __always_inline int parse_ipxhdr(struct hdr_cursor *cur, void *data_end,
		struct ipxhdr **ipxhdr)
{
	struct ipxhdr *ipxh = cur->pos;

	if (ipxh + 1 > data_end) {
		return -1;
	}

	int pktsize = (__u16) bpf_ntohs(ipxh->pktlen);
	/* hack so that the verifier knows this value's bounds */
	asm volatile("%0 &= 0xffff" : "=r"(pktsize) : "0"(pktsize));

	if (pktsize < sizeof(*ipxh)) {
		return -1;
	}

	cur->pos = ipxh + 1;
	*ipxhdr = ipxh;

	return ipxh->type;
}

static __always_inline int parse_udphdr(struct hdr_cursor *cur, void *data_end,
		struct udphdr **udphdr)
{
	struct udphdr *udph = cur->pos;

	if (udph + 1 > data_end)
		return -1;

	cur->pos = udph + 1;
	*udphdr = udph;

	int len = bpf_ntohs(udph->len) - sizeof(struct udphdr);
	if (len < 0)
		return -1;

	return len;
}

static __always_inline int parse_sctphdr(struct hdr_cursor *cur, void
		*data_end, struct sctphdr **sctphdr)
{
	struct sctphdr *sctph = cur->pos;

	if (sctph + 1 > data_end)
		return -1;

	cur->pos = sctph + 1;
	*sctphdr = sctph;

	return sizeof(struct sctphdr);
}

static __always_inline int parse_sctp_chunk(struct hdr_cursor *cur, void
		*data_end, struct sctp_chunkhdr **sctp_chunkhdr)
{
	struct sctp_chunkhdr *sctp_chunkh = cur->pos;

	if (sctp_chunkh + 1 > data_end)
		return -1;

	size_t len = bpf_ntohs(sctp_chunkh->length);
	/* hack so that the verifier knows this value's bounds */
	asm volatile("%0 &= 0xffff" : "=r"(len) : "0"(len));
	if (len > SCTP_MAX_CHUNKSIZE)
		return -1;

	int padding_bytes = (len % 4 == 0) ? 0 : (4 - (len % 4));
	size_t actual_len = len + padding_bytes;
	if (len < sizeof(struct sctp_chunkhdr))
		return -1;

	if (cur->pos + actual_len > data_end)
		return -1;

	cur->pos += actual_len;
	*sctp_chunkhdr = sctp_chunkh;

	return len;
}

static __always_inline bool is_ipx_in_ipv6(struct ipv6hdr *ip6h, void
		*data_end)
{
	if (ip6h->nexthdr != IPPROTO_UDP) {
		return false;
	}

	size_t len = bpf_ntohs(ip6h->payload_len);
	/* hack so that the verifier knows this value's bounds */
	asm volatile("%0 &= 0xffff" : "=r"(len) : "0"(len));

	size_t min_len = sizeof(struct udphdr) + sizeof(struct ipxhdr);
	if (len < min_len) {
		return false;
	}

	struct hdr_cursor cur;
	cur.pos = ip6h + 1;

	if (cur.pos + min_len > data_end) {
		return false;
	}

	struct udphdr *udph;
	if (parse_udphdr(&cur, data_end, &udph) < 0) {
		return false;
	}

	if (bpf_ntohs(udph->len) != len) {
		return false;
	}

	if (bpf_ntohs(udph->source) != IPX_IN_IPV6_PORT ||
			bpf_ntohs(udph->dest) != IPX_IN_IPV6_PORT)
	{
		return false;
	}

	return true;
}

static __always_inline bool is_valid_prop_pkt(const struct ipxhdr *ipxh, void
		*data_end)
{
	if (ipxh->type != PROP_PKT_TYPE) {
		return false;
	}

	if (ipxh->tc > IPX_PROP_TC_MAX) {
		return false;
	}

	if (bpf_ntohs(ipxh->pktlen) < (sizeof(struct ipxhdr) + (sizeof(__be32)
					* IPX_PROP_TC_MAX))) {
		return false;
	}

	if (((void *)(ipxh + 1)) + (sizeof(__be32) * IPX_PROP_TC_MAX) >
			data_end) {
		return false;
	}

	return true;
}

static __always_inline __s64 csum_del(__be32 *data, __u32 len, __s64 csum_diff)
{
	__u32 len_mult_4 = (len / 4) * 4;
	csum_diff = bpf_csum_diff(data, len_mult_4, NULL, 0, csum_diff);
	if (csum_diff < 0) {
		return -1;
	}

	__be32 rest = 0;
	int i;
	for (i = 0; i < (len - len_mult_4); i++) {
		rest |= ((__be32) *((__u8 *) (((void*) data) + len_mult_4 +
						i))) << (i * 8);
	}
	csum_diff = bpf_csum_diff(&rest, sizeof(__be32), NULL, 0, csum_diff);
	if (csum_diff < 0) {
		return -1;
	}

	return csum_diff;
}

static __always_inline __s64 csum_add(__be32 *data, __u32 len, __s64 csum_diff)
{
	__u32 len_mult_4 = (len / 4) * 4;
	csum_diff = bpf_csum_diff(NULL, 0, data, len_mult_4, csum_diff);
	if (csum_diff < 0) {
		return -1;
	}

	__be32 rest = 0;
	int i;
	for (i = 0; i < (len - len_mult_4); i++) {
		rest |= ((__be32) *((__u8 *) (((void*) data) + len_mult_4 +
						i))) << (i * 8);
	}
	csum_diff = bpf_csum_diff(NULL, 0, &rest, sizeof(__be32), csum_diff);
	if (csum_diff < 0) {
		return -1;
	}

	return csum_diff;
}

static __always_inline __s64 csum_del_ipxhdr(struct ipxhdr *ipxh, __s64
		csum_diff)
{
	return csum_del((__be32 *) ipxh, sizeof(struct ipxhdr), csum_diff);
}

static __always_inline __s64 csum_add_ipxhdr(struct ipxhdr *ipxh, __s64
		csum_diff)
{
	return csum_add((__be32 *) ipxh, sizeof(struct ipxhdr), csum_diff);
}

static __always_inline __s64 csum_del_spxhdr(struct spxhdr *spxh, __s64
		csum_diff)
{
	return csum_del((__be32 *) spxh, sizeof(struct spxhdr), csum_diff);
}

static __always_inline __s64 csum_add_spxhdr(struct spxhdr *spxh, __s64
		csum_diff)
{
	return csum_add((__be32 *) spxh, sizeof(struct spxhdr), csum_diff);
}

static __always_inline void set_mark(struct __sk_buff *skb, enum cb_mark mark)
{
	((struct bpf_cb_mark_info *) &(skb->cb[0]))->mark = mark;
}

static __always_inline int clear_mark_and_send(struct __sk_buff *skb, int
		out_ifidx)
{
	set_mark(skb, CB_MARK_NONE);
	return bpf_redirect(out_ifidx, 0);
}

static __always_inline int mark_clone_reinject_and_clear(struct __sk_buff *skb,
		enum cb_mark mark)
{
	set_mark(skb, mark);
	int ret = bpf_clone_redirect(skb, skb->ifindex, BPF_F_INGRESS);
	set_mark(skb, CB_MARK_NONE);
	return ret;
}

static __always_inline int mark_and_reinject(struct __sk_buff *skb, enum
		cb_mark mark)
{
	set_mark(skb, mark);
	return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}

static __always_inline int mark_and_pass_through(struct __sk_buff *skb, enum
		cb_mark mark)
{
	set_mark(skb, mark);
	return TC_ACT_UNSPEC;
}

static __always_inline bool ignore_skb(const struct __sk_buff *skb, enum
		cb_mark where)
{
	enum cb_mark cb_mark = ((struct bpf_cb_mark_info *)
			&(skb->cb[0]))->mark;
	if (!IS_CB_MARKED(cb_mark)) {
		return false;
	}

	if ((cb_mark & where) != 0) {
		return true;
	}

	return false;
}

#endif /* __IPX_WRAP_COMMON_KERN_H__ */

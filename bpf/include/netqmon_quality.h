// SPDX-License-Identifier: Apache-2.0
#ifndef NETQMON_QUALITY_H
#define NETQMON_QUALITY_H

const volatile __u8 quality_basic_enabled = 0;
const volatile __u8 quality_deep_enabled = 0;

struct quality_control {
    __u32 generation;
    __u32 salt;
    __u32 basic_mask;
    __u32 deep_mask;
    __u32 retransmit;
};
struct quality_packet {
    struct flow_key key;
    __u32 transport;
    __u32 length;
    __u32 ecn;
};
struct quality_event {
    __u64 time_ns;
    __u64 first_seen_ns;
    struct flow_key key;
    __u32 generation;
    __u32 sequence;
    __u32 acknowledgment;
    __u32 payload_bytes;
    __u32 question;
    __u16 transaction;
    __u8 flags;
    __u8 detail;
    __u32 reserved;
};
_Static_assert(sizeof(struct quality_event) == 88, "quality event size");
_Static_assert(__builtin_offsetof(struct quality_event, generation) == 60, "quality generation offset");
_Static_assert(__builtin_offsetof(struct quality_event, detail) == 83, "quality detail offset");
_Static_assert(sizeof(struct quality_control) == 20, "quality control size");

struct quality_track {
    __u64 until;
    __u32 generation;
    __u32 isn;
    __u32 deep;
    __u32 pending;
};
/* SYN-ACK lookup survives source NAT. Only user space can confirm the
 * client tuple with conntrack, so this index is never attribution evidence. */
struct quality_challenge {
    __u32 acknowledgment;
    __u8 server[16];
    __be16 port;
    __u8 family;
    __u8 pad;
};
struct quality_stats {
    __u64 eligible, admitted, excluded;
    __u64 map_drops, rate_drops, contention_drops, ring_drops;
    __u64 next_ns, next_unknown_rst_ns;
};
_Static_assert(sizeof(struct quality_stats) == 72, "quality stats ABI");
_Static_assert(__builtin_offsetof(struct quality_stats, next_ns) == 56, "quality counter prefix");
#define QUALITY_MAP(name, kind, count, key_t, value_t) \
struct { __uint(type, kind); __uint(max_entries, count); \
         __type(key, key_t); __type(value, value_t); } name SEC(".maps")
QUALITY_MAP(quality_control, BPF_MAP_TYPE_ARRAY, 1, __u32, struct quality_control);
QUALITY_MAP(quality_stats, BPF_MAP_TYPE_ARRAY, 1, __u32, struct quality_stats);
QUALITY_MAP(quality_packet, BPF_MAP_TYPE_PERCPU_ARRAY, 1, __u32, struct quality_packet);
QUALITY_MAP(quality_flows, BPF_MAP_TYPE_LRU_HASH, 4096, struct flow_key, struct quality_track);
QUALITY_MAP(quality_syn, BPF_MAP_TYPE_LRU_HASH, 2048, struct quality_challenge, struct quality_track);
#undef QUALITY_MAP
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} quality_events SEC(".maps");

static __always_inline void quality_prepare(struct flow_key *key, __u32 offset,
                                            __u32 length, __u32 ecn)
{
    if (!quality_basic_enabled)
        return;
    __u32 zero = 0;
    struct quality_packet *p = bpf_map_lookup_elem(&quality_packet, &zero);
    if (p) {
        p->key = *key;
        p->length = length;
        p->transport = offset;
        p->ecn = ecn;
    }
}

static __always_inline __u32 quality_hash(struct flow_key *key, __u32 salt)
{
    __u32 a = salt ^ key->source_port, b = salt ^ key->destination_port;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        a = (a ^ key->source_address[i]) * 16777619;
        b = (b ^ key->destination_address[i]) * 16777619;
    }
    a += b;
    a ^= a >> 16;
    a *= 0x7feb352d;
    return a ^ (a >> 15);
}

static __always_inline int quality_dns(__u8 *udp, __u8 *end, __u32 length,
                                       struct quality_event *e)
{
    if (netqmon_ntohs(e->key.source_port) != 53 &&
        netqmon_ntohs(e->key.destination_port) != 53)
        return 0;
    if (udp + 20 > end || length < 25)
        return 0;
    __u32 n = ((__u32)udp[4] << 8) | udp[5];
    if (n > length || n < 25 || udp[12] || udp[13] != 1 || (udp[10] & 0x78))
        return 0;
    int response = !!(udp[10] & 128);
    if (netqmon_ntohs(response ? e->key.source_port : e->key.destination_port) != 53)
        return 0;
    e->transaction = ((__u16)udp[8] << 8) | udp[9];
    e->flags = (udp[10] & 128) | (udp[11] & 15);
    __u32 hash = 2166136261U, remaining = 0;
    for (__u32 i = 20; i < 275; i++) {
        if (i + 5 > n || udp + i + 5 > end)
            return 0;
        __u8 ch = udp[i];
        hash = (hash ^ ch) * 16777619;
        if (remaining) {
            remaining--;
        } else if (!ch) {
#pragma unroll
            for (int j = 1; j <= 4; j++)
                hash = (hash ^ udp[i+j]) * 16777619;
            e->question = hash;
            return 1;
        } else if (ch <= 63) {
            remaining = ch;
        } else {
            return 0;
        }
    }
    return 0;
}

static __always_inline int quality_tcp(struct quality_event *e, struct quality_control *c,
                                       struct quality_stats *s, __u32 ecn, int linear)
{
    struct flow_key k = e->key;
    k.ifindex = k.hook = k.direction = 0;
    struct quality_track *t = bpf_map_lookup_elem(&quality_flows, &k);
    if (t && (t->generation != c->generation || t->until < e->time_ns))
        t = 0;
    if ((e->flags & 0x16) == 2) {
        if (!t || t->isn != e->sequence) {
            __sync_fetch_and_add(&s->eligible, 1);
            __u32 h = quality_hash(&k, c->salt);
            if (h & c->basic_mask) {
                if (t)
                    bpf_map_delete_elem(&quality_flows, &k);
                __sync_fetch_and_add(&s->excluded, 1);
                return 0;
            }
            struct quality_track init = {
                .generation = c->generation, .isn = e->sequence, .pending = 1,
                .deep = quality_deep_enabled && c->deep_mask && !(h & c->deep_mask),
                .until = e->time_ns + 30000000000ULL,
            };
            if (bpf_map_update_elem(&quality_flows, &k, &init, 0)) {
                __sync_fetch_and_add(&s->map_drops, 1);
                return 0;
            }
            struct quality_challenge challenge = {
                .acknowledgment = e->sequence + 1, .port = k.destination_port,
                .family = k.ip_version,
            };
            __builtin_memcpy(challenge.server, k.destination_address, 16);
            /* Fast Open servers may accept the SYN data or fall back to SYN-only. */
            if (e->payload_bytes) {
                challenge.acknowledgment += e->payload_bytes;
                if (bpf_map_update_elem(&quality_syn, &challenge, &init, 0))
                    __sync_fetch_and_add(&s->map_drops, 1);
                challenge.acknowledgment -= e->payload_bytes;
            }
            if (bpf_map_update_elem(&quality_syn, &challenge, &init, 0)) {
                bpf_map_delete_elem(&quality_flows, &k);
                __sync_fetch_and_add(&s->map_drops, 1);
                return 0;
            }
            __sync_fetch_and_add(&s->admitted, 1);
            t = bpf_map_lookup_elem(&quality_flows, &k);
        }
    } else if ((e->flags & 0x16) == 0x12) {
        struct quality_challenge challenge = {
            .acknowledgment = e->acknowledgment, .port = k.source_port,
            .family = k.ip_version,
        };
        __builtin_memcpy(challenge.server, k.source_address, 16);
        t = bpf_map_lookup_elem(&quality_syn, &challenge);
        if (!t || t->generation != c->generation || t->until < e->time_ns)
            return 0;
        if (t->deep) {
            struct quality_track reply = *t;
            reply.pending = 0;
            if (bpf_map_update_elem(&quality_flows, &k, &reply, 0))
                __sync_fetch_and_add(&s->map_drops, 1);
        }
    } else if (e->flags & 4) {
        /* A refused connection can reply with RST+ACK before any SYN-ACK.
         * Preserve that evidence across NAT. Bound unsolicited resets before
         * they can consume the shared event budget or ring. */
        if (!t && (e->flags & 16)) {
            struct quality_challenge challenge = {
                .acknowledgment = e->acknowledgment, .port = k.source_port,
                .family = k.ip_version,
            };
            __builtin_memcpy(challenge.server, k.source_address, 16);
            t = bpf_map_lookup_elem(&quality_syn, &challenge);
            if (t && (t->generation != c->generation || t->until < e->time_ns))
                t = 0;
        }
        if (!t) {
            __u64 old = s->next_unknown_rst_ns;
            if (old > e->time_ns || __sync_val_compare_and_swap(
                    &s->next_unknown_rst_ns, old, e->time_ns + 100000000) != old) {
                __sync_fetch_and_add(&s->excluded, 1);
                return 0;
            }
        }
    } else {
        if (!t)
            return 0;
        if ((e->flags & 16) && t->pending)
            t->pending = 0;
        else if (!t->deep || (!(e->flags & 0xc1) && !e->detail && ecn != 3 &&
                 !(c->retransmit && e->payload_bytes)))
            return 0;
    }
    if (quality_deep_enabled && t && t->deep) {
        e->detail |= 2 | (ecn << 2);
        if (linear && c->retransmit)
            e->detail |= 16;
        if (!(e->flags & 2))
            t->until = e->time_ns + 60000000000ULL;
    } else {
        e->detail = 0;
        e->flags &= 0x3f;
    }
    return 1;
}

static __always_inline void quality_emit(struct __sk_buff *skb)
{
    if (!quality_basic_enabled)
        return;
    __u32 zero = 0;
    struct quality_packet *p = bpf_map_lookup_elem(&quality_packet, &zero);
    struct quality_control *c = bpf_map_lookup_elem(&quality_control, &zero);
    struct quality_stats *s = bpf_map_lookup_elem(&quality_stats, &zero);
    if (!p || !s || !c || !c->generation || !p->transport)
        return;
    __u8 *end = (void *)(long)skb->data_end, *data = (void *)(long)skb->data;
    __u32 off = p->transport;
    if (off > 16384 || p->length > 65535 || off + p->length > skb->len)
        return;
    __u8 *l4 = data + off;
    struct quality_event e = {.key = p->key, .time_ns = bpf_ktime_get_ns(),
                              .generation = c->generation};
    if (p->key.protocol == IPPROTO_TCP) {
        struct tcp_header_prefix *tcp = (void *)l4;
        if (l4 + 20 > end)
            return;
        __u32 len = (tcp->data_offset_reserved >> 4) * 4;
        if (len < 20 || len > p->length || l4 + len > end)
            return;
        e.sequence = __builtin_bswap32(tcp->sequence);
        e.acknowledgment = __builtin_bswap32(tcp->acknowledgment);
        e.flags = tcp->flags;
        e.detail = !tcp->window;
        e.payload_bytes = p->length - len;
        if (!quality_tcp(&e, c, s, p->ecn, end - data == skb->len && skb->len <= 1518))
            return;
    } else if (p->key.protocol != IPPROTO_UDP || !quality_dns(l4, end, p->length, &e)) {
        return;
    }
    __u64 old = s->next_ns, base = e.time_ns > 255000000 ? e.time_ns - 255000000 : 0;
    __u64 next = (old > base ? old : base) + 1000000;
    if (old > e.time_ns) {
        __sync_fetch_and_add(&s->rate_drops, 1);
        return;
    }
    if (__sync_val_compare_and_swap(&s->next_ns, old, next) != old) {
        __sync_fetch_and_add(&s->contention_drops, 1);
        return;
    }
    struct flow_value *v = bpf_map_lookup_elem(&flow_map, &e.key);
    if (v)
        e.first_seen_ns = v->first_seen_ns;
    struct quality_event *out = bpf_ringbuf_reserve(&quality_events, sizeof(e), 0);
    if (!out) {
        __sync_fetch_and_add(&s->ring_drops, 1);
        return;
    }
    *out = e;
    bpf_ringbuf_submit(out, 0);
}
#endif

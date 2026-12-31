// SPDX-License-Identifier: Apache-2.0
#include "netqmon_bpf.h"

#ifdef NETQMON_QOS_PATH_PROBE
#include "netqmon_qos_path_probe.h"
#endif
#ifdef NETQMON_QOS_POC
#include "netqmon_qos_poc.h"
#endif
#ifdef NETQMON_QOS_PRIORITY
#include "netqmon_qos_priority.h"
#endif

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_value);
} flow_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_FLOW_VERDICT_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct flow_key);
    __type(value, struct flow_verdict);
} flow_verdict_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct endpoint_block_key);
    __type(value, struct flow_verdict);
} endpoint_blocks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct policy_drop_key);
    __type(value, struct policy_drop_value);
} policy_drop_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} observed_ifindexes SEC(".maps");

/* TC sees an IP header rather than an Ethernet header on RAW IP devices. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} l3_ifindexes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, DNS_RING_BUFFER_SIZE);
} dns_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, DHCP_RING_BUFFER_SIZE);
} dhcp_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, DISCOVERY_RING_BUFFER_SIZE);
} discovery_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dns_drop_count SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, SAMPLE_RING_BUFFER_SIZE);
} sample_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct flow_key);
    __type(value, struct sample_budget);
} sample_budgets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 5);
    __type(key, __u32);
    __type(value, __u64);
} sample_counters SEC(".maps");

volatile const __u8 sample_enabled = 1;
volatile const __u32 sample_max_packets_per_direction = 4;
volatile const __u32 sample_max_bytes_per_packet = 1024;
volatile const __u32 sample_max_bytes_per_flow = 4096;
volatile struct flow_policy_state flow_policy_state = {};

static __always_inline struct flow_verdict *active_flow_verdict(
    const struct flow_key *key)
{
    struct flow_verdict *verdict;
    __u64 now;

    verdict = bpf_map_lookup_elem(&flow_verdict_map, key);
    if (!verdict)
        return 0;
    now = bpf_ktime_get_ns();
    if (verdict->expires_monotonic_ns <= now ||
        (flow_policy_state.generation &&
         verdict->policy_generation != flow_policy_state.generation)) {
        bpf_map_delete_elem(&flow_verdict_map, key);
        return 0;
    }
    return verdict;
}

static __always_inline __u64 record_flow(struct flow_key *key,
                                         __u32 packet_length,
                                         __u8 tcp_flags);

static __always_inline void record_policy_drop(const __u8 policy_identity_hash[16],
                                                const __u8 client_mac[6],
                                                __u32 packet_length)
{
    struct policy_drop_key key = {};
    struct policy_drop_value initial = {};
    struct policy_drop_value *counter;

    __builtin_memcpy(key.policy_identity_hash, policy_identity_hash,
                     sizeof(key.policy_identity_hash));
    __builtin_memcpy(key.client_mac, client_mac, sizeof(key.client_mac));
    counter = bpf_map_lookup_elem(&policy_drop_counters, &key);
    if (!counter) {
        bpf_map_update_elem(&policy_drop_counters, &key, &initial, BPF_NOEXIST);
        counter = bpf_map_lookup_elem(&policy_drop_counters, &key);
    }
    if (counter) {
        __sync_fetch_and_add(&counter->packets, 1);
        __sync_fetch_and_add(&counter->bytes, packet_length);
    }
}

struct flow_policy_packet {
    __u32 length;
    __u32 ifindex;
    __u32 mark;
    __u32 priority;
    __u8 ethernet_addresses[12];
};

static __always_inline void apply_fallback_shape_mark(struct flow_policy_packet *packet, __u32 tag)
{
    if (tag > 0 && tag <= NETQMON_APPLICATION_MARK_MAX_TAG)
        packet->mark = (packet->mark & ~NETQMON_APPLICATION_MARK_MASK) |
                       ((tag << NETQMON_APPLICATION_MARK_SHIFT) & NETQMON_APPLICATION_MARK_MASK);
}

static __always_inline int record_blocked_flow(struct flow_key *key,
                                              struct flow_verdict *verdict, __u32 length)
{
    record_flow(key, length, 0);
    record_policy_drop(verdict->policy_identity_hash, verdict->policy_client_mac, length);
    return TC_ACT_SHOT;
}

/* Keep policy verification independent of the parser's branches, but pass only
 * ordinary memory. Global skb arguments require kernel BTF context metadata
 * that is absent on some OpenWrt kernels ("btf_vmlinux is malformed"). */
NETQMON_BPF_SUBPROGRAM int evaluate_flow_policy(
    struct flow_policy_packet *packet, struct flow_key *key)
{
    /* Older verifiers do not accept a global subprogram's generic memory
     * argument as a map key. Copy the bounded BTF argument onto our stack. */
    struct flow_key local_key;
    if (!packet || !key)
        return TC_ACT_OK;
    __builtin_memcpy(&local_key, key, sizeof(local_key));
    key = &local_key;
    struct flow_verdict *verdict = active_flow_verdict(key);

    if (!verdict) {
        struct endpoint_block_key endpoint = {};
        endpoint.ip_version = key->ip_version;
        endpoint.protocol = key->protocol;
        if (key->hook == NETQMON_HOOK_INGRESS) {
            endpoint.remote_port = key->destination_port;
            __builtin_memcpy(endpoint.client_address, key->source_address, 16);
            __builtin_memcpy(endpoint.remote_address, key->destination_address, 16);
            __builtin_memcpy(endpoint.client_mac, packet->ethernet_addresses + 6, 6);
        } else {
            endpoint.remote_port = key->source_port;
            __builtin_memcpy(endpoint.client_address, key->destination_address, 16);
            __builtin_memcpy(endpoint.remote_address, key->source_address, 16);
            __builtin_memcpy(endpoint.client_mac, packet->ethernet_addresses, 6);
        }
        verdict = bpf_map_lookup_elem(&endpoint_blocks, &endpoint);
        if (!verdict)
            return TC_ACT_OK;
        if (verdict->expires_monotonic_ns <= bpf_ktime_get_ns() ||
            verdict->policy_generation != flow_policy_state.generation) {
            bpf_map_delete_elem(&endpoint_blocks, &endpoint);
            return TC_ACT_OK;
        }
    }

    if (verdict->verdict == NETQMON_VERDICT_SHAPE) {
#ifdef NETQMON_QOS_PRIORITY
        __u32 ifindex = packet->ifindex;
        __u32 zero = 0;
        __u32 *priority_ifb = bpf_map_lookup_elem(&qos_priority_ifb, &zero);
        if (priority_ifb && *priority_ifb) {
            if (bpf_map_lookup_elem(&qos_priority_roots, &ifindex)) {
                __u32 major = verdict->policy_tag >> 16;
                __u32 minor = verdict->policy_tag & 0xffff;
                if (((key->hook == NETQMON_HOOK_INGRESS &&
                      major == NETQMON_QOS_UPLOAD_MAJOR) ||
                     (key->hook == NETQMON_HOOK_EGRESS &&
                      major == NETQMON_QOS_DOWNLOAD_MAJOR)) &&
                    minor >= NETQMON_QOS_APPLICATION_FIRST &&
                    minor <= NETQMON_QOS_APPLICATION_LAST)
                    packet->priority = verdict->policy_tag;
            }
            return TC_ACT_OK;
        }
#endif
        apply_fallback_shape_mark(packet, verdict->policy_tag);
        return TC_ACT_OK;
    }
    if (verdict->verdict != NETQMON_VERDICT_BLOCK)
        return TC_ACT_OK;

    return record_blocked_flow(key, verdict, packet->length);
}

/* Static preserves the caller's skb type without kernel BTF; noinline keeps
 * the packet snapshot off the parser's already crowded stack. */
static NETQMON_BPF_SUBPROGRAM int apply_flow_policy(
    struct __sk_buff *skb, struct flow_key *key, const __u8 *source_mac)
{
    struct flow_policy_packet packet = {
        .length = skb->len,
        .ifindex = skb->ifindex,
        .mark = skb->mark,
        .priority = skb->priority,
    };
    /* The parser supplies a verified Ethernet address pair, or zeroes for
     * RAW IP. Copy it so the global helper never receives a packet pointer. */
    __builtin_memcpy(packet.ethernet_addresses, source_mac - 6,
                     sizeof(packet.ethernet_addresses));
    int action = evaluate_flow_policy(&packet, key);
    skb->mark = packet.mark;
    skb->priority = packet.priority;
    return action;
}

static __always_inline void record_dns_drop(void)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&dns_drop_count, &key);

    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline void sample_count(__u32 index, __u64 amount)
{
    __u64 *counter = bpf_map_lookup_elem(&sample_counters, &index);
    if (counter)
        __sync_fetch_and_add(counter, amount);
}

/* Keep this helper static so the verifier propagates the caller's skb context
   without kernel BTF; retain noinline to limit the inlined parser stack. */
static NETQMON_BPF_SUBPROGRAM int NETQMON_SAMPLE_BODY(struct __sk_buff *skb,
                                      struct flow_key *key, __u32 network_offset,
                                      __u32 original_length)
{
    struct flow_key canonical;
    struct sample_budget initial = {};
    struct sample_budget *budget;
    struct flow_value *flow_value;
    struct sample_event *event;
    __u64 now;
    __u32 direction = 0;
    __u64 length = original_length;
    __u32 previous;
    __u32 max_bytes = sample_max_bytes_per_flow;
    __u32 max_packets = sample_max_packets_per_direction;

    if (!key)
        return 0;
    canonical = *key;
    canonical.ifindex = 0;
    canonical.hook = 0;
    if (!sample_enabled || !length)
        return 0;
    if (!max_bytes || max_bytes > SAMPLE_MAX_BYTES_PER_FLOW ||
        !max_packets || max_packets > SAMPLE_MAX_PACKETS_PER_DIRECTION)
        return 0;
    if (length > sample_max_bytes_per_packet)
        length = sample_max_bytes_per_packet;
    if (length > SAMPLE_MAX_PAYLOAD_LENGTH)
        length = SAMPLE_MAX_PAYLOAD_LENGTH;
    if (!length)
        return 0;

#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (key->source_address[i] < key->destination_address[i])
            break;
        if (key->source_address[i] > key->destination_address[i]) {
            direction = 1;
            break;
        }
        if (i == 15 && key->source_port > key->destination_port)
            direction = 1;
    }
    canonical.direction = 0;
    if (direction) {
        __builtin_memcpy(canonical.source_address, key->destination_address, 16);
        __builtin_memcpy(canonical.destination_address, key->source_address, 16);
        canonical.source_port = key->destination_port;
        canonical.destination_port = key->source_port;
    }
    now = bpf_ktime_get_ns();
    initial.first_seen_ns = now;
    initial.last_seen_ns = now;
    budget = bpf_map_lookup_elem(&sample_budgets, &canonical);
    if (!budget) {
        bpf_map_update_elem(&sample_budgets, &canonical, &initial, BPF_NOEXIST);
        budget = bpf_map_lookup_elem(&sample_budgets, &canonical);
        if (!budget) {
            sample_count(NETQMON_SAMPLE_COUNTER_SAMPLE_DROPS, 1);
            sample_count(NETQMON_SAMPLE_COUNTER_DROPPED_SAMPLE_BYTES, length);
            return 0;
        }
    }
    budget->last_seen_ns = now;
    if (budget->packets_seen[direction] >= max_packets || budget->bytes_seen >= max_bytes)
        return 0;
    previous = __sync_fetch_and_add(&budget->packets_seen[direction], 1);
    if (previous >= max_packets)
        return 0;
    previous = __sync_fetch_and_add(&budget->bytes_seen, length);
    if (previous >= max_bytes)
        return 0;
    if (length > max_bytes - previous)
        length = max_bytes - previous;
    asm volatile("" : "+r"(length));
    if (!length || length > SAMPLE_MAX_PAYLOAD_LENGTH)
        return 0;
    /* Preserve the checked range explicitly for older BPF verifiers. */
    length = ((length - 1) & (SAMPLE_MAX_PAYLOAD_LENGTH - 1)) + 1;
    event = bpf_ringbuf_reserve(&sample_events, sizeof(*event), 0);
    if (!event) {
        sample_count(NETQMON_SAMPLE_COUNTER_SAMPLE_DROPS, 1);
        sample_count(NETQMON_SAMPLE_COUNTER_DROPPED_SAMPLE_BYTES, length);
        return 0;
    }
    event->key = *key;
    event->timestamp_ns = now;
    event->first_seen_ns = budget->first_seen_ns;
    flow_value = bpf_map_lookup_elem(&flow_map, key);
    event->flow_first_seen_ns = flow_value ? flow_value->first_seen_ns
                                            : budget->first_seen_ns;
    event->original_length = original_length;
    event->captured_length = length;
    event->reserved = 0;
    __u64 read_length = length;
    asm volatile("%0 += -1; %0 &= %1; %0 += 1"
                 : "+r"(read_length) : "i"(SAMPLE_MAX_PAYLOAD_LENGTH - 1) : "memory");
    if (!read_length || read_length > SAMPLE_MAX_PAYLOAD_LENGTH) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }
    if (bpf_skb_load_bytes(skb, network_offset, event->payload, read_length) != 0) {
        bpf_ringbuf_discard(event, 0);
        sample_count(NETQMON_SAMPLE_COUNTER_SAMPLE_DROPS, 1);
        sample_count(NETQMON_SAMPLE_COUNTER_DROPPED_SAMPLE_BYTES, length);
        return 0;
    }
    if (__sync_val_compare_and_swap(&budget->sampled, 0, 1) == 0)
        sample_count(NETQMON_SAMPLE_COUNTER_SAMPLED_FLOWS, 1);
    sample_count(NETQMON_SAMPLE_COUNTER_SAMPLED_BYTES, length);
    sample_count(NETQMON_SAMPLE_COUNTER_SUBMITTED_EVENTS, 1);
    bpf_ringbuf_submit(event, 0);
    return 0;
}

#include "netqmon_quality.h"
int netqmon_quality_ingress(struct __sk_buff *skb);
int netqmon_quality_egress(struct __sk_buff *skb);
/* MIPS32 JITs cannot compile BPF-to-BPF calls. Tail calls keep policy,
 * observation, sampling and QoS verification independent without disabling
 * any packet features. This scratch value is private to the current CPU. */
enum packet_stage {
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    STAGE_SAMPLE_INGRESS,
    STAGE_SAMPLE_EGRESS,
    STAGE_OBSERVE_INGRESS,
    STAGE_OBSERVE_EGRESS,
    STAGE_FINISH_INGRESS,
    STAGE_FINISH_EGRESS,
#endif
    STAGE_QUALITY_INGRESS,
    STAGE_QUALITY_EGRESS,
    STAGE_COUNT,
};
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
int netqmon_observe_ingress(struct __sk_buff *skb);
int netqmon_observe_egress(struct __sk_buff *skb);
int netqmon_finish_ingress(struct __sk_buff *skb);
int netqmon_finish_egress(struct __sk_buff *skb);
int netqmon_sample_ingress(struct __sk_buff *skb);
int netqmon_sample_egress(struct __sk_buff *skb);
struct packet_stage_context {
    struct flow_key key;
    __u32 network_offset;
    __u32 original_length;
    __u32 policy_only;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct packet_stage_context);
} packet_context SEC(".maps");
#else
#define packet_stages quality_stages
#endif
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, STAGE_COUNT);
    __type(value, __u32);
    __type(key, __u32);
    __array(values, int (void *));
} packet_stages SEC(".maps") = {
    .values = {[STAGE_QUALITY_INGRESS] = (void *)&netqmon_quality_ingress,
               [STAGE_QUALITY_EGRESS] = (void *)&netqmon_quality_egress,
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
               [STAGE_SAMPLE_INGRESS] = (void *)&netqmon_sample_ingress,
               [STAGE_SAMPLE_EGRESS] = (void *)&netqmon_sample_egress,
               [STAGE_OBSERVE_INGRESS] = (void *)&netqmon_observe_ingress,
               [STAGE_OBSERVE_EGRESS] = (void *)&netqmon_observe_egress,
               [STAGE_FINISH_INGRESS] = (void *)&netqmon_finish_ingress,
               [STAGE_FINISH_EGRESS] = (void *)&netqmon_finish_egress,
#endif
              },
};
static void (*bpf_tail_call)(void *ctx, void *map, __u32 index) = (void *)12;
static __always_inline void quality_reset(void)
{
    if (quality_basic_enabled) {
        __u32 zero = 0;
        struct quality_packet *p = bpf_map_lookup_elem(&quality_packet, &zero);
        if (p)
            p->transport = 0;
    }
}

static __always_inline void quality_dispatch(struct __sk_buff *skb, int action, __u32 stage)
{
    if (quality_basic_enabled && action == TC_ACT_OK)
        bpf_tail_call(skb, &packet_stages, stage);
}

#ifdef NETQMON_BPF_NO_SUBPROGRAMS
static __always_inline int maybe_capture_sample(struct __sk_buff *skb,
    struct flow_key *key, __u32 network_offset, __u32 original_length)
{
    if (!sample_enabled)
        return 0;
    __u32 zero = 0;
    struct packet_stage_context *ctx = bpf_map_lookup_elem(&packet_context, &zero);
    if (!ctx)
        return 0;
    ctx->key = *key;
    ctx->network_offset = network_offset;
    ctx->original_length = original_length;
    bpf_tail_call(skb, &packet_stages, key->hook == NETQMON_HOOK_EGRESS
                  ? STAGE_SAMPLE_EGRESS : STAGE_SAMPLE_INGRESS);
    return 0;
}

#endif

static NETQMON_BPF_SUBPROGRAM void maybe_capture_dns(struct __sk_buff *skb,
                                                        struct udp_header *udp,
                                                        const __u8 *client_address,
                                                        __u8 ip_version,
                                                        __u32 payload_offset)
{
    struct dns_event *event;
    void *data_end = (void *)(long)skb->data_end;
    __u32 available;
    __u64 capture_length;
    __u16 udp_length;
    __u8 truncated = 0;

    if ((void *)(udp + 1) > data_end || netqmon_ntohs(udp->source) != DNS_PORT)
        return;

    udp_length = netqmon_ntohs(udp->length);
    if (udp_length < sizeof(struct udp_header))
        return;
    capture_length = udp_length - sizeof(struct udp_header);
    available = (__u32)((__u8 *)data_end - (__u8 *)(udp + 1));
    if (capture_length > available) {
        capture_length = available;
        truncated = 1;
    }
    asm volatile("" : "+r"(capture_length));
    if (capture_length == 0)
        return;
    if (capture_length > DNS_MAX_PAYLOAD_LENGTH) {
        capture_length = DNS_MAX_PAYLOAD_LENGTH;
        truncated = 1;
    }
    /* Preserve 1..512 while making the range explicit to older verifiers. */
    capture_length = ((capture_length - 1) &
                      (DNS_MAX_PAYLOAD_LENGTH - 1)) + 1;

    event = bpf_ringbuf_reserve(&dns_events, sizeof(*event), 0);
    if (!event) {
        record_dns_drop();
        return;
    }

    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp_ns = bpf_ktime_get_ns();
    event->ifindex = skb->ifindex;
    event->packet_length = skb->len;
    event->payload_length = capture_length;
    event->ip_version = ip_version;
    event->truncated = truncated;
    if (ip_version == 4)
        __builtin_memcpy(event->client_address, client_address, 4);
    else
        __builtin_memcpy(event->client_address, client_address, 16);

    __u64 read_length = capture_length;
    asm volatile("%0 += -1; %0 &= %1; %0 += 1"
                 : "+r"(read_length) : "i"(DNS_MAX_PAYLOAD_LENGTH - 1) : "memory");
    if (!read_length || read_length > DNS_MAX_PAYLOAD_LENGTH) {
        bpf_ringbuf_discard(event, 0);
        return;
    }
    if (bpf_skb_load_bytes(skb, payload_offset, event->payload,
                           read_length) != 0) {
        bpf_ringbuf_discard(event, 0);
        record_dns_drop();
        return;
    }
    bpf_ringbuf_submit(event, 0);
}

#define SUBMIT_DHCP_EVENT(LEN)                                                \
    do {                                                                      \
        struct dhcp_event *event =                                            \
            bpf_ringbuf_reserve(&dhcp_events, sizeof(*event), 0);             \
        if (!event)                                                           \
            return;                                                           \
        __builtin_memset(event, 0, sizeof(*event));                           \
        event->timestamp_ns = bpf_ktime_get_ns();                             \
        event->ifindex = skb->ifindex;                                        \
        event->packet_length = skb->len;                                      \
        event->payload_length = (LEN);                                        \
        __u64 read_length = (LEN);                                            \
        asm volatile("%0 += -1; %0 &= 1023; %0 += 1"                          \
                     : "+r"(read_length) : : "memory");                       \
        if (!read_length || read_length > DHCP_MAX_PAYLOAD_LENGTH) {          \
            bpf_ringbuf_discard(event, 0);                                    \
            return;                                                           \
        }                                                                     \
        if (bpf_skb_load_bytes(skb, payload_offset, event->payload,           \
                               read_length) != 0) {                           \
            bpf_ringbuf_discard(event, 0);                                    \
            return;                                                           \
        }                                                                     \
        bpf_ringbuf_submit(event, 0);                                         \
        return;                                                               \
    } while (0)

static __always_inline void maybe_capture_dhcp(struct __sk_buff *skb,
                                        struct udp_header *udp,
                                        __u32 payload_offset,
                                        __u32 available)
{
    __u16 source;
    __u16 destination;
    __u64 capture_length = available;
    asm volatile("" : "+r"(capture_length));

    if ((void *)(udp + 1) > (void *)(long)skb->data_end)
        return;
    source = netqmon_ntohs(udp->source);
    destination = netqmon_ntohs(udp->destination);
    if (!((source == DHCP_CLIENT_PORT && destination == DHCP_SERVER_PORT) ||
          (source == DHCP_SERVER_PORT && destination == DHCP_CLIENT_PORT)))
        return;
    __u32 udp_length = netqmon_ntohs(udp->length);
    if (udp_length <= sizeof(*udp)) return;
    if (capture_length > udp_length - sizeof(*udp)) capture_length = udp_length - sizeof(*udp);
    if (capture_length == 0)
        return;
    if (capture_length > DHCP_MAX_PAYLOAD_LENGTH)
        capture_length = DHCP_MAX_PAYLOAD_LENGTH;

    SUBMIT_DHCP_EVENT(capture_length);
}

#define SUBMIT_DISCOVERY_EVENT(LEN)                                           \
    do {                                                                      \
        struct discovery_event *event =                                       \
            bpf_ringbuf_reserve(&discovery_events, sizeof(*event), 0);        \
        if (!event)                                                           \
            return;                                                           \
        event->timestamp_ns = bpf_ktime_get_ns();                             \
        event->ifindex = skb->ifindex;                                        \
        event->packet_length = skb->len;                                      \
        event->original_payload_length = udp_length - sizeof(*udp);           \
        event->captured_payload_length = (LEN);                                \
        event->truncated = (LEN) < event->original_payload_length;             \
        event->ip_version = ip_version;                                       \
        event->source_port = udp->source;                                     \
        event->destination_port = udp->destination;                           \
        __builtin_memset(event->source_address, 0, sizeof(event->source_address)); \
        __builtin_memcpy(event->source_mac, source_mac, 6);                   \
        if (ip_version == 4)                                                  \
            __builtin_memcpy(event->source_address, source_address, 4);       \
        else                                                                  \
            __builtin_memcpy(event->source_address, source_address, 16);      \
        __u64 read_length = (LEN);                                            \
        asm volatile("%0 += -1; %0 &= 2047; %0 += 1"                          \
                     : "+r"(read_length) : : "memory");                       \
        if (!read_length || read_length > DISCOVERY_MAX_PAYLOAD_LENGTH) {     \
            bpf_ringbuf_discard(event, 0);                                    \
            return;                                                           \
        }                                                                     \
        if (bpf_skb_load_bytes(skb, payload_offset, event->payload,           \
                               read_length) != 0) {                           \
            bpf_ringbuf_discard(event, 0);                                    \
            return;                                                           \
        }                                                                     \
        bpf_ringbuf_submit(event, 0);                                         \
        return;                                                               \
    } while (0)

struct http_capture_ctx {
    __u32 transport_offset;
    __u32 transport_available;
    __u8 ip_version;
    __u8 source_mac[6];
    __u8 source_address[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct http_capture_ctx);
} http_ctx_map SEC(".maps");

/* The caller fills a per-CPU context so the noinline HTTP helper below
   stays within the five-argument BPF-to-BPF call limit while the inlined
   ingress path adds only a map lookup to its stack frame. */
static __always_inline struct http_capture_ctx *http_capture_context(
    __u32 transport_offset, __u32 transport_available, __u8 ip_version,
    const void *source_address, const void *source_mac)
{
    __u32 zero = 0;
    struct http_capture_ctx *ctx =
        bpf_map_lookup_elem(&http_ctx_map, &zero);
    if (!ctx)
        return 0;
    ctx->transport_offset = transport_offset;
    ctx->transport_available = transport_available;
    ctx->ip_version = ip_version;
    __builtin_memcpy(ctx->source_mac, source_mac, 6);
    __builtin_memset(ctx->source_address, 0, sizeof(ctx->source_address));
    if (ip_version == 4)
        __builtin_memcpy(ctx->source_address, source_address, 4);
    else
        __builtin_memcpy(ctx->source_address, source_address, 16);
    return ctx;
}

#define SUBMIT_DISCOVERY_TCP_EVENT(LEN, TCP)                                  \
    do {                                                                      \
        struct discovery_event *event =                                       \
            bpf_ringbuf_reserve(&discovery_events, sizeof(*event), 0);       \
        if (!event)                                                           \
            return;                                                           \
        event->timestamp_ns = bpf_ktime_get_ns();                             \
        event->ifindex = skb->ifindex;                                        \
        event->packet_length = skb->len;                                      \
        event->original_payload_length = available;                           \
        event->captured_payload_length = (LEN);                               \
        event->truncated = (LEN) < event->original_payload_length;           \
        event->ip_version = ctx->ip_version;                                   \
        event->source_port = (TCP)->source;                                   \
        event->destination_port = (TCP)->destination;                         \
        __builtin_memset(event->source_address, 0, sizeof(event->source_address)); \
        __builtin_memcpy(event->source_mac, ctx->source_mac, 6);             \
        if (ctx->ip_version == 4)                                             \
            __builtin_memcpy(event->source_address, ctx->source_address, 4); \
        else                                                                  \
            __builtin_memcpy(event->source_address, ctx->source_address, 16);\
        __u64 read_length = (LEN);                                            \
        asm volatile("%0 += -1; %0 &= 2047; %0 += 1"                          \
                     : "+r"(read_length) : : "memory");                       \
        if (!read_length || read_length > DISCOVERY_MAX_PAYLOAD_LENGTH) {     \
            bpf_ringbuf_discard(event, 0);                                    \
            return;                                                           \
        }                                                                     \
        if (bpf_skb_load_bytes(skb, payload_offset, event->payload,           \
                               read_length) != 0) {                           \
            bpf_ringbuf_discard(event, 0);                                    \
            return;                                                           \
        }                                                                     \
        bpf_ringbuf_submit(event, 0);                                         \
        return;                                                               \
    } while (0)

static __always_inline void maybe_capture_discovery(struct __sk_buff *skb,
                                       struct udp_header *udp,
                                       __u32 payload_offset, __u32 available,
                                       const __u8 *source_address,
                                       const __u8 *source_mac, __u8 ip_version)
{
    __u16 source;
    __u16 destination;
    __u64 capture_length = available;
    /* Keep a 64-bit range check with ALU32 enabled, including older verifiers. */
    asm volatile("" : "+r"(capture_length));

    if ((void *)(udp + 1) > (void *)(long)skb->data_end)
        return;
    source = netqmon_ntohs(udp->source);
    destination = netqmon_ntohs(udp->destination);
    if (!(source == MDNS_PORT || destination == MDNS_PORT ||
          source == SSDP_PORT || destination == SSDP_PORT ||
          (source == DHCP6_CLIENT_PORT && destination == DHCP6_SERVER_PORT)))
        return;
    __u32 udp_length = netqmon_ntohs(udp->length);
    if (udp_length <= sizeof(*udp))
        return;
    if (capture_length > udp_length - sizeof(*udp))
        capture_length = udp_length - sizeof(*udp);
    if (capture_length == 0)
        return;
    if (capture_length > DISCOVERY_MAX_PAYLOAD_LENGTH)
        capture_length = DISCOVERY_MAX_PAYLOAD_LENGTH;
    SUBMIT_DISCOVERY_EVENT(capture_length);
}

NETQMON_BPF_SUBPROGRAM static void maybe_capture_http_discovery(
    struct __sk_buff *skb, struct tcp_header_prefix *tcp,
    struct http_capture_ctx *ctx)
{
    __u32 data_offset;
    __u32 payload_offset;
    __u32 available;
    __u8 method[4];
    __u32 capture_length;

    if ((__u8 *)tcp + 14 > (__u8 *)(long)skb->data_end)
        return;
    if (netqmon_ntohs(tcp->destination) != HTTP_PORT)
        return;
    data_offset = ((__u32)tcp->data_offset_reserved) >> 2;
    if (data_offset < 14)
        return;
    if (ctx->transport_available <= data_offset)
        return;
    available = ctx->transport_available - data_offset;
    payload_offset = ctx->transport_offset + data_offset;
    if (available < sizeof(method))
        return;
    if (bpf_skb_load_bytes(skb, payload_offset, method, sizeof(method)) != 0)
        return;
    if (!(('G' == method[0] && 'E' == method[1] && 'T' == method[2] &&
           ' ' == method[3]) ||
          ('P' == method[0] && 'O' == method[1] && 'S' == method[2] &&
           'T' == method[3]) ||
          ('H' == method[0] && 'E' == method[1] && 'A' == method[2] &&
           'D' == method[3]) ||
          ('P' == method[0] && 'U' == method[1] && 'T' == method[2] &&
           ' ' == method[3]) ||
          ('P' == method[0] && 'A' == method[1] && 'T' == method[2] &&
           'C' == method[3]) ||
          ('D' == method[0] && 'E' == method[1] && 'L' == method[2] &&
           'E' == method[3]) ||
          ('O' == method[0] && 'P' == method[1] && 'T' == method[2] &&
           'I' == method[3]) ||
          ('C' == method[0] && 'O' == method[1] && 'N' == method[2] &&
           'N' == method[3])))
        return;
    capture_length = available;
    if (capture_length > DISCOVERY_MAX_PAYLOAD_LENGTH)
        capture_length = DISCOVERY_MAX_PAYLOAD_LENGTH;
    SUBMIT_DISCOVERY_TCP_EVENT(capture_length, tcp);
}

static __always_inline __u64 update_flow_value(struct flow_value *value,
                                        __u32 packet_length, __u64 now,
                                        __u8 tcp_flags)
{
    __u64 previous = __sync_fetch_and_add(&value->packets, 1);
    __sync_fetch_and_add(&value->bytes, packet_length);
    value->last_seen_ns = now;
    if (tcp_flags && (value->tcp_flags & tcp_flags) != tcp_flags)
        __sync_fetch_and_or(&value->tcp_flags, tcp_flags);
    return previous + 1;
}

static __always_inline __u64 record_flow(struct flow_key *key, __u32 packet_length,
                                  __u8 tcp_flags)
{
    __u64 now = bpf_ktime_get_ns();
    struct flow_value *existing = bpf_map_lookup_elem(&flow_map, key);
    struct flow_value initial = {
        .packets = 1,
        .bytes = packet_length,
        .first_seen_ns = now,
        .last_seen_ns = now,
        .tcp_flags = tcp_flags,
    };

    if (existing) {
        return update_flow_value(existing, packet_length, now, tcp_flags);
    }

    if (bpf_map_update_elem(&flow_map, key, &initial, BPF_NOEXIST) != 0) {
        existing = bpf_map_lookup_elem(&flow_map, key);
        if (existing)
            return update_flow_value(existing, packet_length, now, tcp_flags);
    }
    return 1;
}

static __always_inline __u8 read_tcp_flags(__u8 *cursor, void *data_end)
{
    struct tcp_header_prefix *tcp = (void *)cursor;

    if (cursor + 14 > (__u8 *)data_end)
        return 0;
    return tcp->flags;
}

static __always_inline int parse_ipv4(struct __sk_buff *skb, __u8 *cursor,
                                void *data_end, __u32 ifindex,
                                __u32 packet_length, __u32 network_offset,
                                __u8 hook,
                                const __u8 *source_mac, int policy_only)
{
    struct flow_key key = {};
    struct ipv4_header *ipv4 = (void *)cursor;
    struct transport_ports *ports;
    __u16 fragment_offset;
    __u8 tcp_flags = 0;
    __u8 ihl;

    if ((void *)(ipv4 + 1) > data_end)
        return TC_ACT_OK;
    if ((ipv4->version_ihl >> 4) != 4)
        return TC_ACT_OK;

    ihl = (ipv4->version_ihl & 0x0F) * 4;
    if (ihl < sizeof(*ipv4) || cursor + ihl > (__u8 *)data_end)
        return TC_ACT_OK;
    if (ipv4->protocol != IPPROTO_TCP && ipv4->protocol != IPPROTO_UDP &&
        ipv4->protocol != IPPROTO_ESP && ipv4->protocol != IPPROTO_GRE)
        return TC_ACT_OK;

    key.ip_version = 4;
    key.protocol = ipv4->protocol;
    key.hook = hook;
    key.ifindex = ifindex;
    __builtin_memcpy(key.source_address, &ipv4->source, sizeof(ipv4->source));
    __builtin_memcpy(key.destination_address, &ipv4->destination,
                     sizeof(ipv4->destination));

    fragment_offset = netqmon_ntohs(ipv4->fragment_offset);
    if ((fragment_offset & IPV4_FRAGMENT_OFFSET_MASK) == 0) {
        if (key.protocol == IPPROTO_ESP || key.protocol == IPPROTO_GRE) {
            if (NETQMON_POLICY_ONLY(policy_only))
                return TC_ACT_OK;
            __u64 flow_packets = record_flow(&key, packet_length, 0);
            if (sample_enabled &&
                flow_packets <= sample_max_packets_per_direction)
                maybe_capture_sample(skb, &key, network_offset,
                                     netqmon_ntohs(ipv4->total_length));
            return TC_ACT_OK;
        }
        ports = (void *)(cursor + ihl);
        if ((void *)(ports + 1) > data_end)
            return TC_ACT_OK;
        key.source_port = ports->source;
        key.destination_port = ports->destination;
        if (NETQMON_CHECK_POLICY(policy_only)) {
            int action = apply_flow_policy(skb, &key, source_mac);
            if (action != TC_ACT_OK) {
                return action;
            }
        }
        if (NETQMON_POLICY_ONLY(policy_only))
            return TC_ACT_OK;
        if (key.protocol == IPPROTO_TCP) {
            tcp_flags = read_tcp_flags(cursor + ihl, data_end);
            if (netqmon_ntohs(key.destination_port) == HTTP_PORT) {
                struct http_capture_ctx *http_ctx = http_capture_context(
                    network_offset + ihl,
                    packet_length > network_offset + ihl
                        ? packet_length - network_offset - ihl
                        : 0,
                    4, &ipv4->source, source_mac);
                if (http_ctx)
                    maybe_capture_http_discovery(
                        skb, (struct tcp_header_prefix *)(cursor + ihl),
                        http_ctx);
            }
        } else {
            __u32 payload_offset = network_offset + ihl +
                                   sizeof(struct udp_header);
            __u32 available = packet_length > payload_offset
                                  ? packet_length - payload_offset
                                  : 0;

            maybe_capture_dns(skb, (struct udp_header *)(cursor + ihl),
                              (__u8 *)&ipv4->destination, 4,
                              network_offset + ihl + sizeof(struct udp_header));
            maybe_capture_dhcp(skb, (struct udp_header *)(cursor + ihl),
                               payload_offset, available);
            maybe_capture_discovery(skb, (struct udp_header *)(cursor + ihl),
                                    payload_offset, available,
                                    (__u8 *)&ipv4->source, source_mac, 4);
        }
    }

    if (NETQMON_POLICY_ONLY(policy_only))
        return TC_ACT_OK;

    __u64 flow_packets = record_flow(&key, packet_length, tcp_flags);
    if (!(fragment_offset & 0x3fff) && netqmon_ntohs(ipv4->total_length) >= ihl)
        quality_prepare(&key, network_offset + ihl,
                        netqmon_ntohs(ipv4->total_length) - ihl, ipv4->dscp_ecn & 3);
    if (sample_enabled &&
        flow_packets <= sample_max_packets_per_direction &&
        (fragment_offset & IPV4_FRAGMENT_OFFSET_MASK) == 0 &&
        netqmon_ntohs(ipv4->total_length) >= ihl)
        maybe_capture_sample(skb, &key, network_offset, netqmon_ntohs(ipv4->total_length));
    return TC_ACT_OK;
}

enum {
    IPV6_EXTENSION_LENGTH_MASK = 0xfff,
    IPV6_EXTENSION_NONFIRST_FRAGMENT = 0x1000,
};

/* A global scalar-only helper lets the verifier check header kinds once,
 * independently of the packet pointer and policy state at each unrolled step.
 * The MIPS32 build inlines it to keep its stages free of BPF-to-BPF calls. */
NETQMON_BPF_SUBPROGRAM __u32 ipv6_extension_step(__u32 protocol, __u32 length,
                                                 __u32 fragment_offset)
{
    if (protocol == IPPROTO_FRAGMENT)
        return sizeof(struct ipv6_fragment_header) |
            ((fragment_offset & IPV6_FRAGMENT_OFFSET_MASK)
                ? IPV6_EXTENSION_NONFIRST_FRAGMENT : 0);
    if (protocol == IPPROTO_HOPOPTS ||
        protocol == IPPROTO_ROUTING ||
        protocol == IPPROTO_DSTOPTS)
        return (length + 1) * 8;
    if (protocol == IPPROTO_AH)
        return (length + 2) * 4;
    return 0;
}

static __always_inline int parse_ipv6(struct __sk_buff *skb, __u8 *cursor,
                                void *data_end, __u32 ifindex,
                                __u32 packet_length, __u32 network_offset,
                                __u8 hook,
                                const __u8 *source_mac, int policy_only)
{
    struct flow_key key = {};
    struct ipv6_header *ipv6 = (void *)cursor;
    __u8 can_parse_transport = 1;
    __u8 next_header;
    __u32 transport_offset;

    if ((void *)(ipv6 + 1) > data_end)
        return TC_ACT_OK;
    if ((ipv6->version_traffic_class >> 4) != 6)
        return TC_ACT_OK;

    key.ip_version = 6;
    key.hook = hook;
    key.ifindex = ifindex;
    __builtin_memcpy(key.source_address, ipv6->source, sizeof(ipv6->source));
    __builtin_memcpy(key.destination_address, ipv6->destination,
                     sizeof(ipv6->destination));

    cursor += sizeof(*ipv6);
    transport_offset = network_offset + sizeof(*ipv6);
    next_header = ipv6->next_header;

#pragma unroll
    for (int index = 0; index < IPV6_MAX_EXTENSION_HEADERS; index++) {
        if (next_header == IPPROTO_TCP || next_header == IPPROTO_UDP) {
            struct transport_ports *ports = (void *)cursor;

            key.protocol = next_header;
            if ((void *)(ports + 1) <= data_end) {
                key.source_port = ports->source;
                key.destination_port = ports->destination;
                if (NETQMON_CHECK_POLICY(policy_only)) {
                    int action = apply_flow_policy(skb, &key, source_mac);
                    if (action != TC_ACT_OK) {
                        return action;
                    }
                }
                if (NETQMON_POLICY_ONLY(policy_only))
                    return TC_ACT_OK;
            }
            if (next_header == IPPROTO_UDP) {
                __u32 payload_offset = transport_offset +
                                       sizeof(struct udp_header);
                __u32 available = packet_length > payload_offset
                                      ? packet_length - payload_offset
                                      : 0;

                maybe_capture_dns(skb, (struct udp_header *)cursor,
                                  ipv6->destination, 6,
                                  transport_offset + sizeof(struct udp_header));
                maybe_capture_discovery(skb, (struct udp_header *)cursor,
                                        payload_offset, available, ipv6->source,
                                        source_mac, 6);
            } else if (next_header == IPPROTO_TCP) {
                if (netqmon_ntohs(key.destination_port) == HTTP_PORT) {
                    struct http_capture_ctx *http_ctx = http_capture_context(
                        transport_offset,
                        packet_length > transport_offset
                            ? packet_length - transport_offset
                            : 0,
                        6, ipv6->source, source_mac);
                    if (http_ctx)
                        maybe_capture_http_discovery(
                            skb, (struct tcp_header_prefix *)cursor, http_ctx);
                }
            }
            __u64 flow_packets = record_flow(
                &key, packet_length,
                next_header == IPPROTO_TCP ? read_tcp_flags(cursor, data_end) : 0);
            __u32 ip_end = network_offset + sizeof(*ipv6) + netqmon_ntohs(ipv6->payload_length);
            /* Extension chains can contain fragments. Keep them out of quality
             * without adding parser states to the call-free verifier path. */
            quality_prepare(&key, ipv6->next_header == next_header ? transport_offset : 0,
                            ip_end - transport_offset, (ipv6->flow_label[0] >> 4) & 3);
            if (sample_enabled &&
                flow_packets <= sample_max_packets_per_direction)
                maybe_capture_sample(
                    skb, &key, network_offset,
                    sizeof(*ipv6) + netqmon_ntohs(ipv6->payload_length));
            return TC_ACT_OK;
        }

        /* All supported headers are at least eight bytes. The first four
         * supply the next protocol, length and optional fragment offset. */
        if (cursor + 4 > (__u8 *)data_end)
            break;
        __u32 step = ipv6_extension_step(next_header, cursor[1],
                                         ((__u16)cursor[2] << 8) | cursor[3]);
        __u32 extension_length = step & IPV6_EXTENSION_LENGTH_MASK;
        if (!extension_length || cursor + extension_length > (__u8 *)data_end)
            break;
        next_header = cursor[0];
        cursor += extension_length;
        transport_offset += extension_length;
        if (step & IPV6_EXTENSION_NONFIRST_FRAGMENT) {
            can_parse_transport = 0;
            break;
        }
    }

    if (NETQMON_POLICY_ONLY(policy_only))
        return TC_ACT_OK;

    key.protocol = next_header;
    if (can_parse_transport &&
        (next_header == IPPROTO_TCP || next_header == IPPROTO_UDP)) {
        struct transport_ports *ports = (void *)cursor;

        if ((void *)(ports + 1) <= data_end) {
            key.source_port = ports->source;
            key.destination_port = ports->destination;
        }
        if (next_header == IPPROTO_UDP)
            maybe_capture_dns(skb, (struct udp_header *)cursor,
                              ipv6->destination, 6,
                              transport_offset + sizeof(struct udp_header));
    }
    record_flow(&key, packet_length,
                can_parse_transport && next_header == IPPROTO_TCP
                    ? read_tcp_flags(cursor, data_end)
                    : 0);
    return TC_ACT_OK;
}

static __always_inline int parse_packet(struct __sk_buff *skb, void *data,
                                         void *data_end, __u32 ifindex,
                                         __u32 packet_length, __u8 hook,
                                         int policy_only)
{
    struct ethernet_header *ethernet = data;
    __u8 *cursor;
    __u32 cursor_offset;
    __u16 ethernet_protocol;

    if (bpf_map_lookup_elem(&l3_ifindexes, &ifindex)) {
        __u8 *ip = data;
        __u8 ethernet_addresses[12] = {};

        if (ip + 1 > (__u8 *)data_end)
            return TC_ACT_OK;
        if ((*ip >> 4) == 4)
            return parse_ipv4(skb, ip, data_end, ifindex, packet_length,
                              0, hook, ethernet_addresses + 6, policy_only);
        if ((*ip >> 4) == 6)
            return parse_ipv6(skb, ip, data_end, ifindex, packet_length,
                              0, hook, ethernet_addresses + 6, policy_only);
        return TC_ACT_OK;
    }

    if ((void *)(ethernet + 1) > data_end)
        return TC_ACT_OK;

    cursor = data + sizeof(*ethernet);
    cursor_offset = sizeof(*ethernet);
    ethernet_protocol = netqmon_ntohs(ethernet->protocol);

#pragma unroll
    for (int index = 0; index < MAX_VLAN_HEADERS; index++) {
        struct vlan_header *vlan;

        if (ethernet_protocol != ETH_P_8021Q &&
            ethernet_protocol != ETH_P_8021AD)
            break;
        vlan = (void *)cursor;
        if ((void *)(vlan + 1) > data_end)
            return TC_ACT_OK;
        ethernet_protocol = netqmon_ntohs(vlan->encapsulated_protocol);
        cursor += sizeof(*vlan);
        cursor_offset += sizeof(*vlan);
    }

    if (ethernet_protocol == ETH_P_8021Q ||
        ethernet_protocol == ETH_P_8021AD)
        return TC_ACT_OK;

    if (ethernet_protocol == ETH_P_IP)
        return parse_ipv4(skb, cursor, data_end, ifindex, packet_length,
                          cursor_offset, hook, ethernet->source, policy_only);
    if (ethernet_protocol == ETH_P_IPV6)
        return parse_ipv6(skb, cursor, data_end, ifindex, packet_length,
                          cursor_offset, hook, ethernet->source, policy_only);
    return TC_ACT_OK;
}

#ifdef NETQMON_QOS_PRIORITY
/* Keep skb helpers static so context verification does not require kernel BTF.
 * Policy verdict first, priority only for accepted packets, then observation. */
static NETQMON_BPF_SUBPROGRAM int qos_priority_finish_egress(struct __sk_buff *skb, int action)
{
    if (action == TC_ACT_OK) {
#ifdef NETQMON_QOS_POC
        qos_poc_egress(skb);
#endif
        action = qos_priority_egress(skb);
    }
#ifdef NETQMON_QOS_PATH_PROBE
    qos_path_observe(skb, NETQMON_HOOK_EGRESS);
#endif
    return action;
}
#endif

#ifdef NETQMON_BPF_NO_SUBPROGRAMS
static __always_inline int tail_call_or_drop(struct __sk_buff *skb, int action, __u32 slot)
{
    if (action != TC_ACT_OK)
        return action;
    bpf_tail_call(skb, &packet_stages, slot);
    return TC_ACT_SHOT;
}
#endif

static __always_inline int finish_ingress(struct __sk_buff *skb, int action)
{
#ifdef NETQMON_QOS_PRIORITY
    if (action == TC_ACT_OK) {
        int priority_action = qos_priority_ingress(skb);
        if (priority_action != TC_ACT_OK)
            return priority_action;
    }
#endif
#ifdef NETQMON_QOS_POC
    if (action == TC_ACT_OK)
        return qos_poc_ingress(skb);
#endif
    return action;
}

static __always_inline int is_observed_bridge_master(__u32 ifindex)
{
    __u8 *kind = bpf_map_lookup_elem(&observed_ifindexes, &ifindex);
    return kind && *kind == 2;
}

SEC("tc")
int netqmon_ingress(struct __sk_buff *skb)
{
    quality_reset();
#ifdef NETQMON_QOS_PATH_PROBE
    qos_path_observe(skb, NETQMON_HOOK_INGRESS);
#endif
    int policy_only = is_observed_bridge_master(skb->ifindex);
    if (policy_only && !flow_policy_state.enabled) {
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
        return tail_call_or_drop(skb, TC_ACT_OK, STAGE_FINISH_INGRESS);
#else
        return finish_ingress(skb, TC_ACT_OK);
#endif
    }
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    __u32 zero = 0;
    struct packet_stage_context *ctx = bpf_map_lookup_elem(&packet_context, &zero);
    if (!ctx)
        return TC_ACT_SHOT;
    ctx->policy_only = policy_only;
    int action = parse_packet(skb, data, data_end, skb->ifindex, skb->len,
                              NETQMON_HOOK_INGRESS, NETQMON_PARSE_POLICY);
    if (action == TC_ACT_OK && !ctx->policy_only)
        bpf_tail_call(skb, &packet_stages, STAGE_OBSERVE_INGRESS);
    return tail_call_or_drop(skb, action, STAGE_FINISH_INGRESS);
#else
    int action = parse_packet(skb, data, data_end, skb->ifindex, skb->len,
                              NETQMON_HOOK_INGRESS, policy_only);
    if (!policy_only)
        quality_dispatch(skb, action, STAGE_QUALITY_INGRESS);
    return finish_ingress(skb, action);
#endif
}

static __always_inline int should_account_egress(struct __sk_buff *skb)
{
    __u32 ingress_ifindex = skb->ingress_ifindex;
    return !ingress_ifindex ||
        !bpf_map_lookup_elem(&observed_ifindexes, &ingress_ifindex);
}

#ifdef NETQMON_QOS_PRIORITY
NETQMON_BPF_SUBPROGRAM
static int apply_policy_egress(struct __sk_buff *skb)
#else
SEC("tc")
int netqmon_egress(struct __sk_buff *skb)
#endif
{
#if defined(NETQMON_QOS_POC) && !defined(NETQMON_QOS_PRIORITY)
    qos_poc_egress(skb);
#endif
#if defined(NETQMON_QOS_PATH_PROBE) && !defined(NETQMON_QOS_PRIORITY)
    qos_path_observe(skb, NETQMON_HOOK_EGRESS);
#endif
    /* This hook is a duplicate observation: the packet already entered an
     * observed interface, so that ingress hook accounted its bytes and TCP
     * flags. Do not record flags again here. This FlowKey differs by hook,
     * ifindex and possibly NAT, so a second entry would not carry the
     * accounted direction's lifecycle evidence and would double count. */
    quality_reset();
    int policy_only = !should_account_egress(skb) || is_observed_bridge_master(skb->ifindex);
    if (policy_only) {
        if (!flow_policy_state.enabled)
            return TC_ACT_OK;
#ifdef NETQMON_QOS_PRIORITY
        if (qos_priority_upload_classid_valid(skb->priority))
            return TC_ACT_OK;
#endif
    }

#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    __u32 zero = 0;
    struct packet_stage_context *ctx = bpf_map_lookup_elem(&packet_context, &zero);
    if (!ctx)
        return TC_ACT_SHOT;
    ctx->policy_only = policy_only;
#endif
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    int action = parse_packet(skb, data, data_end, skb->ifindex, skb->len,
                              NETQMON_HOOK_EGRESS, NETQMON_PARSE_POLICY);
    if (action == TC_ACT_OK && !ctx->policy_only)
        bpf_tail_call(skb, &packet_stages, STAGE_OBSERVE_EGRESS);
#else
    int action = parse_packet(skb, data, data_end, skb->ifindex, skb->len,
                              NETQMON_HOOK_EGRESS, policy_only);
#ifndef NETQMON_QOS_PRIORITY
    quality_dispatch(skb, action, STAGE_QUALITY_EGRESS);
#endif
#endif
    return action;
}

#ifdef NETQMON_QOS_PRIORITY
SEC("tc")
int netqmon_egress(struct __sk_buff *skb)
{
    int action = apply_policy_egress(skb);
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    return tail_call_or_drop(skb, action, STAGE_FINISH_EGRESS);
#else
    quality_dispatch(skb, action, STAGE_QUALITY_EGRESS);
    return qos_priority_finish_egress(skb, action);
#endif
}
#endif

#ifdef NETQMON_BPF_NO_SUBPROGRAMS
SEC("tc")
int netqmon_observe_ingress(struct __sk_buff *skb)
{
    int action = parse_packet(skb, (void *)(long)skb->data, (void *)(long)skb->data_end,
                             skb->ifindex, skb->len, NETQMON_HOOK_INGRESS, NETQMON_PARSE_OBSERVE);
    quality_dispatch(skb, action, STAGE_QUALITY_INGRESS);
    return tail_call_or_drop(skb, action, STAGE_FINISH_INGRESS);
}

SEC("tc")
int netqmon_observe_egress(struct __sk_buff *skb)
{
    int action = parse_packet(skb, (void *)(long)skb->data, (void *)(long)skb->data_end,
                             skb->ifindex, skb->len, NETQMON_HOOK_EGRESS, NETQMON_PARSE_OBSERVE);
    quality_dispatch(skb, action, STAGE_QUALITY_EGRESS);
#ifdef NETQMON_QOS_PRIORITY
    return tail_call_or_drop(skb, action, STAGE_FINISH_EGRESS);
#else
    return action;
#endif
}

SEC("tc")
int netqmon_sample_ingress(struct __sk_buff *skb)
{
    __u32 zero = 0;
    struct packet_stage_context *ctx = bpf_map_lookup_elem(&packet_context, &zero);
    if (ctx)
        capture_sample_body(skb, &ctx->key, ctx->network_offset, ctx->original_length);
    quality_dispatch(skb, TC_ACT_OK, STAGE_QUALITY_INGRESS);
    return tail_call_or_drop(skb, TC_ACT_OK, STAGE_FINISH_INGRESS);
}

SEC("tc")
int netqmon_sample_egress(struct __sk_buff *skb)
{
    __u32 zero = 0;
    struct packet_stage_context *ctx = bpf_map_lookup_elem(&packet_context, &zero);
    if (ctx)
        capture_sample_body(skb, &ctx->key, ctx->network_offset, ctx->original_length);
    quality_dispatch(skb, TC_ACT_OK, STAGE_QUALITY_EGRESS);
#ifdef NETQMON_QOS_PRIORITY
    return tail_call_or_drop(skb, TC_ACT_OK, STAGE_FINISH_EGRESS);
#else
    return TC_ACT_OK;
#endif
}

SEC("tc")
int netqmon_finish_ingress(struct __sk_buff *skb)
{
    return finish_ingress(skb, TC_ACT_OK);
}

SEC("tc")
int netqmon_finish_egress(struct __sk_buff *skb)
{
#ifdef NETQMON_QOS_PRIORITY
    return qos_priority_finish_egress(skb, TC_ACT_OK);
#else
    return TC_ACT_OK;
#endif
}
#endif

SEC("tc")
int netqmon_quality_ingress(struct __sk_buff *skb)
{
    quality_emit(skb);
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    return tail_call_or_drop(skb, TC_ACT_OK, STAGE_FINISH_INGRESS);
#else
    return finish_ingress(skb, TC_ACT_OK);
#endif
}

SEC("tc")
int netqmon_quality_egress(struct __sk_buff *skb)
{
    quality_emit(skb);
#ifdef NETQMON_QOS_PRIORITY
#ifdef NETQMON_BPF_NO_SUBPROGRAMS
    return tail_call_or_drop(skb, TC_ACT_OK, STAGE_FINISH_EGRESS);
#else
    return qos_priority_finish_egress(skb, TC_ACT_OK);
#endif
#else
    return TC_ACT_OK;
#endif
}

SEC("tc")
int netqmon_attach_probe(struct __sk_buff *skb)
{
    (void)skb;
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";

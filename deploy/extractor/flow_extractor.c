#include <pcap.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/time.h>
#include <arpa/inet.h>
#ifdef __linux__
#include <sys/socket.h>
#include <linux/if_packet.h>
#endif

#define MAX_ACTIVE_FLOWS 4096
#define FLOW_TIMEOUT_US INT64_C(120000000)
#define SECOND_US INT64_C(1000000)
#define LIVE_START_CAP 16384
#define LIVE_SUMMARY_CAP 16384
#define MULTI_MAX_INTERFACES 8
#define MULTI_MAX_HANDLES (MULTI_MAX_INTERFACES * 2)
#define MULTI_QUEUE_CAP 16384
#define MULTI_SNAPLEN 256
#ifndef MULTI_CAPTURE_BUFFER
#define MULTI_CAPTURE_BUFFER (3 * 1024 * 1024)
#endif

typedef struct {
    uint32_t ip;
    uint16_t port;
} Endpoint;

typedef struct {
    Endpoint src, dst;
    uint8_t protocol, flags;
    uint32_t payload, header;
    int64_t ts;
} Packet;

typedef struct {
    uint64_t packets, bytes, headers;
    uint32_t min, max;
    int64_t last_ts, iat_min;
} Direction;

typedef struct {
    int active;
    int window_ready;
    int forward_fin_seen;
    size_t event_slot;
    Endpoint src, dst;
    uint8_t protocol;
    int64_t first_ts, last_ts, iat_min, iat_max;
    uint32_t first_payload, min_payload, max_payload;
    Direction fwd, bwd;
    uint64_t fin, syn, rst, psh, ack;
    size_t w10_flows, w60_flows, w60_dports, w60_dsts;
} Flow;

static Flow active[MAX_ACTIVE_FLOWS];
static Flow *completed;
static size_t completed_count, completed_capacity;
static size_t single_packet_count;

typedef struct {
    int64_t second;
    uint32_t src, dst;
    uint16_t port;
    int status; /* 0 unresolved, 1 included, -1 excluded */
} StartEvent;

typedef struct {
    uint32_t src;
    int used;
    size_t flows10, flows60, ports60, dsts60;
} WindowSummary;

static int live_mode;
static volatile sig_atomic_t live_stop;
static int64_t live_second = -1;
static int64_t window_second = -1;
static int64_t finalized_second = -1;
static StartEvent history[LIVE_START_CAP];
static size_t history_head, history_count;
static Flow pending[MAX_ACTIVE_FLOWS];
static size_t pending_count, live_emitted;
static WindowSummary summary_cache[LIVE_SUMMARY_CAP];
static unsigned char seen_ports[65536];
static uint32_t seen_dsts[LIVE_START_CAP];

static void output_flow(const Flow *f);
static int compare_u32(const void *a, const void *b);

static int register_start(Flow *f)
{
    if (history_count == LIVE_START_CAP)
        return 0;
    size_t pos = (history_head + history_count) % LIVE_START_CAP;
    history[pos] = (StartEvent){
        f->first_ts / SECOND_US, f->src.ip, f->dst.ip, f->dst.port, 0
    };
    f->event_slot = pos;
    history_count++;
    return 1;
}

static WindowSummary *summarize_source(uint32_t src)
{
    size_t pos = (size_t)(src * UINT32_C(2654435761)) & (LIVE_SUMMARY_CAP - 1);
    while (summary_cache[pos].used && summary_cache[pos].src != src)
        pos = (pos + 1) & (LIVE_SUMMARY_CAP - 1);
    WindowSummary *s = &summary_cache[pos];
    if (s->used)
        return s;

    s->used = 1;
    s->src = src;
    memset(seen_ports, 0, sizeof(seen_ports));
    size_t dst_count = 0;
    for (size_t i = 0; i < history_count; ++i) {
        const StartEvent *e = &history[(history_head + i) % LIVE_START_CAP];
        if (e->status != 1 || e->src != src ||
            e->second <= window_second - 60 || e->second > window_second)
            continue;
        s->flows60++;
        if (e->second > window_second - 10) s->flows10++;
        if (!seen_ports[e->port]) {
            seen_ports[e->port] = 1;
            s->ports60++;
        }
        seen_dsts[dst_count++] = e->dst;
    }
    qsort(seen_dsts, dst_count, sizeof(seen_dsts[0]), compare_u32);
    for (size_t i = 0; i < dst_count; ++i)
        if (i == 0 || seen_dsts[i] != seen_dsts[i - 1]) s->dsts60++;
    return s;
}

static void set_live_windows(Flow *f)
{
    WindowSummary *s = summarize_source(f->src.ip);
    f->w10_flows = s->flows10;
    f->w60_flows = s->flows60;
    f->w60_dports = s->ports60;
    f->w60_dsts = s->dsts60;
    f->window_ready = 1;
}

static void emit_live(const Flow *f)
{
    output_flow(f);
    live_emitted++;
}

/* A start can contribute only after the flow qualifies for CSV output.
 * Delay a window until all earlier starts and its own second are settled. */
static int finalize_ready_windows(int end_of_input)
{
    if (live_second < 0) return 1;
    int64_t ready_through = end_of_input ? live_second : live_second - 1;
    for (size_t i = 0; i < history_count; ++i) {
        const StartEvent *e = &history[(history_head + i) % LIVE_START_CAP];
        if (e->status == 0 && e->second <= ready_through) {
            ready_through = e->second - 1;
            break;
        }
    }
    if (ready_through <= finalized_second) return 1;

    for (size_t i = 0; i < history_count; ++i) {
        const StartEvent *e = &history[(history_head + i) % LIVE_START_CAP];
        if (e->second > ready_through) break;
        if (e->second <= finalized_second) continue;
        window_second = e->second;
        memset(summary_cache, 0, sizeof(summary_cache));
        for (size_t j = 0; j < MAX_ACTIVE_FLOWS; ++j) {
            Flow *f = &active[j];
            if (f->active && !f->window_ready && f->first_ts / SECOND_US == window_second)
                set_live_windows(f);
        }
        size_t kept = 0;
        for (size_t j = 0; j < pending_count; ++j) {
            Flow *f = &pending[j];
            if (f->first_ts / SECOND_US == window_second) {
                set_live_windows(f);
                emit_live(f);
            } else {
                if (kept != j) pending[kept] = *f;
                kept++;
            }
        }
        pending_count = kept;
        finalized_second = window_second;
    }
    finalized_second = ready_through;
    while (history_count && history[history_head].second <= ready_through - 60) {
        history_head = (history_head + 1) % LIVE_START_CAP;
        history_count--;
    }
    return !ferror(stdout);
}

static uint16_t be16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void ip_string(uint32_t ip, char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u", (unsigned)(ip >> 24),
             (unsigned)((ip >> 16) & 255), (unsigned)((ip >> 8) & 255),
             (unsigned)(ip & 255));
}

static int parse_packet(const struct pcap_pkthdr *h,
                        const unsigned char *data, Packet *p)
{
    if (h->caplen < 34 || be16(data + 12) != 0x0800)
        return 0;

    const unsigned char *ip = data + 14;
    unsigned ihl = (ip[0] & 15u) * 4u;
    unsigned total = be16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < 20 || total < ihl ||
        h->caplen < 14 + ihl || h->len < 14 + total ||
        (be16(ip + 6) & 0x3fff))
        return 0;

    unsigned offset = 14 + ihl;
    unsigned length = total - ihl;
    const unsigned char *l4 = data + offset;

    memset(p, 0, sizeof(*p));
    p->protocol = ip[9];
    if (p->protocol == 6) {
        if (length < 20 || h->caplen < offset + 20)
            return 0;
        p->header = (l4[12] >> 4) * 4u;
        if (p->header < 20 || length < p->header ||
            h->caplen < offset + p->header)
            return 0;
        p->payload = length - p->header;
        p->flags = l4[13];
    } else if (p->protocol == 17) {
        if (length < 8 || h->caplen < offset + 8)
            return 0;
        unsigned udp_length = be16(l4 + 4);
        if (udp_length < 8 || udp_length > length)
            return 0;
        p->header = 8;
        p->payload = udp_length - 8;
    } else {
        return 0;
    }

    p->src.ip = be32(ip + 12);
    p->dst.ip = be32(ip + 16);
    p->src.port = be16(l4);
    p->dst.port = be16(l4 + 2);
    p->ts = (int64_t)h->ts.tv_sec * SECOND_US + h->ts.tv_usec;
    return 1;
}

static int same_endpoint(Endpoint a, Endpoint b)
{
    return a.ip == b.ip && a.port == b.port;
}

static int forward(const Flow *f, const Packet *p)
{
    return same_endpoint(f->src, p->src) && same_endpoint(f->dst, p->dst);
}

static Flow *find_flow(const Packet *p)
{
    for (size_t i = 0; i < MAX_ACTIVE_FLOWS; ++i) {
        Flow *f = &active[i];
        if (f->active && f->protocol == p->protocol &&
            (forward(f, p) || (same_endpoint(f->src, p->dst) &&
                               same_endpoint(f->dst, p->src))))
            return f;
    }
    return NULL;
}

typedef struct {
    Endpoint src, dst;
    int64_t first_ts;
    uint8_t protocol;
    int used;
} TimeoutDirection;

static TimeoutDirection timeout_dirs[MAX_ACTIVE_FLOWS];
static size_t direction_evictions;

static void remember_timeout_direction(const Flow *f)
{
    size_t slot = 0;
    for (size_t i = 0; i < MAX_ACTIVE_FLOWS; ++i) {
        if (!timeout_dirs[i].used) { slot = i; break; }
        if (timeout_dirs[i].first_ts < timeout_dirs[slot].first_ts) slot = i;
    }
    if (timeout_dirs[slot].used) direction_evictions++;
    timeout_dirs[slot] = (TimeoutDirection){ f->src, f->dst, f->first_ts, f->protocol, 1 };
}

static void recover_timeout_direction(const Packet *p, Endpoint *src, Endpoint *dst)
{
    for (size_t i = 0; i < MAX_ACTIVE_FLOWS; ++i) {
        TimeoutDirection *d = &timeout_dirs[i];
        if (!d->used || d->protocol != p->protocol) continue;
        if ((same_endpoint(d->src, p->src) && same_endpoint(d->dst, p->dst)) ||
            (same_endpoint(d->src, p->dst) && same_endpoint(d->dst, p->src))) {
            *src = d->src;
            *dst = d->dst;
            d->used = 0;
            return;
        }
    }
}

static void init_flow(Flow *f, Endpoint src, Endpoint dst, const Packet *p)
{
    memset(f, 0, sizeof(*f));
    f->active = 1;
    f->src = src;
    f->dst = dst;
    f->protocol = p->protocol;
    f->first_ts = f->last_ts = p->ts;
    f->first_payload = p->payload;
    f->min_payload = UINT32_MAX;
    f->iat_min = INT64_MAX;
    f->fwd.min = f->bwd.min = UINT32_MAX;
    f->fwd.iat_min = f->bwd.iat_min = INT64_MAX;
}

static void update_direction(Direction *d, const Packet *p)
{
    if (d->packets) {
        int64_t iat = p->ts - d->last_ts;
        if (iat < d->iat_min)
            d->iat_min = iat;
    }
    if (p->payload < d->min) d->min = p->payload;
    if (p->payload > d->max) d->max = p->payload;
    d->packets++;
    d->bytes += p->payload;
    d->headers += p->header;
    d->last_ts = p->ts;
}

static void update_flow(Flow *f, const Packet *p, int is_fwd)
{
    if (f->fwd.packets + f->bwd.packets) {
        int64_t iat = p->ts - f->last_ts;
        if (iat < f->iat_min) f->iat_min = iat;
        if (iat > f->iat_max) f->iat_max = iat;
    }
    if (p->payload < f->min_payload) f->min_payload = p->payload;
    if (p->payload > f->max_payload) f->max_payload = p->payload;
    update_direction(is_fwd ? &f->fwd : &f->bwd, p);
    f->last_ts = p->ts;
    if (p->protocol == 6) {
        f->fin += !!(p->flags & 0x01);
        f->syn += !!(p->flags & 0x02);
        f->rst += !!(p->flags & 0x04);
        f->psh += !!(p->flags & 0x08);
        f->ack += !!(p->flags & 0x10);
    }
}

static int finish_flow(Flow *f)
{
    if (f->fwd.packets + f->bwd.packets < 2) {
        single_packet_count++;
        if (live_mode) history[f->event_slot].status = -1;
        f->active = 0;
        return 1;
    }
    if (live_mode) {
        if (f->window_ready) {
            emit_live(f);
        } else {
            if (pending_count == MAX_ACTIVE_FLOWS) return 0;
            pending[pending_count++] = *f;
        }
        f->active = 0;
        return !ferror(stdout);
    }
    if (completed_count == completed_capacity) {
        size_t next = completed_capacity ? completed_capacity * 2 : 512;
        if (next < completed_capacity || next > SIZE_MAX / sizeof(*completed))
            return 0;
        Flow *new_rows = realloc(completed, next * sizeof(*completed));
        if (!new_rows) return 0;
        completed = new_rows;
        completed_capacity = next;
    }
    completed[completed_count++] = *f;
    f->active = 0;
    return 1;
}

static int add_packet(const Packet *p)
{
    Flow *f = find_flow(p);
    int started = 0;
    if (f && p->ts - f->first_ts > FLOW_TIMEOUT_US) {
        Endpoint src = f->src, dst = f->dst;
        if (!finish_flow(f)) return 0;
        init_flow(f, src, dst, p);
        started = 1;
    } else if (!f) {
        for (size_t i = 0; i < MAX_ACTIVE_FLOWS; ++i) {
            if (!active[i].active) {
                f = &active[i];
                break;
            }
        }
        if (!f) return 0;
        Endpoint src = p->src, dst = p->dst;
        if (live_mode) recover_timeout_direction(p, &src, &dst);
        init_flow(f, src, dst, p);
        started = 1;
    }
    if (started && live_mode && !register_start(f)) return 0;
    int is_fwd = forward(f, p);
    /* Match the pinned reference's handling of repeated forward FIN packets
     * and retain full endpoint direction for same-address connections. */
    if (!started && p->protocol == 6 && (p->flags & 0x01) && is_fwd) {
        if (f->forward_fin_seen) return 1;
        f->forward_fin_seen = 1;
    }
    /* BasicFlow.firstPacket() initializes forward statistics before the
     * timeout constructor restores the previous endpoint orientation. */
    update_flow(f, p, started ? 1 : is_fwd);
    if (live_mode && f->fwd.packets + f->bwd.packets == 2)
        history[f->event_slot].status = 1;
    if (!started && p->protocol == 6) {
        if (p->flags & 0x01) {
            if (!is_fwd) return finish_flow(f);
        } else if (p->flags & 0x04) {
            return finish_flow(f);
        }
    }
    return 1;
}

static int compare_flows(const void *a, const void *b)
{
    const Flow *x = *(Flow *const *)a, *y = *(Flow *const *)b;
    if (x->src.ip != y->src.ip) return x->src.ip < y->src.ip ? -1 : 1;
    return (x->first_ts > y->first_ts) - (x->first_ts < y->first_ts);
}

static int compare_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static size_t dest_index(const uint32_t *keys, size_t n, uint32_t ip)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (keys[mid] < ip) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int windows(Flow **ordered, size_t n)
{
    size_t *ports = calloc(65536, sizeof(*ports));
    if (!ports) return 0;
    for (size_t begin = 0; begin < n;) {
        size_t end = begin + 1;
        while (end < n && ordered[end]->src.ip == ordered[begin]->src.ip)
            ++end;
        size_t count = end - begin;
        uint32_t *keys = malloc(count * sizeof(*keys));
        size_t *counts = calloc(count, sizeof(*counts));
        if (!keys || !counts) {
            free(keys); free(counts); free(ports);
            return 0;
        }
        for (size_t i = 0; i < count; ++i) keys[i] = ordered[begin+i]->dst.ip;
        qsort(keys, count, sizeof(*keys), compare_u32);
        size_t unique = 0;
        for (size_t i = 0; i < count; ++i)
            if (i == 0 || keys[i] != keys[i-1]) keys[unique++] = keys[i];

        size_t left10 = begin, left60 = begin, distinct_ports = 0, distinct_ips = 0;
        for (size_t right = begin; right < end;) {
            int64_t sec = ordered[right]->first_ts / SECOND_US;
            size_t next = right;
            while (next < end && ordered[next]->first_ts / SECOND_US == sec) {
                Flow *f = ordered[next++];
                size_t idx = dest_index(keys, unique, f->dst.ip);
                if (ports[f->dst.port]++ == 0) distinct_ports++;
                if (counts[idx]++ == 0) distinct_ips++;
            }
            while (left10 < next && ordered[left10]->first_ts / SECOND_US <= sec - 10)
                left10++;
            while (left60 < next && ordered[left60]->first_ts / SECOND_US <= sec - 60) {
                Flow *old = ordered[left60++];
                size_t idx = dest_index(keys, unique, old->dst.ip);
                if (--ports[old->dst.port] == 0) distinct_ports--;
                if (--counts[idx] == 0) distinct_ips--;
            }
            for (size_t j = right; j < next; ++j) {
                Flow *f = ordered[j];
                f->w10_flows = next - left10;
                f->w60_flows = next - left60;
                f->w60_dports = distinct_ports;
                f->w60_dsts = distinct_ips;
            }
            right = next;
        }
        while (left60 < end) ports[ordered[left60++]->dst.port]--;
        free(keys); free(counts);
        begin = end;
    }
    free(ports);
    return 1;
}

static double mean_len(const Direction *d)
{
    return d->packets ? (double)d->bytes / d->packets : 0.0;
}

static int64_t or_zero(int64_t v)
{
    return v == INT64_MAX ? 0 : v;
}

static void output_flow(const Flow *f)
{
    char src[16], dst[16];
    ip_string(f->src.ip, src); ip_string(f->dst.ip, dst);
    uint64_t packets = f->fwd.packets + f->bwd.packets;
    uint64_t bytes = f->fwd.bytes + f->bwd.bytes;
    int64_t duration = f->last_ts - f->first_ts;
    double bytes_rate = duration > 0 ? (double)bytes * SECOND_US / duration : NAN;
    double packets_rate = duration > 0 ? (double)packets * SECOND_US / duration : NAN;
    double mean = ((double)bytes + f->first_payload) / ((double)packets + 1.0);
    printf("%s,%u,%s,%u,%u,%" PRId64 ",%" PRId64,
           src, (unsigned)f->src.port, dst, (unsigned)f->dst.port,
           (unsigned)f->protocol, f->first_ts, duration);
    printf(",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64,
           f->fwd.packets, f->bwd.packets, f->fwd.bytes, f->bwd.bytes);
    printf(",%u,%u,%.9g,%u,%u,%.9g",
           (unsigned)f->fwd.max, (unsigned)(f->fwd.packets ? f->fwd.min : 0), mean_len(&f->fwd),
           (unsigned)f->bwd.max, (unsigned)(f->bwd.packets ? f->bwd.min : 0), mean_len(&f->bwd));
    printf(",%u,%u,%.9g,%.9g,%.9g,%.9g,%" PRId64 ",%" PRId64 ",%" PRId64 ",%" PRId64,
           (unsigned)f->min_payload, (unsigned)f->max_payload, mean, bytes_rate, packets_rate,
           (double)duration / (packets - 1), f->iat_max, or_zero(f->iat_min),
           or_zero(f->fwd.iat_min), or_zero(f->bwd.iat_min));
    printf(",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64,
           f->fwd.headers, f->bwd.headers, f->fin, f->syn, f->rst, f->psh, f->ack);
    printf(",%zu,%zu,%zu,%zu\n", f->w10_flows, f->w60_flows, f->w60_dports, f->w60_dsts);
}

static void output_header(void)
{
    puts("Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp_us,Flow Duration,"
         "Tot Fwd Pkts,Tot Bwd Pkts,TotLen Fwd Pkts,TotLen Bwd Pkts,"
         "Fwd Pkt Len Max,Fwd Pkt Len Min,Fwd Pkt Len Mean,Bwd Pkt Len Max,Bwd Pkt Len Min,Bwd Pkt Len Mean,"
         "Pkt Len Min,Pkt Len Max,Pkt Len Mean,Flow Byts/s,Flow Pkts/s,Flow IAT Mean,Flow IAT Max,Flow IAT Min,Fwd IAT Min,Bwd IAT Min,"
         "Fwd Header Len,Bwd Header Len,FIN Flag Cnt,SYN Flag Cnt,RST Flag Cnt,PSH Flag Cnt,ACK Flag Cnt,"
         "w10_flows,w60_flows,w60_dports,w60_dsts");
}

static void request_stop(int signum)
{
    (void)signum;
    live_stop = 1;
}

static int advance_live_clock(int64_t watermark)
{
    int64_t second = watermark / SECOND_US;
    if (second <= live_second) return 1;
    live_second = second;
    for (size_t i = 0; i < MAX_ACTIVE_FLOWS; ++i) {
        Flow *f = &active[i];
        if (!f->active || watermark - f->first_ts <= FLOW_TIMEOUT_US) continue;
        remember_timeout_direction(f);
        if (!finish_flow(f)) return 0;
    }
    return finalize_ready_windows(0);
}

static int finish_live_input(void)
{
    for (size_t i = 0; i < MAX_ACTIVE_FLOWS; ++i)
        if (active[i].active && !finish_flow(&active[i])) return 0;
    return finalize_ready_windows(1) && pending_count == 0;
}

static int run_live(const char *iface, const char *audit_path)
{
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(iface, 256, 0, 100, err);
    if (!handle) { fprintf(stderr, "%s\n", err); return 1; }
    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Live mode requires an Ethernet interface.\n");
        pcap_close(handle); return 1;
    }
    if (pcap_setnonblock(handle, 1, err) != 0) {
        fprintf(stderr, "%s\n", err); pcap_close(handle); return 1;
    }
    struct bpf_program filter;
    if (pcap_compile(handle, &filter, "ip and (tcp or udp)", 1, PCAP_NETMASK_UNKNOWN) < 0) {
        fprintf(stderr, "%s\n", pcap_geterr(handle)); pcap_close(handle); return 1;
    }
    int filter_rc = pcap_setfilter(handle, &filter);
    pcap_freecode(&filter);
    if (filter_rc < 0) {
        fprintf(stderr, "%s\n", pcap_geterr(handle)); pcap_close(handle); return 1;
    }

    pcap_dumper_t *audit = NULL;
    if (audit_path) {
        audit = pcap_dump_open(handle, audit_path);
        if (!audit) {
            fprintf(stderr, "Cannot open audit PCAP: %s\n", pcap_geterr(handle));
            pcap_close(handle);
            return 1;
        }
        fprintf(stderr, "Audit PCAP: %s (accepted packets only).\n", audit_path);
    }

    live_mode = 1;
    signal(SIGINT, request_stop);
    signal(SIGTERM, request_stop);
    setvbuf(stdout, NULL, _IOLBF, 0);
    output_header();
    fprintf(stderr, "Live: %s (non-promiscuous, 120s maximum flow duration). Ctrl+C stops capture.\n", iface);
    int fd = pcap_get_selectable_fd(handle);
    size_t parsed = 0, skipped = 0, late = 0;
    int64_t previous = INT64_MIN;
    int success = 1;
    while (!live_stop && success) {
        struct pollfd ready = { fd, POLLIN, 0 };
        int poll_result = poll(fd >= 0 ? &ready : NULL, fd >= 0 ? 1 : 0, 100);
        if (poll_result < 0 && errno != EINTR) { perror("poll"); success = 0; break; }
        int drained = 0;
        for (int batch = 0; batch < 512 && !live_stop; ++batch) {
            struct pcap_pkthdr *h;
            const unsigned char *data;
            int rc = pcap_next_ex(handle, &h, &data);
            if (rc == 0) { drained = 1; break; }
            if (rc < 0) { fprintf(stderr, "%s\n", pcap_geterr(handle)); success = 0; break; }
            Packet p;
            if (!parse_packet(h, data, &p)) { skipped++; continue; }
            if (p.ts < previous || p.ts / SECOND_US < live_second) { late++; continue; }
            previous = p.ts;
            if (!advance_live_clock(p.ts) || !add_packet(&p)) { fprintf(stderr, "Live state capacity reached.\n"); success = 0; break; }
            parsed++;
            if (audit) {
                /* Preserve the original captured bytes and timestamps used by the parser. */
                pcap_dump((unsigned char *)audit, h, data);
                if (ferror(pcap_dump_file(audit))) {
                    fprintf(stderr, "Audit PCAP write failed.\n");
                    success = 0;
                    break;
                }
            }
        }
        if (success && drained) {
            struct timeval tv;
            if (gettimeofday(&tv, NULL) != 0) { perror("gettimeofday"); success = 0; break; }
            int64_t watermark = (int64_t)tv.tv_sec * SECOND_US + tv.tv_usec - SECOND_US;
            if (watermark > previous) previous = watermark;
            success = advance_live_clock(watermark);
        }
        if (ferror(stdout)) success = 0;
    }
    if (success) success = finish_live_input();
    struct pcap_stat stats;
    if (pcap_stats(handle, &stats) == 0)
        fprintf(stderr, "Capture stats: recv=%u drop=%u ifdrop=%u\n",
                stats.ps_recv, stats.ps_drop, stats.ps_ifdrop);
    fprintf(stderr, "Timeout direction evictions: %zu\n", direction_evictions);
    fprintf(stderr, "Live parsed=%zu skipped=%zu late=%zu emitted=%zu single_packet_excluded=%zu\n",
            parsed, skipped, late, live_emitted, single_packet_count);
    if (audit) {
        if (pcap_dump_flush(audit) != 0 || ferror(pcap_dump_file(audit))) {
            fprintf(stderr, "Audit PCAP flush failed.\n");
            success = 0;
        }
        pcap_dump_close(audit);
        if (success) fprintf(stderr, "Audit packets: %zu\n", parsed);
    }
    if (!success) fprintf(stderr, "Live extraction failed.\n");
    pcap_close(handle);
    return success && !ferror(stdout) ? 0 : 1;
}

typedef struct {
    Packet packet;
    struct pcap_pkthdr header;
    uint64_t sequence;
    unsigned char bytes[MULTI_SNAPLEN];
} QueuedPacket;

static QueuedPacket multi_queue[MULTI_QUEUE_CAP];
static size_t multi_count, multi_peak;
static uint64_t multi_sequence;

static int earlier(const QueuedPacket *a, const QueuedPacket *b)
{
    if (a->packet.ts != b->packet.ts) return a->packet.ts < b->packet.ts;
    return a->sequence < b->sequence;
}

static int enqueue_packet(const Packet *p, const struct pcap_pkthdr *h,
                          const unsigned char *bytes, int auditing)
{
    if (multi_count == MULTI_QUEUE_CAP || h->caplen > MULTI_SNAPLEN) return 0;
    QueuedPacket item = { .packet = *p, .header = *h, .sequence = multi_sequence++ };
    if (auditing) memcpy(item.bytes, bytes, h->caplen);
    size_t i = multi_count++;
    if (multi_count > multi_peak) multi_peak = multi_count;
    while (i > 0) {
        size_t parent = (i - 1) / 2;
        if (!earlier(&item, &multi_queue[parent])) break;
        multi_queue[i] = multi_queue[parent];
        i = parent;
    }
    multi_queue[i] = item;
    return 1;
}

static QueuedPacket dequeue_packet(void)
{
    QueuedPacket first = multi_queue[0];
    QueuedPacket last = multi_queue[--multi_count];
    if (!multi_count) return first;
    size_t i = 0;
    while (2 * i + 1 < multi_count) {
        size_t child = 2 * i + 1;
        if (child + 1 < multi_count && earlier(&multi_queue[child + 1], &multi_queue[child]))
            child++;
        if (!earlier(&multi_queue[child], &last)) break;
        multi_queue[i] = multi_queue[child];
        i = child;
    }
    multi_queue[i] = last;
    return first;
}

static int process_multi_queue(int64_t watermark, int64_t *previous,
                               pcap_dumper_t *audit, size_t *parsed, size_t *late)
{
    while (multi_count && multi_queue[0].packet.ts <= watermark) {
        QueuedPacket item = dequeue_packet();
        Packet *p = &item.packet;
        if (p->ts < *previous || p->ts / SECOND_US < live_second) {
            (*late)++;
            continue;
        }
        *previous = p->ts;
        if (!advance_live_clock(p->ts) || !add_packet(p)) {
            fprintf(stderr, "Live state capacity reached.\n");
            return 0;
        }
        (*parsed)++;
        if (audit) {
            pcap_dump((unsigned char *)audit, &item.header, item.bytes);
            if (ferror(pcap_dump_file(audit))) {
                fprintf(stderr, "Audit PCAP write failed.\n");
                return 0;
            }
        }
    }
    return !ferror(stdout);
}

static pcap_t *open_capture(const char *iface, const char *nat_peer, int peer_egress)
{
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_create(iface, err);
    if (!handle) {
        fprintf(stderr, "%s: %s\n", iface, err);
        return NULL;
    }
    int status = pcap_set_snaplen(handle, MULTI_SNAPLEN);
    if (status == 0) status = pcap_set_promisc(handle, 0);
    if (status == 0) status = pcap_set_timeout(handle, 100);
    int buffer_bytes = nat_peer ? MULTI_CAPTURE_BUFFER / 2 : MULTI_CAPTURE_BUFFER;
    if (status == 0) status = pcap_set_buffer_size(handle, buffer_bytes);
    if (status != 0) {
        fprintf(stderr, "%s: capture configuration failed: %s\n", iface, pcap_statustostr(status));
        pcap_close(handle);
        return NULL;
    }
    status = pcap_activate(handle);
    if (status < 0) {
        fprintf(stderr, "%s: activation failed: %s (%s)\n", iface,
                pcap_statustostr(status), pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }
    if (status > 0)
        fprintf(stderr, "%s: activation warning: %s\n", iface, pcap_statustostr(status));
    fprintf(stderr, "%s: requested capture buffer=%d KiB\n", iface,
            buffer_bytes / 1024);
    if (pcap_datalink(handle) != DLT_EN10MB ||
        pcap_snapshot(handle) != MULTI_SNAPLEN) {
        fprintf(stderr, "%s: unsupported capture format.\n", iface);
        pcap_close(handle);
        return NULL;
    }
    if (pcap_setdirection(handle, peer_egress ? PCAP_D_OUT : PCAP_D_IN) != 0) {
        fprintf(stderr, "%s: cannot select capture direction: %s\n", iface, pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }
#if defined(__linux__) && defined(PACKET_IGNORE_OUTGOING)
    /* Keep forwarded egress frames out of this Linux capture socket. */
    int fd = pcap_fileno(handle);
    int already_enabled = 0;
    socklen_t option_length = sizeof(already_enabled);
    int enabled = 1;
    if (peer_egress) {
        int disabled = 0;
        if (fd < 0 || setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING,
                                &disabled, sizeof(disabled)) != 0) {
            fprintf(stderr, "%s: cannot enable peer egress capture\n", iface);
            pcap_close(handle);
            return NULL;
        }
        fprintf(stderr, "%s: post-NAT peer egress enabled\n", iface);
    } else if (fd >= 0 && getsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING,
                             &already_enabled, &option_length) == 0 && already_enabled) {
        fprintf(stderr, "%s: kernel egress exclusion already enabled\n", iface);
    } else if (fd >= 0 && setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING,
                                    &enabled, sizeof(enabled)) == 0) {
        fprintf(stderr, "%s: kernel egress exclusion enabled\n", iface);
    } else {
        fprintf(stderr, "%s: kernel egress exclusion unavailable; PCAP_D_IN retained\n", iface);
    }
#else
    fprintf(stderr, "%s: kernel egress exclusion unavailable; PCAP_D_IN retained\n", iface);
#endif
    if (pcap_setnonblock(handle, 1, err) != 0) {
        fprintf(stderr, "%s: %s\n", iface, err);
        pcap_close(handle);
        return NULL;
    }
    struct bpf_program filter;
    char expression[256];
    if (peer_egress)
        snprintf(expression, sizeof(expression),
                 "ip and (tcp or udp) and src host %s", nat_peer);
    else
        snprintf(expression, sizeof(expression), "ip and (tcp or udp)");
    if (pcap_compile(handle, &filter, expression, 1, PCAP_NETMASK_UNKNOWN) < 0) {
        fprintf(stderr, "%s: %s\n", iface, pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }
    int rc = pcap_setfilter(handle, &filter);
    pcap_freecode(&filter);
    if (rc < 0) {
        fprintf(stderr, "%s: %s\n", iface, pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }
    return handle;
}

typedef struct {
    pcap_t *handle;
    size_t *observed;
    size_t *skipped;
    int auditing;
    int *success;
} CaptureBatch;

static void collect_batch(unsigned char *user, const struct pcap_pkthdr *header,
                          const unsigned char *bytes)
{
    CaptureBatch *batch = (CaptureBatch *)user;
    if (live_stop || !*batch->success) {
        pcap_breakloop(batch->handle);
        return;
    }
    (*batch->observed)++;
    Packet packet;
    if (!parse_packet(header, bytes, &packet)) {
        (*batch->skipped)++;
        return;
    }
    if (!enqueue_packet(&packet, header, bytes, batch->auditing)) {
        fprintf(stderr, "Reorder queue capacity or snapshot exceeded.\n");
        *batch->success = 0;
        pcap_breakloop(batch->handle);
    }
}

static int run_multi(int count, char **ifaces, const char *audit_path, const char *nat_peer)
{
    pcap_t *handles[MULTI_MAX_HANDLES] = {0};
    struct pollfd fds[MULTI_MAX_HANDLES];
    size_t observed[MULTI_MAX_HANDLES] = {0};
    char labels[MULTI_MAX_HANDLES][80];
    int capture_count = count * (nat_peer ? 2 : 1);
    size_t skipped = 0, parsed = 0, late = 0;
    int64_t previous = INT64_MIN;
    pcap_dumper_t *audit = NULL;
    int success = 1;
    for (int i = 0; i < capture_count; ++i) {
        int interface = nat_peer ? i / 2 : i;
        int egress = nat_peer && i % 2;
        snprintf(labels[i], sizeof(labels[i]), "%s/%s", ifaces[interface], egress ? "peer-out" : "in");
        handles[i] = open_capture(ifaces[interface], nat_peer, egress);
        if (!handles[i]) { success = 0; goto cleanup; }
        fds[i] = (struct pollfd){ pcap_get_selectable_fd(handles[i]), POLLIN, 0 };
        fprintf(stderr, "Capture: %s\n", labels[i]);
    }
    if (audit_path) {
        audit = pcap_dump_open(handles[0], audit_path);
        if (!audit) {
            fprintf(stderr, "Cannot open audit PCAP: %s\n", pcap_geterr(handles[0]));
            success = 0;
            goto cleanup;
        }
    }
    live_mode = 1;
    signal(SIGINT, request_stop);
    signal(SIGTERM, request_stop);
    setvbuf(stdout, NULL, _IOLBF, 0);
    output_header();
    fprintf(stderr, "Multi-interface batch capture (512 packets/turn, 1s reorder holdback). Ctrl+C stops.\n");
    int wait_for_data = 1;
    int first_iface = 0;
    while (!live_stop && success) {
        if (wait_for_data) {
            int rc = poll(fds, (nfds_t)capture_count, 100);
            if (rc < 0 && errno != EINTR) { perror("poll"); success = 0; break; }
        }
        int all_drained = 1;
        for (int offset = 0; offset < capture_count && success && !live_stop; ++offset) {
            int i = (first_iface + offset) % capture_count;
            CaptureBatch batch = { handles[i], &observed[i], &skipped, audit != NULL, &success };
            int remaining = 512;
            int drained = 0;
            while (remaining > 0 && success && !live_stop) {
                int rc = pcap_dispatch(handles[i], remaining, collect_batch,
                                       (unsigned char *)&batch);
                if (!success || live_stop) break;
                if (rc == 0) { drained = 1; break; }
                if (rc < 0) {
                    fprintf(stderr, "%s: %s\n", labels[i], pcap_geterr(handles[i]));
                    success = 0;
                    break;
                }
                remaining -= rc;
            }
            if (!drained) all_drained = 0;
        }
        first_iface = (first_iface + 1) % capture_count;
        /* Do not block in poll while a handle might still have buffered packets. */
        wait_for_data = all_drained;
        if (success && all_drained && !live_stop) {
            struct timeval tv;
            if (gettimeofday(&tv, NULL) != 0) { perror("gettimeofday"); success = 0; break; }
            int64_t watermark = (int64_t)tv.tv_sec * SECOND_US + tv.tv_usec - SECOND_US;
            success = process_multi_queue(watermark, &previous, audit, &parsed, &late);
            if (success) {
                /* A flushed watermark also closes the time interval for late arrivals. */
                if (watermark > previous) previous = watermark;
                success = advance_live_clock(watermark);
            }
        }
        if (ferror(stdout)) success = 0;
    }
    if (success) {
        success = process_multi_queue(INT64_MAX, &previous, audit, &parsed, &late);
        if (success) success = finish_live_input();
    }
    fprintf(stderr, "Timeout direction evictions: %zu\n", direction_evictions);
    fprintf(stderr, "Multi parsed=%zu skipped=%zu late=%zu emitted=%zu single_packet_excluded=%zu queue_peak=%zu/%d\n",
            parsed, skipped, late, live_emitted, single_packet_count, multi_peak, MULTI_QUEUE_CAP);
cleanup:
    if (audit) {
        if (pcap_dump_flush(audit) != 0 || ferror(pcap_dump_file(audit))) {
            fprintf(stderr, "Audit PCAP flush failed.\n");
            success = 0;
        }
        pcap_dump_close(audit);
        if (success) fprintf(stderr, "Audit packets: %zu\n", parsed);
    }
    for (int i = 0; i < capture_count; ++i) {
        if (!handles[i]) continue;
        struct pcap_stat stats;
        if (pcap_stats(handles[i], &stats) == 0)
            fprintf(stderr, "%s: observed=%zu recv=%u drop=%u ifdrop=%u\n",
                    labels[i], observed[i], stats.ps_recv, stats.ps_drop, stats.ps_ifdrop);
        else
            fprintf(stderr, "%s: observed=%zu capture stats unavailable\n", labels[i], observed[i]);
        pcap_close(handles[i]);
    }
    if (!success) fprintf(stderr, "Multi-interface extraction failed.\n");
    return success && !ferror(stdout) ? 0 : 1;
}

static int run_replay(const char *path)
{
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(path, err);
    if (!handle) { fprintf(stderr, "%s\n", err); return 1; }
    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Replay requires Ethernet (DLT_EN10MB).\n");
        pcap_close(handle);
        return 1;
    }
    live_mode = 1;
    output_header();
    size_t parsed = 0, skipped = 0;
    int64_t previous = INT64_MIN;
    int rc, success = 1;
    struct pcap_pkthdr *h;
    const unsigned char *data;
    while ((rc = pcap_next_ex(handle, &h, &data)) == 1) {
        Packet p;
        if (!parse_packet(h, data, &p)) { skipped++; continue; }
        if (p.ts < previous || !advance_live_clock(p.ts) || !add_packet(&p)) {
            fprintf(stderr, "Replay failed: timestamp order or flow capacity.\n");
            success = 0;
            break;
        }
        previous = p.ts;
        parsed++;
    }
    if (rc != PCAP_ERROR_BREAK && success) {
        fprintf(stderr, "Replay read error: %s\n", pcap_geterr(handle));
        success = 0;
    }
    if (success) success = finish_live_input();
    fprintf(stderr, "Replay parsed=%zu skipped=%zu emitted=%zu single_packet_excluded=%zu direction_evictions=%zu\n",
            parsed, skipped, live_emitted, single_packet_count, direction_evictions);
    pcap_close(handle);
    return success && !ferror(stdout) ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--replay") == 0)
        return run_replay(argv[2]);
    if (argc >= 2 && (strcmp(argv[1], "--live-multi") == 0 || strcmp(argv[1], "--live-nat") == 0)) {
        const char *nat_peer = NULL;
        int first = 2;
        if (strcmp(argv[1], "--live-nat") == 0) {
            struct in_addr address;
            if (argc < 5 || inet_pton(AF_INET, argv[2], &address) != 1) {
                fprintf(stderr, "Usage: %s --live-nat <peer-ipv4> <client-iface1> <client-iface2> [...] [--audit-pcap <path>]\n", argv[0]);
                return 1;
            }
            nat_peer = argv[2];
            first = 3;
        }
        int end = argc;
        const char *audit_path = NULL;
        if (argc >= 5 && strcmp(argv[argc - 2], "--audit-pcap") == 0) {
            end -= 2;
            audit_path = argv[argc - 1];
            if (!audit_path[0] || strcmp(audit_path, "-") == 0) return 1;
        }
        if (end - first < 2 || end - first > MULTI_MAX_INTERFACES) {
            fprintf(stderr, "Usage: %s --live-multi <iface1> <iface2> [...] [--audit-pcap <path>]\n", argv[0]);
            return 1;
        }
        for (int i = first; i < end; ++i) {
            if (!argv[i][0] || argv[i][0] == '-') return 1;
            for (int j = first; j < i; ++j) {
                if (strcmp(argv[i], argv[j]) == 0) {
                    fprintf(stderr, "Duplicate interface: %s\n", argv[i]);
                    return 1;
                }
            }
        }
        return run_multi(end - first, argv + first, audit_path, nat_peer);
    }

    if (argc >= 2 && strcmp(argv[1], "--live") == 0) {
        if (argc == 3)
            return run_live(argv[2], NULL);
        if (argc == 5 && strcmp(argv[3], "--audit-pcap") == 0 &&
            argv[4][0] != '\0' && strcmp(argv[4], "-") != 0)
            return run_live(argv[2], argv[4]);
        fprintf(stderr, "Usage: %s --live <interface> [--audit-pcap <path>]\n", argv[0]);
        return 1;
    }
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <ethernet-ipv4.pcap> | --replay <pcap> | --live <interface> [--audit-pcap <path>]\n", argv[0]);
        return 1;
    }
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *pcap = pcap_open_offline(argv[1], err);
    if (!pcap) { fprintf(stderr, "%s\n", err); return 1; }
    if (pcap_datalink(pcap) != DLT_EN10MB) {
        fprintf(stderr, "Only Ethernet (DLT_EN10MB) is supported in this prototype.\n");
        pcap_close(pcap); return 1;
    }
    size_t parsed = 0, skipped = 0;
    int rc, success = 1;
    int64_t previous = INT64_MIN;
    struct pcap_pkthdr *h;
    const unsigned char *data;
    while ((rc = pcap_next_ex(pcap, &h, &data)) == 1) {
        Packet p;
        if (!parse_packet(h, data, &p)) { skipped++; continue; }
        if (p.ts < previous) {
            fprintf(stderr, "Nonmonotonic packet timestamps; inspect the PCAP.\n");
            success = 0; break;
        }
        previous = p.ts;
        if (!add_packet(&p)) {
            fprintf(stderr, "Flow capacity or memory exhausted.\n");
            success = 0; break;
        }
        parsed++;
    }
    if (rc == PCAP_ERROR) { fprintf(stderr, "%s\n", pcap_geterr(pcap)); success = 0; }
    pcap_close(pcap);
    for (size_t i = 0; success && i < MAX_ACTIVE_FLOWS; ++i)
        if (active[i].active && !finish_flow(&active[i])) success = 0;
    Flow **ordered = NULL;
    if (success && completed_count) {
        ordered = malloc(completed_count * sizeof(*ordered));
        if (!ordered) success = 0;
        else {
            for (size_t i = 0; i < completed_count; ++i) ordered[i] = &completed[i];
            qsort(ordered, completed_count, sizeof(*ordered), compare_flows);
            success = windows(ordered, completed_count);
        }
    }
    if (success) {
        output_header();
        for (size_t i = 0; i < completed_count; ++i) output_flow(&completed[i]);
        fprintf(stderr, "Parsed: %zu, Skipped: %zu, Flows: %zu, Single packet excluded: %zu\n",
                parsed, skipped, completed_count, single_packet_count);
        if (ferror(stdout)) success = 0;
    } else {
        fprintf(stderr, "Extraction failed.\n");
    }
    free(ordered); free(completed);
    return success ? 0 : 1;
}

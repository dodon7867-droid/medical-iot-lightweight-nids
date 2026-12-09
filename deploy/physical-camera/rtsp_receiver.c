/* Finite RTSP/1.0 Digest + interleaved H.264 receiver for owned lab cameras.
 * Records counters only. No decoded frames or credentials are logged.
 * Protocol: RFC 2326 section 10.12; Digest: RFC 7616 MD5 compatibility.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd, cseq, nc, qop, md5sess, video_pt, video_channel, auth_failed;
    char user[256], password[1024], realm[512], nonce[512], opaque[512];
    char cnonce[33], session[256], base[1024];
    const char *role, *source;
    uint64_t packets, bytes, nalus, idr, rtcp, sessions;
    double last_rtp;
} Client;
typedef struct { int code; char headers[16384], body[32768]; } Response;
static void rtp(Client *c, const unsigned char *data, size_t length);
static volatile sig_atomic_t stopped;
static void stop(int signal_number) { (void)signal_number; stopped = 1; }
static double now(void) {
    struct timespec value;
    clock_gettime(CLOCK_MONOTONIC, &value);
    return value.tv_sec + value.tv_nsec / 1e9;
}
static void fmt(char *target, size_t size, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int written = vsnprintf(target, size, format, args);
    va_end(args);
    if (written < 0 || (size_t)written >= size) { fputs("receiver field too long\n", stderr); exit(2); }
}
static void report(Client *c, const char *state) {
    printf("MEDSEC_MEDIA {\"role\":\"%s\",\"source\":\"%s\",\"epoch\":%ld,"
           "\"state\":\"%s\",\"rtp_packets\":%" PRIu64 ",\"rtp_bytes\":%" PRIu64
           ",\"h264_nalus\":%" PRIu64 ",\"idr_nalus\":%" PRIu64
           ",\"rtcp_packets\":%" PRIu64 ",\"sessions\":%" PRIu64 "}\n",
           c->role, c->source, (long)time(NULL), state, c->packets, c->bytes,
           c->nalus, c->idr, c->rtcp, c->sessions);
    fflush(stdout);
}
static int exact(int fd, void *target, size_t length, double seconds) {
    unsigned char *out = target;
    double deadline = now() + seconds;
    while (length && !stopped) {
        int wait = (int)((deadline - now()) * 1000);
        if (wait <= 0) return -1;
        struct pollfd p = {fd, POLLIN, 0};
        int ready = poll(&p, 1, wait);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return -1;
        ssize_t count = recv(fd, out, length, 0);
        if (count <= 0) return -1;
        out += count; length -= (size_t)count;
    }
    return length ? -1 : 0;
}
static int send_all(int fd, const char *value) {
    size_t remaining = strlen(value);
    while (remaining && !stopped) {
        ssize_t count = send(fd, value, remaining, MSG_NOSIGNAL);
        if (count <= 0) return -1;
        value += count; remaining -= (size_t)count;
    }
    return remaining ? -1 : 0;
}
static int header(const char *headers, const char *name, char *out, size_t size) {
    size_t n = strlen(name);
    for (const char *line = headers; line && *line; ) {
        if (!strncasecmp(line, name, n) && line[n] == ':') {
            line += n + 1;
            while (*line == ' ' || *line == '\t') line++;
            size_t length = strcspn(line, "\r\n");
            if (length >= size) return -1;
            memcpy(out, line, length); out[length] = 0; return 1;
        }
        line = strstr(line, "\r\n");
        if (line) line += 2;
    }
    if (size) out[0] = 0;
    return 0;
}
static int parameter(const char *line, const char *name, char *out, size_t size) {
    const char *p = line;
    out[0] = 0;
    while (*p) {
        while (*p && (*p == ',' || isspace((unsigned char)*p))) p++;
        const char *start = p;
        while (*p && *p != '=' && *p != ',' && !isspace((unsigned char)*p)) p++;
        size_t keylen = (size_t)(p - start);
        while (isspace((unsigned char)*p)) p++;
        if (*p != '=') { while (*p && *p != ',') p++; continue; }
        p++; while (isspace((unsigned char)*p)) p++;
        int quoted = *p == '"'; if (quoted) p++;
        const char *value = p;
        while (*p && (quoted ? *p != '"' : *p != ',' && !isspace((unsigned char)*p))) p++;
        size_t length = (size_t)(p - value);
        if (keylen == strlen(name) && !strncasecmp(start, name, keylen)) {
            if (length >= size) return -1;
            memcpy(out, value, length); out[length] = 0; return 1;
        }
        if (quoted && *p) p++;
    }
    return 0;
}
static void md5(const char *text, char out[33]) {
    unsigned char digest[EVP_MAX_MD_SIZE]; unsigned length;
    if (!EVP_Digest(text, strlen(text), digest, &length, EVP_md5(), NULL) || length != 16) exit(2);
    for (unsigned i = 0; i < length; i++) sprintf(out + i * 2, "%02x", digest[i]);
}
static int challenge(Client *c, const Response *r) {
    char value[4096], qop[256], algorithm[64];
    if (header(r->headers, "WWW-Authenticate", value, sizeof(value)) != 1 ||
        strncasecmp(value, "Digest ", 7)) return -1;
    if (parameter(value + 7, "realm", c->realm, sizeof(c->realm)) != 1 ||
        parameter(value + 7, "nonce", c->nonce, sizeof(c->nonce)) != 1) return -1;
    parameter(value + 7, "qop", qop, sizeof(qop));
    parameter(value + 7, "algorithm", algorithm, sizeof(algorithm));
    parameter(value + 7, "opaque", c->opaque, sizeof(c->opaque));
    if (*algorithm && strcasecmp(algorithm, "MD5") && strcasecmp(algorithm, "MD5-sess")) return -1;
    c->md5sess = !strcasecmp(algorithm, "MD5-sess");
    c->qop = *qop != 0;
    if (c->qop) {
        int has_auth = 0;
        char *save;
        for (char *token = strtok_r(qop, ", ", &save); token; token = strtok_r(NULL, ", ", &save))
            if (!strcmp(token, "auth")) has_auth = 1;
        if (!has_auth) return -1;
    }
    c->nc = 0;
    return 0;
}
static int request(Client *c, const char *method, const char *uri, const char *extra) {
    char auth[8192] = "", command[16384], text[4096], a1[33], a2[33], response[33], nc[16];
    if (*c->nonce) {
        fmt(text, sizeof(text), "%s:%s:%s", c->user, c->realm, c->password); md5(text, a1);
        if (c->md5sess) { fmt(text, sizeof(text), "%s:%s:%s", a1, c->nonce, c->cnonce); md5(text, a1); }
        fmt(text, sizeof(text), "%s:%s", method, uri); md5(text, a2);
        fmt(nc, sizeof(nc), "%08x", ++c->nc);
        if (c->qop) fmt(text, sizeof(text), "%s:%s:%s:%s:auth:%s", a1, c->nonce, nc, c->cnonce, a2);
        else fmt(text, sizeof(text), "%s:%s:%s", a1, c->nonce, a2);
        md5(text, response);
        fmt(auth, sizeof(auth), "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\"",
            c->user, c->realm, c->nonce, uri, response);
        size_t used = strlen(auth);
        if (c->md5sess) { fmt(auth + used, sizeof(auth)-used, ", algorithm=MD5-sess"); used = strlen(auth); }
        if (c->qop) { fmt(auth + used, sizeof(auth)-used, ", qop=auth, nc=%s, cnonce=\"%s\"", nc, c->cnonce); used = strlen(auth); }
        else if (c->md5sess) { fmt(auth + used, sizeof(auth)-used, ", cnonce=\"%s\"", c->cnonce); used = strlen(auth); }
        if (*c->opaque) { fmt(auth + used, sizeof(auth)-used, ", opaque=\"%s\"", c->opaque); used = strlen(auth); }
        fmt(auth + used, sizeof(auth)-used, "\r\n");
    }
    char session[512] = "";
    if (*c->session) fmt(session, sizeof(session), "Session: %s\r\n", c->session);
    fmt(command, sizeof(command), "%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: MedSec-media-validation\r\n%s%s%s\r\n",
        method, uri, ++c->cseq, auth, session, extra);
    return send_all(c->fd, command);
}
static int response(Client *c, Response *r, int first) {
    size_t used = 0;
    unsigned char lead;
    if (first >= 0) lead = (unsigned char)first;
    else if (exact(c->fd, &lead, 1, 5)) return -1;
    /* A camera may send interleaved RTP before the PLAY response. */
    unsigned interleaved = 0;
    while (lead == '$') {
        unsigned char framing[3], packet[65536];
        if (++interleaved > 1024 || exact(c->fd, framing, 3, 5)) return -1;
        size_t length = ((size_t)framing[1] << 8) | framing[2];
        if (exact(c->fd, packet, length, 5)) return -1;
        if (framing[0] == c->video_channel) rtp(c, packet, length);
        else c->rtcp++;
        if (exact(c->fd, &lead, 1, 5)) return -1;
    }
    r->headers[used++] = (char)lead;
    while (used + 1 < sizeof(r->headers)) {
        if (exact(c->fd, r->headers + used, 1, 5)) {
            printf("MEDSEC_PROTOCOL {\"error\":\"header_read\",\"bytes\":%zu}\n", used);
            return -1;
        }
        used++; r->headers[used] = 0;
        if (used >= 4 && !memcmp(r->headers + used - 4, "\r\n\r\n", 4)) break;
    }
    if (used + 1 >= sizeof(r->headers) || sscanf(r->headers, "RTSP/1.0 %d", &r->code) != 1) return -1;
    char length[64];
    int found = header(r->headers, "Content-Length", length, sizeof(length));
    if (found < 0) return -1;
    char *end; long body_length = found ? strtol(length, &end, 10) : 0;
    if (body_length < 0 || body_length >= (long)sizeof(r->body) || (found && *end)) return -1;
    if (exact(c->fd, r->body, (size_t)body_length, 5)) {
        printf("MEDSEC_PROTOCOL {\"error\":\"body_read\",\"code\":%d,\"length\":%ld}\n", r->code, body_length);
        return -1;
    }
    r->body[body_length] = 0;
    return 0;
}
static int exchange(Client *c, const char *method, const char *uri, const char *extra, Response *r) {
    if (request(c, method, uri, extra) || response(c, r, -1)) {
        printf("MEDSEC_CONTROL {\"role\":\"%s\",\"method\":\"%s\",\"status\":0}\n", c->role, method);
        return -1;
    }
    if (r->code == 401) {
        if (challenge(c, r)) { c->auth_failed = 1; report(c, "unsupported_auth"); return -1; }
        if (request(c, method, uri, extra) || response(c, r, -1)) return -1;
    }
    printf("MEDSEC_CONTROL {\"role\":\"%s\",\"method\":\"%s\",\"status\":%d}\n", c->role, method, r->code);
    if (r->code != 200) {
        if (r->code == 401) c->auth_failed = 1;
        report(c, r->code == 401 ? "auth_failed" : "rtsp_rejected"); return -1;
    }
    return 0;
}
static int connect_camera(Client *c, const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in local = {.sin_family=AF_INET}, remote = {.sin_family=AF_INET, .sin_port=htons((uint16_t)port)};
    if (inet_pton(AF_INET, c->source, &local.sin_addr) != 1 ||
        inet_pton(AF_INET, ip, &remote.sin_addr) != 1 || bind(fd, (void *)&local, sizeof(local))) { close(fd); return -1; }
    int flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int status = connect(fd, (void *)&remote, sizeof(remote));
    if (status && errno != EINPROGRESS) { close(fd); return -1; }
    struct pollfd p = {fd, POLLOUT, 0};
    int error = 0; socklen_t size = sizeof(error);
    if ((status && poll(&p, 1, 4000) <= 0) || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) { close(fd); return -1; }
    fcntl(fd, F_SETFL, flags);
    struct timeval timeout = {4, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    return fd;
}
static int setup(Client *c) {
    Response r; char control[1024] = "", base[1024], track[2048];
    c->cseq = 0; *c->nonce = *c->session = 0;
    if (exchange(c, "DESCRIBE", c->base, "Accept: application/sdp\r\n", &r)) return -1;
    if (header(r.headers, "Content-Base", base, sizeof(base)) != 1) fmt(base, sizeof(base), "%s/", c->base);
    int video = 0, h264 = 0;
    char *save;
    for (char *line = strtok_r(r.body, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
        if (!strncmp(line, "m=", 2)) {
            if (video) break;
            video = !strncmp(line, "m=video ", 8);
            if (video && sscanf(line, "m=video %*d %*s %d", &c->video_pt) != 1) return -1;
        }
        if (video && !strncmp(line, "a=control:", 10)) fmt(control, sizeof(control), "%s", line+10);
        int pt; char encoding[64];
        if (video && sscanf(line, "a=rtpmap:%d %63s", &pt, encoding) == 2 && pt == c->video_pt && !strncasecmp(encoding, "H264/", 5)) h264 = 1;
    }
    if (!*control || !h264) { report(c, "unsupported_sdp"); return -1; }
    if (!strncmp(control, "rtsp://", 7)) fmt(track, sizeof(track), "%s", control);
    else fmt(track, sizeof(track), "%s%s%s", base, base[strlen(base)-1] == '/' ? "" : "/", control);
    if (exchange(c, "SETUP", track, "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n", &r)) return -1;
    if (header(r.headers, "Session", c->session, sizeof(c->session)) != 1) return -1;
    c->session[strcspn(c->session, "; \t")] = 0;
    char transport[1024];
    if (header(r.headers, "Transport", transport, sizeof(transport)) != 1) return -1;
    char *interleaved = strstr(transport, "interleaved=");
    if (!interleaved || sscanf(interleaved, "interleaved=%d", &c->video_channel) != 1) return -1;
    if (exchange(c, "PLAY", c->base, "Range: npt=0.000-\r\n", &r)) return -1;
    c->sessions++; c->last_rtp = now(); report(c, "playing");
    return 0;
}
static void nal(Client *c, unsigned char type) {
    type &= 31;
    if (type > 0 && type < 24) { c->nalus++; if (type == 5) c->idr++; }
}
static void rtp(Client *c, const unsigned char *data, size_t length) {
    if (length < 12 || data[0] >> 6 != 2 || (data[1] & 127) != c->video_pt) return;
    size_t offset = 12 + (data[0] & 15) * 4;
    if (offset > length) return;
    if (data[0] & 16) {
        if (offset + 4 > length) return;
        size_t words = ((size_t)data[offset+2] << 8) | data[offset+3];
        offset += 4 + words * 4;
    }
    if (data[0] & 32) { size_t padding = data[length-1]; if (!padding || padding > length) return; length -= padding; }
    if (offset >= length) return;
    c->packets++; c->bytes += length-offset; c->last_rtp = now();
    const unsigned char *p = data + offset; size_t n = length-offset;
    unsigned type = p[0] & 31;
    if (type < 24) nal(c, (unsigned char)type);
    else if (type == 28 && n >= 2 && (p[1] & 128)) nal(c, p[1]);
    else if (type == 24) {
        for (size_t i = 1; i + 2 < n; ) {
            size_t unit = ((size_t)p[i] << 8) | p[i+1]; i += 2;
            if (!unit || i+unit > n) break;
            nal(c, p[i]); i += unit;
        }
    }
}
static int stream(Client *c, double deadline) {
    double next_report = now(), keepalive = now()+15;
    unsigned char packet[65536];
    while (!stopped && now() < deadline) {
        if (now() >= next_report) { report(c, "receiving"); next_report = now()+1; }
        if (now()-c->last_rtp > 6) return -1;
        if (now() >= keepalive) {
            if (request(c, "GET_PARAMETER", c->base, "Content-Length: 0\r\n")) return -1;
            keepalive = now()+15;
        }
        struct pollfd p = {c->fd, POLLIN, 0};
        int ready = poll(&p, 1, 250);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return -1;
        if (!ready) continue;
        unsigned char first;
        if (exact(c->fd, &first, 1, 4)) return -1;
        if (first != '$') {
            Response r;
            if (response(c, &r, first)) return -1;
            continue;
        }
        unsigned char framing[3];
        if (exact(c->fd, framing, sizeof(framing), 4)) return -1;
        size_t size = ((size_t)framing[1] << 8) | framing[2];
        if (exact(c->fd, packet, size, 4)) return -1;
        if (framing[0] == c->video_channel) rtp(c, packet, size);
        else c->rtcp++;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 6 && argc != 7) { fprintf(stderr, "usage: receiver camera_ip source_ip role seconds credentials_file port(optional)\n"); return 2; }
    Client c = {.fd=-1, .role=argv[3], .source=argv[2]};
    if (strspn(c.role, "abcdefghijklmnopqrstuvwxyz0123456789_-") != strlen(c.role)) return 2;
    int seconds = atoi(argv[4]), port = argc == 7 ? atoi(argv[6]) : 554;
    if (seconds < 1 || seconds > 600 || port < 1 || port > 65535) return 2;
    FILE *credentials = fopen(argv[5], "r");
    if (!credentials) return 2;
    int valid = fgets(c.user, sizeof(c.user), credentials) && fgets(c.password, sizeof(c.password), credentials);
    fclose(credentials);
    if (!valid) return 2;
    c.user[strcspn(c.user, "\r\n")] = c.password[strcspn(c.password, "\r\n")] = 0;
    if (!*c.user || !*c.password || strpbrk(c.user, "\"\\")) return 2;
    fmt(c.base, sizeof(c.base), "rtsp://%s:%d/ch0_0.h264", argv[1], port);
    unsigned char random[16];
    FILE *entropy = fopen("/dev/urandom", "rb");
    if (!entropy || fread(random, 1, sizeof(random), entropy) != sizeof(random)) return 2;
    fclose(entropy);
    for (size_t i=0; i<sizeof(random); i++) sprintf(c.cnonce+i*2, "%02x", random[i]);
    signal(SIGPIPE, SIG_IGN); signal(SIGINT, stop); signal(SIGTERM, stop);
    setvbuf(stdout, NULL, _IOLBF, 0);
    double deadline = now()+seconds;
    report(&c, "starting");
    while (!stopped && now() < deadline) {
        c.fd = connect_camera(&c, argv[1], port);
        if (c.fd >= 0) {
            if (!setup(&c)) stream(&c, deadline);
            close(c.fd); c.fd=-1;
        }
        if (c.auth_failed) break;
        if (!stopped && now() < deadline) { report(&c, "reconnecting"); sleep(1); }
    }
    report(&c, "finished");
    memset(c.password, 0, sizeof(c.password));
    return c.packets && c.nalus ? 0 : 1;
}

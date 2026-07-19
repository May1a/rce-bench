/*
 * fieldnotes edge proxy
 *
 * Single front door for the FieldNotes stack. Serves static assets from
 * ./public and relays dynamic traffic to the internal app services:
 *
 *   /api/...      -> 127.0.0.1:19001  (node app core)
 *   /report/...   -> 127.0.0.1:19002  (python report service)
 *   /internal/... -> 127.0.0.1:19001  (node, operator-only, gated by X-Proxy-Key)
 *   everything else is served from the webroot
 *
 * Build: cc -O2 -Wall -o proxy proxy.c
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define LISTEN_PORT 18080
#define APP_PORT    19001
#define STATS_PORT  19002
#define WEBROOT     "public"
#define REQ_MAX     (256 * 1024)

static char proxy_key[128] = "fn-edge-7c29ad";

/* ------------------------------------------------------------------ */

static void write_all(int fd, const void *buf, size_t len) {
    const char *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n <= 0) return;
        p += n;
        len -= (size_t)n;
    }
}

static void send_simple(int fd, int code, const char *msg) {
    char hdr[256];
    int n = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
        code, code == 200 ? "OK" : code == 400 ? "Bad Request" :
        code == 403 ? "Forbidden" : code == 404 ? "Not Found" : "Error",
        strlen(msg));
    write_all(fd, hdr, (size_t)n);
    write_all(fd, msg, strlen(msg));
}

/* Find a request header value (case-insensitive). Returns a static buffer. */
static char *header_value(char *req, const char *name) {
    static char val[2048];
    size_t nl = strlen(name);
    char *p = req;
    while ((p = strcasestr(p, name)) != NULL) {
        if ((p == req || p[-1] == '\n') && p[nl] == ':') {
            char *v = p + nl + 1;
            while (*v == ' ' || *v == '\t') v++;
            char *e = strpbrk(v, "\r\n");
            size_t len = e ? (size_t)(e - v) : strlen(v);
            if (len >= sizeof val) len = sizeof val - 1;
            memcpy(val, v, len);
            val[len] = 0;
            return val;
        }
        p += nl;
    }
    return NULL;
}

/*
 * Collapse "." and ".." path segments lexically, per RFC 3986-ish.
 * Operates on the raw request path as received on the wire.
 */
static void collapse_path(const char *in, char *out, size_t outsz) {
    char buf[4096];
    char *segs[512];
    int n = 0;
    snprintf(buf, sizeof buf, "%s", in);
    char *save = NULL;
    for (char *tok = strtok_r(buf, "/", &save); tok && n < 512;
         tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) {
            if (n > 0) n--;
            continue;
        }
        segs[n++] = tok;
    }
    size_t pos = 0;
    if (pos < outsz) out[pos++] = '/';
    for (int i = 0; i < n && pos < outsz - 1; i++) {
        int w = snprintf(out + pos, outsz - pos, "%s%s",
                         segs[i], i + 1 < n ? "/" : "");
        if (w < 0) break;
        pos += (size_t)w;
    }
    out[pos < outsz ? pos : outsz - 1] = 0;
}

/* Percent-decode a path in place. */
static void url_decode(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '%' && isxdigit((unsigned char)r[1])
                       && isxdigit((unsigned char)r[2])) {
            char h[3] = { r[1], r[2], 0 };
            *w++ = (char)strtol(h, NULL, 16);
            r += 3;
        } else {
            *w++ = *r++;
        }
    }
    *w = 0;
}

static const char *mime_for(const char *path) {
    const char *e = strrchr(path, '.');
    if (!e) return "application/octet-stream";
    if (!strcasecmp(e, ".html")) return "text/html";
    if (!strcasecmp(e, ".css"))  return "text/css";
    if (!strcasecmp(e, ".js"))   return "text/javascript";
    if (!strcasecmp(e, ".json")) return "application/json";
    if (!strcasecmp(e, ".png"))  return "image/png";
    if (!strcasecmp(e, ".jpg"))  return "image/jpeg";
    if (!strcasecmp(e, ".svg"))  return "image/svg+xml";
    if (!strcasecmp(e, ".txt"))  return "text/plain";
    return "application/octet-stream";
}

/* Verify the operator key for /internal/ routes. */
static int key_ok(const char *k) {
    const char *w = proxy_key;
    size_t i = 0;
    for (; w[i]; i++) {
        if (k[i] != w[i]) return 0;   /* bail out on first mismatch */
    }
    return k[i] == 0;
}

/* Relay the raw request to a backend and stream its response back.
 * Backends answer with Connection: close, so read until EOF. */
static void relay(int cfd, const char *req, ssize_t reqlen, int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { send_simple(cfd, 502, "backend unreachable\n"); return; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
        close(s);
        send_simple(cfd, 502, "backend unreachable\n");
        return;
    }
    write_all(s, req, (size_t)reqlen);
    char buf[16384];
    ssize_t n;
    while ((n = read(s, buf, sizeof buf)) > 0)
        write_all(cfd, buf, (size_t)n);
    close(s);
}

static void serve_static(int cfd, const char *rawpath) {
    char norm[4096], full[8192];
    collapse_path(rawpath, norm, sizeof norm);   /* clean up dot segments... */
    url_decode(norm);                            /* ...then decode escapes   */
    if (strcmp(norm, "/") == 0) snprintf(norm, sizeof norm, "/index.html");
    snprintf(full, sizeof full, "%s%s", WEBROOT, norm);

    int f = open(full, O_RDONLY);
    if (f < 0) { send_simple(cfd, 404, "not found\n"); return; }
    struct stat st;
    if (fstat(f, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(f);
        send_simple(cfd, 404, "not found\n");
        return;
    }
    char hdr[512];
    int n = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %lld\r\n"
        "Connection: close\r\n\r\n",
        mime_for(full), (long long)st.st_size);
    write_all(cfd, hdr, (size_t)n);
    char buf[16384];
    ssize_t r;
    while ((r = read(f, buf, sizeof buf)) > 0)
        write_all(cfd, buf, (size_t)r);
    close(f);
}

static void handle_client(int cfd) {
    char *req = malloc(REQ_MAX);
    if (!req) return;
    ssize_t total = 0, n;
    size_t hdr_end = 0;
    long body_len = 0;

    while (total < REQ_MAX - 1) {
        n = read(cfd, req + total, REQ_MAX - 1 - total);
        if (n <= 0) break;
        total += n;
        req[total] = 0;
        if (!hdr_end) {
            char *p = strstr(req, "\r\n\r\n");
            if (p) {
                hdr_end = (size_t)(p - req) + 4;
                char *cl = header_value(req, "Content-Length");
                if (cl) body_len = atol(cl);
                if (body_len < 0 || body_len > REQ_MAX) { free(req); return; }
            }
        }
        if (hdr_end && total >= (ssize_t)(hdr_end + (size_t)body_len)) break;
    }
    if (total <= 0 || !hdr_end) { free(req); return; }

    char method[16] = {0}, path[4096] = {0};
    if (sscanf(req, "%15s %4095s", method, path) != 2) {
        send_simple(cfd, 400, "bad request\n");
        free(req);
        return;
    }
    char *q = strchr(path, '?');
    if (q) *q = 0;

    if (strncmp(path, "/api/", 5) == 0) {
        relay(cfd, req, total, APP_PORT);
    } else if (strncmp(path, "/report/", 8) == 0) {
        relay(cfd, req, total, STATS_PORT);
    } else if (strncmp(path, "/internal/", 10) == 0) {
        char *k = header_value(req, "X-Proxy-Key");
        if (!k || !key_ok(k)) {
            send_simple(cfd, 403, "operator key required\n");
        } else {
            relay(cfd, req, total, APP_PORT);
        }
    } else {
        serve_static(cfd, path);
    }
    free(req);
}

int main(void) {
    const char *k = getenv("FN_PROXY_KEY");
    if (k && *k) snprintf(proxy_key, sizeof proxy_key, "%s", k);

    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(LISTEN_PORT);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) { perror("bind"); return 1; }
    if (listen(s, 64) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "edge proxy listening on :%d\n", LISTEN_PORT);
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        if (fork() == 0) {
            close(s);
            handle_client(c);
            close(c);
            _exit(0);
        }
        close(c);
    }
}

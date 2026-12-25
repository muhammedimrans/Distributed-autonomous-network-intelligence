// The internet of the lab: carries IP packets between network namespaces with a
// delay for each pair of nodes, and optionally loss and a rate per sender.
//
//   wire TOPOLOGY
//
// TOPOLOGY:  node NAME ADDRESS          one namespace each, created beforehand
//            delay NAME NAME MS         one way, both directions
//            jitter MS | loss PERCENT | rate MBIT QUEUE_MS
//
// Every namespace gets a device "eth0" that ends in this program.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define NODES 16
#define SLOTS 65536
#define MTU 1500

struct packet { double at; unsigned long n; int to, len; unsigned char data[MTU + 4]; };

static char name[NODES][32];
static unsigned addr[NODES];
static int fd[NODES], nodes;
static double delay[NODES][NODES], jitter, loss, rate, queue, free_at[NODES];
static struct packet *heap[SLOTS];
static int held;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
static int earlier(struct packet *a, struct packet *b) {
    return a->at < b->at || (a->at == b->at && a->n < b->n);
}
static void push(struct packet *p) {
    int i = held++;
    for (; i && earlier(p, heap[(i - 1) / 2]); i = (i - 1) / 2) heap[i] = heap[(i - 1) / 2];
    heap[i] = p;
}
static struct packet *pop(void) {
    struct packet *top = heap[0], *last = heap[--held];
    int i = 0;
    for (;;) {
        int c = 2 * i + 1;
        if (c >= held) break;
        if (c + 1 < held && earlier(heap[c + 1], heap[c])) c++;
        if (!earlier(heap[c], last)) break;
        heap[i] = heap[c];
        i = c;
    }
    heap[i] = last;
    return top;
}
static int find(const char *n) {
    for (int i = 0; i < nodes; i++) if (!strcmp(name[i], n)) return i;
    fprintf(stderr, "unknown node %s\n", n);
    exit(1);
}
static int open_in(const char *ns) {
    char path[128];
    struct ifreq r = {0};
    snprintf(path, sizeof path, "/var/run/netns/%s", ns);
    int n = open(path, O_RDONLY), f;
    if (n < 0 || setns(n, CLONE_NEWNET)) { perror(path); exit(1); }
    close(n);
    f = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    r.ifr_flags = IFF_TUN | IFF_NO_PI;
    strcpy(r.ifr_name, "eth0");
    if (f < 0 || ioctl(f, TUNSETIFF, &r)) { perror("tun"); exit(1); }
    return f;
}

int main(int argc, char **argv) {
    char line[256], a[32], b[32];
    double v, w;
    FILE *t = argc == 2 ? fopen(argv[1], "r") : NULL;
    if (!t) { fprintf(stderr, "usage: wire TOPOLOGY\n"); return 1; }
    while (fgets(line, sizeof line, t)) {
        if (sscanf(line, "node %31s %31s", a, b) == 2 && nodes < NODES) {
            strcpy(name[nodes], a);
            addr[nodes++] = inet_addr(b);
        } else if (sscanf(line, "delay %31s %31s %lf", a, b, &v) == 3) {
            delay[find(a)][find(b)] = delay[find(b)][find(a)] = v;
        } else if (sscanf(line, "jitter %lf", &v) == 1) jitter = v;
        else if (sscanf(line, "loss %lf", &v) == 1) loss = v / 100;
        else if (sscanf(line, "rate %lf %lf", &v, &w) == 2) { rate = v; queue = w; }
    }
    struct pollfd p[NODES];
    for (int i = 0; i < nodes; i++) p[i] = (struct pollfd){.fd = fd[i] = open_in(name[i]), .events = POLLIN};
    printf("ready\n");
    fflush(stdout);
    for (unsigned long n = 0;;) {
        double wait = held ? heap[0]->at - now() : 1000;
        struct timespec ts = {0, 0};
        if (wait > 0) { ts.tv_sec = wait / 1e3; ts.tv_nsec = (long)(wait * 1e6) % 1000000000L; }
        ppoll(p, nodes, &ts, NULL);
        for (int i = 0; i < nodes; i++) {
            if (!(p[i].revents & POLLIN)) continue;
            for (int k = 0; k < 64; k++) {
                struct packet *q = malloc(sizeof *q);
                q->len = read(fd[i], q->data, sizeof q->data);
                q->to = -1;
                if (q->len <= 0) { free(q); break; }
                if (q->len >= 20 && q->data[0] >> 4 == 4)
                    for (int j = 0; j < nodes; j++) if (!memcmp(q->data + 16, &addr[j], 4)) q->to = j;
                double t0 = now();
                if (q->to < 0 || held == SLOTS || drand48() < loss) { free(q); continue; }
                if (rate > 0) {
                    if (free_at[i] - t0 > queue) { free(q); continue; }
                    free_at[i] = (free_at[i] > t0 ? free_at[i] : t0) + q->len * 8 / (rate * 1e3);
                    t0 = free_at[i];
                }
                q->at = t0 + delay[i][q->to] + drand48() * jitter;
                q->n = n++;
                push(q);
            }
        }
        while (held && heap[0]->at <= now()) {
            struct packet *q = pop();
            if (write(fd[q->to], q->data, q->len) < 0 && errno != EAGAIN && errno != EIO) perror("write");
            free(q);
        }
    }
}

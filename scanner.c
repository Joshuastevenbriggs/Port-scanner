
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <inttypes.h>
#include <ctype.h>

#define DEFAULT_TIMEOUT_MS 200
#define COMMON_PORTS 20
//can include a list of targets.
static const char *TARGETS[] = {
    "127.0.0.1"
};
static const size_t NUM_TARGETS = sizeof(TARGETS) / sizeof(TARGETS[0]);

static const int common_ports[COMMON_PORTS] = {
    20,21,22,23,25,53,67,68,80,110,123,135,139,143,161,389,443,445,3306,3389
};

static int scan_port(const char *ip, int port, int timeout_ms) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);

    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(sock);
        return 0;
    }

    int res = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    if (res == 0) { close(sock); return 1; }
    if (errno != EINPROGRESS) { close(sock); return 0; }

    fd_set wfds;
    struct timeval tv;
    FD_ZERO(&wfds);
    FD_SET(sock, &wfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    res = select(sock + 1, NULL, &wfds, NULL, &tv);
    if (res <= 0) { close(sock); return 0; }

    int soerr = 0;
    socklen_t len = sizeof(soerr);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &soerr, &len) < 0) { close(sock); return 0; }
    close(sock);
    return (soerr == 0);
}

static void sanitize_name(const char *in, char *out, size_t outlen) {
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < outlen; ++i) {
        char c = in[i];
        if (isalnum((unsigned char)c)) out[j++] = c;
        else out[j++] = '_';
    }
    out[j] = '\0';
}

static void create_filename_for_target(char *buf, size_t sz, const char *prefix, const char *target) {
    char safe[128];
    sanitize_name(target, safe, sizeof(safe));
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    snprintf(buf, sz, "%s_%s_%04d%02d%02d_%02d%02d%02d.csv",
             prefix,
             safe,
             tm.tm_year+1900, tm.tm_mon+1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec);
}

static void write_header(FILE *f, const char *target) {
    fprintf(f, "target,port,status\n");
    fflush(f);
}

static void scan_and_save_for_target(const char *target, int *ports, size_t n, int timeout_ms) {
    char fname[256];
    create_filename_for_target(fname, sizeof(fname), "scan", target);
    FILE *out = fopen(fname, "w");
    if (!out) out = stdout;
    write_header(out, target);

    time_t start = time(NULL);
    uint64_t open_count = 0;
    for (size_t i = 0; i < n; ++i) {
        int p = ports[i];
        int is_open = scan_port(target, p, timeout_ms);
        if (is_open) {
            fprintf(out, "%s,%d,OPEN\n", target, p);
            open_count++;
        } else {
            fprintf(out, "%s,%d,closed\n", target, p);
        }
        if (out != stdout) fflush(out);

        if ((i % 250 == 0) || (i + 1 == n)) {
            time_t now = time(NULL);
            double elapsed = difftime(now, start);
            double done_pct = (100.0 * (i + 1)) / (double)n;
            printf("\rTarget: %s | Scanned: %6zu/%zu (%.2f%%) | Open: %" PRIu64 " | Elapsed: %.1fs",
                   target, i + 1, n, done_pct, open_count, elapsed);
            fflush(stdout);
        }
    }
    time_t stop = time(NULL);
    double total = difftime(stop, start);
    printf("\nScan for %s complete. Ports scanned: %zu, Open: %" PRIu64 ", Time: %.1f s\n",
           target, n, open_count, total);

    if (out != stdout) {
        fclose(out);
        printf("Results for %s saved to %s\n", target, fname);
    }
}

static int *build_full_ports(size_t *out_n) {
    *out_n = 65535;
    int *arr = malloc((*out_n) * sizeof(int));
    if (!arr) { *out_n = 0; return NULL; }
    for (size_t i = 0; i < *out_n; ++i) arr[i] = (int)(i + 1);
    return arr;
}
static int *build_common_ports(size_t *out_n) {
    *out_n = COMMON_PORTS;
    int *arr = malloc((*out_n) * sizeof(int));
    if (!arr) { *out_n = 0; return NULL; }
    for (size_t i = 0; i < *out_n; ++i) arr[i] = common_ports[i];
    return arr;
}
static int *build_range_ports(int a, int b, size_t *out_n) {
    if (a < 1) a = 1;
    if (b > 65535) b = 65535;
    if (a > b) { *out_n = 0; return NULL; }
    *out_n = (size_t)(b - a + 1);
    int *arr = malloc((*out_n) * sizeof(int));
    if (!arr) { *out_n = 0; return NULL; }
    for (size_t i = 0; i < *out_n; ++i) arr[i] = a + (int)i;
    return arr;
}

int main(void) {
    printf("=== Single-threaded TCP Port Scanner (Editable TARGETS array) ===\n");
    printf("Default TARGETS in source (edit TARGETS[] at top to add multiple targets).\n");
    printf("Current configured targets (%zu):\n", NUM_TARGETS);
    for (size_t i = 0; i < NUM_TARGETS; ++i) printf("  %zu) %s\n", i+1, TARGETS[i]);
    printf("\nIMPORTANT: Do NOT scan hosts you don't have permission to test.\n\n");

    while (1) {
        printf("\nMenu:\n");
        printf(" 1) Full scan (1-65535)\n");
        printf(" 2) Common ports scan\n");
        printf(" 3) Custom range scan\n");
        printf(" 4) Single port scan\n");
        printf(" 5) Exit\n");
        printf("Enter choice: ");

        int choice;
        if (scanf("%d", &choice) != 1) { while (getchar()!='\n'); printf("Invalid input\n"); continue; }

        int timeout_ms = DEFAULT_TIMEOUT_MS;
        printf("Enter timeout per port in ms (default %d): ", DEFAULT_TIMEOUT_MS);
        if (scanf("%d", &timeout_ms) != 1) { while (getchar()!='\n'); timeout_ms = DEFAULT_TIMEOUT_MS; }
        if (timeout_ms < 10) timeout_ms = 10;

        int *ports = NULL;
        size_t nports = 0;

        if (choice == 1) {
            ports = build_full_ports(&nports);
            if (!ports) { printf("Memory error\n"); continue; }
            printf("Prepared full scan (%zu ports). This may take a long time.\n", nports);
        } else if (choice == 2) {
            ports = build_common_ports(&nports);
            if (!ports) { printf("Memory error\n"); continue; }
            printf("Prepared common ports (%zu ports).\n", nports);
        } else if (choice == 3) {
            int a, b;
            printf("Enter start and end port (e.g. 1000 2000): ");
            if (scanf("%d %d", &a, &b) != 2) { while(getchar()!='\n'); printf("Invalid input\n"); continue; }
            ports = build_range_ports(a, b, &nports);
            if (!ports || nports == 0) { printf("Invalid range or memory error\n"); free(ports); continue; }
            printf("Prepared custom range (%d-%d => %zu ports).\n", a, b, nports);
        } else if (choice == 4) {
            int p;
            printf("Enter port to scan: ");
            if (scanf("%d", &p) != 1) { while(getchar()!='\n'); printf("Invalid input\n"); continue; }
            if (p < 1 || p > 65535) { printf("Port out of range\n"); continue; }
            nports = 1;
            ports = malloc(sizeof(int));
            if (!ports) { printf("Memory error\n"); continue; }
            ports[0] = p;
            printf("Prepared single port\n");
        } else if (choice == 5) {
            printf("Exiting.\n");
            break;
        } else {
            printf("Invalid choice\n");
            continue;
        }

        for (size_t ti = 0; ti < NUM_TARGETS; ++ti) {
            printf("\n=== Starting scan for target: %s ===\n", TARGETS[ti]);
            scan_and_save_for_target(TARGETS[ti], ports, nports, timeout_ms);
        }

        free(ports);
    }

    return 0;
}

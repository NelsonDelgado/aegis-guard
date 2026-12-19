/* AegisGuard Phase 6 Purple Team Validation Harness (memfd_create + dlopen)
 *
 * Benign lab test harness for verifying Phase 4 LKM Maple Tree detection of
 * in-memory shared objects (AEGIS_VMA_FLAG_MEMFD) and Phase 5 remote attestation
 * rejection (ERR ATTEST_VMA_ANOMALY).
 *
 * Loads ONLY our own benign dummy library (libdummy_untrusted.so), which exports
 * aegis_dummy_ping() returning 7.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef int (*dummy_ping_fn)(void);

static int send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int recv_line(int fd, char *out, size_t cap) {
    size_t pos = 0;
    while (pos + 1 < cap) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        if (ch == '\n') break;
        if (ch != '\r') out[pos++] = ch;
    }
    out[pos] = '\0';
    return (int)pos;
}

static int query_daemon_attest(const char *sock_path, unsigned long long nonce,
                               unsigned long long *out_flags,
                               unsigned long long *out_kmac,
                               int *out_vma_clean) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    strcpy(addr.sun_path, sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    char req[128];
    int req_len = snprintf(req, sizeof(req), "ATTEST_REPORT %d 0x%016llx\n",
                           (int)getpid(), nonce);
    if (req_len <= 0 || send_all(fd, req, (size_t)req_len) != 0) {
        close(fd);
        return -1;
    }

    char line[512];
    int n = recv_line(fd, line, sizeof(line));
    close(fd);
    if (n <= 0) return -1;

    printf("DAEMON_REPORT %s\n", line);
    fflush(stdout);

    if (strncmp(line, "ATTEST_REPORT ", 14) != 0) {
        return -1;
    }

    const char *pf = strstr(line, "flags=");
    const char *pk = strstr(line, "kmac=");
    const char *pv = strstr(line, "vma_clean=");
    if (!pf || !pk || !pv) return -1;

    *out_flags = strtoull(pf + 6, NULL, 0);
    *out_kmac = strtoull(pk + 5, NULL, 0);
    *out_vma_clean = atoi(pv + 10);
    return 0;
}

static int run_attest_check(const char *host, int port,
                            const char *daemon_sock, const char *text_hash) {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &srv.sin_addr) != 1) {
        fprintf(stderr, "invalid host: %s\n", host);
        close(sfd);
        return 1;
    }
    if (connect(sfd, (struct sockaddr *)&srv, sizeof(srv)) != 0) {
        perror("connect");
        close(sfd);
        return 1;
    }

    char line[512];
    recv_line(sfd, line, sizeof(line)); /* banner */

    send_all(sfd, "HELLO memfd_probe\n", strlen("HELLO memfd_probe\n"));
    recv_line(sfd, line, sizeof(line)); /* WELCOME */

    send_all(sfd, "CHALLENGE\n", strlen("CHALLENGE\n"));
    recv_line(sfd, line, sizeof(line)); /* OK CHALLENGE NONCE=0x... */
    const char *pn = strstr(line, "NONCE=");
    if (!pn) {
        fprintf(stderr, "unexpected challenge response: %s\n", line);
        close(sfd);
        return 1;
    }
    unsigned long long nonce = strtoull(pn + 6, NULL, 0);

    unsigned long long kflags = 0, kmac = 0;
    int vma_clean = -1;
    if (query_daemon_attest(daemon_sock, nonce, &kflags, &kmac, &vma_clean) != 0) {
        fprintf(stderr, "daemon ATTEST_REPORT failed\n");
        close(sfd);
        return 1;
    }

    char attest_cmd[512];
    int alen = snprintf(attest_cmd, sizeof(attest_cmd),
                        "ATTEST 0x%016llx %d %s 0x%016llx 0x0000000000000000 0x%016llx\n",
                        nonce, (int)getpid(), text_hash, kflags, kmac);
    send_all(sfd, attest_cmd, (size_t)alen);
    recv_line(sfd, line, sizeof(line));
    printf("SERVER_ATTEST %s\n", line);
    fflush(stdout);

    send_all(sfd, "QUIT\n", 5);
    close(sfd);
    return 0;
}

int main(int argc, char **argv) {
    const char *lib_path = "./redteam-suite/shellcode-injector/libdummy_untrusted.so";
    int hold_sec = 10;
    const char *attest_host = NULL;
    int attest_port = 0;
    const char *daemon_sock = NULL;
    const char *text_hash = NULL;
    int wait_stdin = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (strcmp(argv[i], "--hold-sec") == 0 && i + 1 < argc) {
            hold_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--wait-stdin") == 0) {
            wait_stdin = 1;
        } else if (strcmp(argv[i], "--attest") == 0 && i + 4 < argc) {
            attest_host = argv[++i];
            attest_port = atoi(argv[++i]);
            daemon_sock = argv[++i];
            text_hash = argv[++i];
        } else {
            fprintf(stderr,
                    "Usage: %s [--lib path.so] [--hold-sec N] [--wait-stdin] "
                    "[--attest host port daemon.sock sha256]\n",
                    argv[0]);
            return 1;
        }
    }

    int src_fd = open(lib_path, O_RDONLY);
    if (src_fd < 0) {
        perror("open(lib)");
        return 1;
    }

    int mfd = memfd_create("aegis_memfd_test", MFD_CLOEXEC);
    if (mfd < 0) {
        perror("memfd_create");
        close(src_fd);
        return 1;
    }

    char copy_buf[8192];
    ssize_t rd;
    while ((rd = read(src_fd, copy_buf, sizeof(copy_buf))) > 0) {
        if (send_all(mfd, copy_buf, (size_t)rd) != 0) {
            perror("write(memfd)");
            close(mfd);
            close(src_fd);
            return 1;
        }
    }
    close(src_fd);
    if (rd < 0) {
        perror("read(lib)");
        close(mfd);
        return 1;
    }

    char fd_path[64];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", mfd);
    void *handle = dlopen(fd_path, RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", fd_path, dlerror());
        close(mfd);
        return 1;
    }

    dummy_ping_fn ping_fn = (dummy_ping_fn)dlsym(handle, "aegis_dummy_ping");
    int ping_res = ping_fn ? ping_fn() : -1;

    printf("READY PID=%d FD=%d RESULT=%d PATH=%s\n",
           (int)getpid(), mfd, ping_res, fd_path);
    fflush(stdout);

    if (wait_stdin) {
        char buf[32];
        if (!fgets(buf, sizeof(buf), stdin)) {
            /* proceed on EOF */
        }
    }

    int rc = 0;
    if (attest_host && daemon_sock && text_hash) {
        rc = run_attest_check(attest_host, attest_port, daemon_sock, text_hash);
    } else if (hold_sec > 0) {
        sleep((unsigned int)hold_sec);
    }

    dlclose(handle);
    close(mfd);
    return rc;
}

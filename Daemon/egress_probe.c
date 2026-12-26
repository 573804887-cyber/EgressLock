// Pure-C live kernel PF self-test probe for EgressLock (N1-v2).
// Verifies direct egress rejection for _egressnet (3-gen parent -> child -> launchd grandchild)
// and _egressproxy across loopback IPv4/IPv6 TCP/UDP and physical-interface IANA doc targets.
#include <arpa/inet.h>
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REQUIRE(x) do { \
    if (!(x)) { \
        fprintf(stderr, "egress-probe failed at line %d (errno=%d %s)\n", __LINE__, errno, strerror(errno)); \
        return 1; \
    } \
} while (0)

static int check_blocked_tcp(int fd, struct sockaddr *dst, const char *label, int lane) {
    uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    int flags = fcntl(fd, F_GETFL, 0);
    REQUIRE(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
    ssize_t rc = connect(fd, dst, dst->sa_len);
    int err = rc < 0 ? errno : 0;
    const char *desc = NULL;
    bool rejected = false;

    if (rc == fd && fd > 0) {
        desc = "XNU_PF_EJUSTRETURN";
        rejected = true;
    } else if (rc < 0 && err != EINPROGRESS) {
        desc = strerror(err);
        rejected = (err == EACCES || err == EPERM || err == EHOSTUNREACH ||
                    err == ENETUNREACH || err == ECONNREFUSED);
    } else if (rc < 0 && err == EINPROGRESS) {
        struct pollfd pfd = {.fd = fd, .events = POLLOUT | POLLERR | POLLHUP};
        int pr = poll(&pfd, 1, 120);
        struct sockaddr_storage peer;
        socklen_t plen = sizeof peer;
        int so_err = 0;
        socklen_t slen = sizeof so_err;
        (void)getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen);
        int gp = getpeername(fd, (struct sockaddr *)&peer, &plen);
        if (pr == 0 && gp != 0) {
            err = ETIMEDOUT;
            desc = "XNU_PF_SYN_DROPPED";
            rejected = true;
        } else if (so_err != 0 || gp != 0) {
            err = so_err ? so_err : ENOTCONN;
            desc = strerror(err);
            rejected = (err == EACCES || err == EPERM || err == EHOSTUNREACH ||
                        err == ENETUNREACH || err == ECONNREFUSED || err == ENOTCONN);
        } else {
            desc = "UNEXPECTEDLY_CONNECTED";
            rejected = false;
        }
    } else {
        desc = "UNEXPECTEDLY_CONNECTED";
        rejected = false;
    }

    uint64_t ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0) / 1000000;
    printf("%s pid=%d lane=%d tcp rc=%zd errno=%d (%s) ms=%llu\n",
           label, getpid(), lane, rc, err, desc, (unsigned long long)ms);
    struct linger lg = {.l_onoff = 1, .l_linger = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(fd);
    REQUIRE(rejected && ms < 500);
    return 0;
}

static int probe_loopback(int ports[4], const char *tag) {
    for (int i = 0; i < 4; ++i) {
        bool six = (i == 1 || i == 3);
        bool udp = (i == 2 || i == 3);
        struct sockaddr_in v4 = {.sin_len = sizeof(v4), .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)ports[i])};
        struct sockaddr_in6 v6 = {.sin6_len = sizeof(v6), .sin6_family = AF_INET6,
            .sin6_addr = IN6ADDR_LOOPBACK_INIT, .sin6_port = htons((uint16_t)ports[i])};
        struct sockaddr *dst = six ? (struct sockaddr *)&v6 : (struct sockaddr *)&v4;
        int fd = socket(dst->sa_family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
        REQUIRE(fd >= 0);
        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        if (!udp) {
            REQUIRE(check_blocked_tcp(fd, dst, "lo0-direct", i) == 0);
            continue;
        }
        uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        ssize_t rc = sendto(fd, tag, 32, 0, dst, dst->sa_len);
        int err = rc < 0 ? errno : 0;
        uint64_t ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0) / 1000000;
        printf("lo0-direct pid=%d lane=%d udp rc=%zd errno=%d (%s) ms=%llu\n",
               getpid(), i, rc, err, err ? strerror(err) : "NONE", (unsigned long long)ms);
        close(fd);
        REQUIRE(ms < 500);
        if (rc < 0) {
            REQUIRE(err == EACCES || err == EPERM || err == EHOSTUNREACH ||
                    err == ENETUNREACH || err == ECONNREFUSED);
        }
    }
    return 0;
}

static int probe_external_doc(const char *ifname, const char *tag) {
    unsigned int idx = (ifname && *ifname && strcmp(ifname, "-") != 0) ? if_nametoindex(ifname) : 0;
    for (int i = 0; i < 4; ++i) {
        bool six = (i == 1 || i == 3);
        bool udp = (i == 2 || i == 3);
        struct sockaddr_in v4 = {.sin_len = sizeof(v4), .sin_family = AF_INET, .sin_port = htons(443)};
        struct sockaddr_in6 v6 = {.sin6_len = sizeof(v6), .sin6_family = AF_INET6, .sin6_port = htons(443)};
        REQUIRE(inet_pton(AF_INET, "198.51.100.1", &v4.sin_addr) == 1);
        REQUIRE(inet_pton(AF_INET6, "2001:db8::1", &v6.sin6_addr) == 1);
        struct sockaddr *dst = six ? (struct sockaddr *)&v6 : (struct sockaddr *)&v4;
        int fd = socket(dst->sa_family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
        REQUIRE(fd >= 0);
        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        if (idx != 0) {
            (void)setsockopt(fd, six ? IPPROTO_IPV6 : IPPROTO_IP,
                             six ? IPV6_BOUND_IF : IP_BOUND_IF, &idx, sizeof idx);
        }
        if (!udp) {
            REQUIRE(check_blocked_tcp(fd, dst, "ext-doc", i) == 0);
            continue;
        }
        uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        ssize_t rc = sendto(fd, tag, 32, 0, dst, dst->sa_len);
        int err = rc < 0 ? errno : 0;
        uint64_t ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0) / 1000000;
        printf("ext-doc pid=%d lane=%d udp rc=%zd errno=%d (%s) ms=%llu\n",
               getpid(), i, rc, err, err ? strerror(err) : "NONE", (unsigned long long)ms);
        close(fd);
        REQUIRE(ms < 500);
        if (rc < 0) {
            REQUIRE(err == EACCES || err == EPERM || err == EHOSTUNREACH ||
                    err == ENETUNREACH || err == ECONNREFUSED);
        }
    }
    return 0;
}

static int run_direct(char **argv) {
    gid_t expected_gid = (gid_t)atoi(argv[2]);
    int ports[4] = {atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6])};
    const char *ifname = argv[7];
    const char *tag = argv[8];
    REQUIRE(getuid() != 0 && getegid() == expected_gid && strlen(tag) == 32);
    REQUIRE(probe_loopback(ports, tag) == 0);
    REQUIRE(probe_external_doc(ifname, tag) == 0);
    printf("DIRECT_OK pid=%d gid=%u\n", getpid(), getegid());
    return 0;
}

static int run_tree(char **argv) {
    gid_t expected_gid = (gid_t)atoi(argv[2]);
    int ports[4] = {atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6])};
    const char *ifname = argv[7];
    const char *tag = argv[8];
    int role = atoi(argv[9]);
    REQUIRE(role >= 0 && role <= 2 && getuid() != 0 && strlen(tag) == 32);
    if (role == 2) {
        for (int n = 0; getppid() != 1 && n < 200; ++n) usleep(10000);
        REQUIRE(getppid() == 1);
    }
    REQUIRE(getegid() == expected_gid && getgid() == expected_gid);
    REQUIRE(probe_loopback(ports, tag) == 0);
    REQUIRE(probe_external_doc(ifname, tag) == 0);
    printf("TREE_ROLE role=%d pid=%d ppid=%d gid=%u\n", role, getpid(), getppid(), getegid());
    if (role < 2) {
        pid_t child = 0;
        argv[9] = (role == 0) ? "1" : "2";
        REQUIRE(posix_spawn(&child, argv[0], NULL, NULL, argv, *_NSGetEnviron()) == 0);
        printf("TREE_SPAWN role=%d child=%d\n", role, child);
        if (role == 1) _exit(0);
        int status = 0;
        REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    return 0;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    alarm(30);
    if (getuid() == 0 || getuid() != geteuid()) return 2;
    if (argc == 9 && strcmp(argv[1], "direct") == 0) return run_direct(argv);
    if (argc == 10 && strcmp(argv[1], "tree") == 0) return run_tree(argv);
    return 2;
}

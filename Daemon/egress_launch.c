// Hardcoded privilege-dropping exec helper for EgressLock (N1-v2).
// Installed root:wheel 0700 under /Library/Application Support/EgressLock/bin/egress-launch.
// Never accepts arbitrary executable paths from argv; resolves app targets ONLY from
// root-owned /Library/Application Support/EgressLock/allowed-apps.tsv.
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *ALLOWED_TSV = "/Library/Application Support/EgressLock/allowed-apps.tsv";
static const char *SINGBOX_BIN = "/Library/Application Support/EgressLock/bin/sing-box";
static const char *PROBE_BIN = "/Library/Application Support/EgressLock/bin/egress-probe";

static void close_extra_fds(int keep_stdin, int keep_extra_fd) {
    int maxfd = (int)sysconf(_SC_OPEN_MAX);
    if (maxfd < 256 || maxfd > 8192) maxfd = 1024;
    int start = keep_stdin ? 3 : 0;
    for (int fd = start; fd < maxfd; ++fd) {
        if (fd == keep_extra_fd) continue;
        (void)close(fd);
    }
}

static bool parse_u32(const char *s, unsigned long *out) {
    if (!s || !*s) return false;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno || !end || *end != '\0') return false;
    *out = v;
    return true;
}

static int drop_privs(uid_t uid, gid_t primary_gid, const char *username, bool keep_user_groups,
                      char *errbuf, size_t errlen) {
    // macOS XNU enforces NGROUPS_MAX (16) on setgroups(2); passing >16 returns EINVAL.
    gid_t groups[NGROUPS_MAX];
    int ngroups = 0;
    groups[ngroups++] = primary_gid;

    if (keep_user_groups) {
        if (primary_gid != 20 && ngroups < NGROUPS_MAX) {
            groups[ngroups++] = 20;
        }
        if (username && *username) {
            int raw_n = NGROUPS_MAX;
            int raw[NGROUPS_MAX];
            if (getgrouplist(username, (int)primary_gid, raw, &raw_n) == 0 || raw_n > 0) {
                if (raw_n > NGROUPS_MAX) raw_n = NGROUPS_MAX;
                for (int i = 0; i < raw_n && ngroups < NGROUPS_MAX; ++i) {
                    gid_t g = (gid_t)raw[i];
                    bool seen = false;
                    for (int j = 0; j < ngroups; ++j) {
                        if (groups[j] == g) { seen = true; break; }
                    }
                    if (!seen) groups[ngroups++] = g;
                }
            }
        }
    }

    if (setgroups(ngroups, groups) != 0) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "setgroups(%d) failed: %s", ngroups, strerror(errno));
        return 1;
    }
    if (setgid(primary_gid) != 0) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "setgid(%u) failed: %s", primary_gid, strerror(errno));
        return 1;
    }
    if (setuid(uid) != 0) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "setuid(%u) failed: %s", uid, strerror(errno));
        return 1;
    }
    if (getuid() != uid || geteuid() != uid || getgid() != primary_gid || getegid() != primary_gid) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "credential verification failed");
        return 1;
    }
    return 0;
}

// Look up bundle_id in root-owned allowed-apps.tsv:
// Format per line: <bundle_id>\t<exec_path>\t<chromium_flag: 0|1>\n
static bool lookup_allowed_app(const char *bundle_id, char *exec_out, size_t exec_sz, bool *is_chromium) {
    struct stat st;
    if (lstat(ALLOWED_TSV, &st) != 0) return false;
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0) return false;

    FILE *f = fopen(ALLOWED_TSV, "r");
    if (!f) return false;
    char line[PATH_MAX + 256];
    bool found = false;
    while (fgets(line, sizeof line, f)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        char *t1 = strchr(line, '\t');
        if (!t1) continue;
        *t1 = '\0';
        char *path = t1 + 1;
        char *t2 = strchr(path, '\t');
        if (!t2) continue;
        *t2 = '\0';
        char *flag = t2 + 1;
        if (strcmp(line, bundle_id) == 0 && path[0] == '/' && strlen(path) < exec_sz) {
            snprintf(exec_out, exec_sz, "%s", path);
            *is_chromium = (strcmp(flag, "1") == 0);
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static int launch_app(int argc, char **argv) {
    // --app <uid> <egressnet_gid> <port> <username> <homedir> <bundle_id>
    if (argc != 8) {
        fprintf(stderr, "usage: egress-launch --app <uid> <gid> <port> <user> <home> <bundle_id>\n");
        return 2;
    }
    unsigned long uid_v = 0, gid_v = 0, port_v = 0;
    if (!parse_u32(argv[2], &uid_v) || !parse_u32(argv[3], &gid_v) || !parse_u32(argv[4], &port_v)) {
        return 2;
    }
    if (uid_v < 501 || gid_v <= 500 || port_v < 1024 || port_v > 65535) {
        fprintf(stderr, "egress-launch: invalid app parameters\n");
        return 2;
    }
    const char *username = argv[5];
    const char *homedir = argv[6];
    const char *bundle_id = argv[7];
    if (!username[0] || homedir[0] != '/' || !bundle_id[0]) return 2;

    char exec_path[PATH_MAX];
    bool is_chromium = false;
    if (!lookup_allowed_app(bundle_id, exec_path, sizeof exec_path, &is_chromium)) {
        fprintf(stderr, "egress-launch: app '%s' not in root-verified allowlist\n", bundle_id);
        return 3;
    }

    int errpipe[2];
    if (pipe(errpipe) != 0) {
        fprintf(stderr, "egress-launch: pipe failed: %s\n", strerror(errno));
        return 1;
    }
    (void)fcntl(errpipe[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(errpipe[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        close(errpipe[0]);
        close(errpipe[1]);
        return 1;
    }
    if (pid > 0) {
        close(errpipe[1]);
        char msg[256] = {0};
        ssize_t n = read(errpipe[0], msg, sizeof(msg) - 1);
        close(errpipe[0]);
        if (n > 0) {
            fprintf(stderr, "egress-launch: %s\n", msg);
            (void)waitpid(pid, NULL, WNOHANG);
            return 1;
        }
        printf("%d\n", (int)pid);
        return 0;
    }

    close(errpipe[0]);
    (void)setsid();

    char errbuf[256] = {0};
    if (drop_privs((uid_t)uid_v, (gid_t)gid_v, username, true, errbuf, sizeof errbuf) != 0) {
        (void)write(errpipe[1], errbuf, strlen(errbuf));
        _exit(1);
    }
    (void)chdir(homedir);

    char tmpdir[PATH_MAX];
    size_t tlen = confstr(_CS_DARWIN_USER_TEMP_DIR, tmpdir, sizeof tmpdir);
    if (tlen == 0 || tlen >= sizeof tmpdir || tmpdir[0] != '/') {
        snprintf(tmpdir, sizeof tmpdir, "/tmp");
    }

    close_extra_fds(0, errpipe[1]);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        (void)dup2(devnull, 0);
        (void)dup2(devnull, 1);
        (void)dup2(devnull, 2);
        if (devnull > 2) close(devnull);
    }

    char proxy_arg[64];
    char http_env[64], https_env[64], all_env[64], http_lo[64], https_lo[64], all_lo[64];
    char home_env[PATH_MAX + 16], user_env[128], logname_env[128], tmp_env[PATH_MAX + 16];

    snprintf(proxy_arg, sizeof proxy_arg, "--proxy-server=http://127.0.0.1:%lu", port_v);
    snprintf(http_env, sizeof http_env, "HTTP_PROXY=http://127.0.0.1:%lu", port_v);
    snprintf(https_env, sizeof https_env, "HTTPS_PROXY=http://127.0.0.1:%lu", port_v);
    snprintf(all_env, sizeof all_env, "ALL_PROXY=socks5h://127.0.0.1:%lu", port_v);
    snprintf(http_lo, sizeof http_lo, "http_proxy=http://127.0.0.1:%lu", port_v);
    snprintf(https_lo, sizeof https_lo, "https_proxy=http://127.0.0.1:%lu", port_v);
    snprintf(all_lo, sizeof all_lo, "all_proxy=socks5h://127.0.0.1:%lu", port_v);
    snprintf(home_env, sizeof home_env, "HOME=%s", homedir);
    snprintf(user_env, sizeof user_env, "USER=%s", username);
    snprintf(logname_env, sizeof logname_env, "LOGNAME=%s", username);
    snprintf(tmp_env, sizeof tmp_env, "TMPDIR=%s", tmpdir);

    char *child_argv_chromium[] = { exec_path, proxy_arg, NULL };
    char *child_argv_native[] = { exec_path, NULL };
    char **child_argv = is_chromium ? child_argv_chromium : child_argv_native;

    char *child_env[] = {
        home_env,
        user_env,
        logname_env,
        tmp_env,
        "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG=en_US.UTF-8",
        "MallocNanoZone=0",
        "NO_PROXY=127.0.0.1,localhost,::1",
        "no_proxy=127.0.0.1,localhost,::1",
        http_env,
        https_env,
        all_env,
        http_lo,
        https_lo,
        all_lo,
        NULL
    };

    execve(exec_path, child_argv, child_env);
    snprintf(errbuf, sizeof errbuf, "execve(%s) failed: %s", exec_path, strerror(errno));
    (void)write(errpipe[1], errbuf, strlen(errbuf));
    _exit(127);
}

static int launch_singbox(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: egress-launch --singbox <uid> <proxy_gid>\n");
        return 2;
    }
    unsigned long uid_v = 0, gid_v = 0;
    if (!parse_u32(argv[2], &uid_v) || !parse_u32(argv[3], &gid_v)) return 2;
    if (uid_v == 0 || gid_v <= 500) return 2;

    char errbuf[256] = {0};
    if (drop_privs((uid_t)uid_v, (gid_t)gid_v, NULL, false, errbuf, sizeof errbuf) != 0) {
        fprintf(stderr, "egress-launch: %s\n", errbuf);
        return 1;
    }
    (void)chdir("/");
    close_extra_fds(1, -1);

    char *child_argv[] = { (char *)SINGBOX_BIN, "run", "-c", "/dev/stdin", NULL };
    char *child_env[] = { "PATH=/usr/bin:/bin", "HOME=/var/empty", "TMPDIR=/tmp", NULL };
    execve(SINGBOX_BIN, child_argv, child_env);
    fprintf(stderr, "egress-launch: execve sing-box failed: %s\n", strerror(errno));
    return 127;
}

static int launch_probe(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: egress-launch --probe <uid> <gid> <args...>\n");
        return 2;
    }
    unsigned long uid_v = 0, gid_v = 0;
    if (!parse_u32(argv[2], &uid_v) || !parse_u32(argv[3], &gid_v)) return 2;
    if (uid_v == 0) return 2;

    char errbuf[256] = {0};
    if (drop_privs((uid_t)uid_v, (gid_t)gid_v, NULL, gid_v != 20, errbuf, sizeof errbuf) != 0) {
        fprintf(stderr, "egress-launch: %s\n", errbuf);
        return 1;
    }
    (void)chdir("/tmp");
    close_extra_fds(1, -1);

    char **child_argv = calloc((size_t)(argc - 2), sizeof(char *));
    if (!child_argv) return 1;
    child_argv[0] = (char *)PROBE_BIN;
    for (int i = 4; i < argc; ++i) child_argv[i - 3] = argv[i];
    child_argv[argc - 3] = NULL;

    char *child_env[] = { "PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp", "LC_ALL=C", NULL };
    execve(PROBE_BIN, child_argv, child_env);
    fprintf(stderr, "egress-launch: execve egress-probe failed: %s\n", strerror(errno));
    return 127;
}

int main(int argc, char **argv) {
    if (geteuid() != 0) {
        fprintf(stderr, "egress-launch: must run as root\n");
        return 1;
    }
    if (argc < 2) return 2;
    if (strcmp(argv[1], "--app") == 0) return launch_app(argc, argv);
    if (strcmp(argv[1], "--singbox") == 0) return launch_singbox(argc, argv);
    if (strcmp(argv[1], "--probe") == 0) return launch_probe(argc, argv);
    return 2;
}

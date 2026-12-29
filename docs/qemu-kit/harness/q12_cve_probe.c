/* Q12 重建版：CVE 存活前置探针（只做不破坏的行为判定，不真触发 UAF）。
 * 判定读法见每个 printf 的 "判定：" 行。syscall 号用 aarch64。 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#ifndef IPV6_ADDRFORM
#define IPV6_ADDRFORM 1        /* linux/in6.h:155，7 是 IPV6_CHECKSUM */
#endif

static void p53361(void) {
    printf("\n--- CVE-2026-53361 AF_UNIX GC vs MSG_OOB 前置 ---\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { printf("    socketpair errno=%d\n", errno); return; }
    errno = 0;
    ssize_t n = send(sv[0], "x", 1, MSG_OOB);
    int se = errno;
    errno = 0;
    char c = 0;
    ssize_t m = recv(sv[1], &c, 1, MSG_OOB);
    int re = errno;
    printf("    send(MSG_OOB) -> %zd errno=%d %s\n", n, se, strerror(se));
    printf("    recv(MSG_OOB) -> %zd errno=%d %s\n", m, re, strerror(re));
    close(sv[0]); close(sv[1]);
    if (n == 1 && m == 1) printf("    判定：前置成立（OOB 通路仍在）\n");
    else if (n < 0 && (se == EOPNOTSUPP || se == EINVAL)) printf("    判定：出局（OOB 已被拒）\n");
    else printf("    判定：证据不足\n");
}

static void p143204(void) {
    printf("\n--- CVE-2026-143204 TCP role-switch 主判据 ---\n");
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(31337),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int l = socket(AF_INET, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (void *)&a, sizeof a) || listen(l, 1)) { printf("    预置 errno=%d\n", errno); return; }
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (void *)&a, sizeof a)) { printf("    connect errno=%d\n", errno); return; }
    int cl = accept(l, NULL, 0);
    if (cl < 0) { printf("    accept errno=%d\n", errno); return; }
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    errno = 0;
    printf("    connect(AF_UNSPEC) -> %d errno=%d\n", connect(cl, &u, sizeof u), errno);
    errno = 0;
    int r = listen(cl, 4);
    printf("    断开后 listen() -> %d errno=%d %s\n", r, errno, strerror(errno));
    printf("    判定：%s\n", r == 0 ? "未修（适用）" : (errno == EINVAL ? "已修" : "需复核"));
    close(cl); close(c); close(l);
}

static void p143466(void) {
    printf("\n--- CVE-2026-143466 IPV6_ADDRFORM ---\n");
    printf("    编译期 IPV6_ADDRFORM=%d\n", IPV6_ADDRFORM);
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) { printf("    socket6 errno=%d\n", errno); return; }
    int v = AF_INET;
    errno = 0;
    printf("    未连接 setsockopt -> %d errno=%d\n", setsockopt(s, IPPROTO_IPV6, IPV6_ADDRFORM, &v, sizeof v), errno);
    struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_port = htons(31338) };
    inet_pton(AF_INET6, "::1", &sa.sin6_addr);
    int srv = socket(AF_INET6, SOCK_STREAM, 0);
    if (bind(srv, (void *)&sa, sizeof sa) || listen(srv, 1)) { printf("    v6 bind/listen errno=%d\n", errno); return; }
    int cc = socket(AF_INET6, SOCK_STREAM, 0);
    if (connect(cc, (void *)&sa, sizeof sa)) { printf("    v6 connect errno=%d\n", errno); return; }
    errno = 0;
    int r = setsockopt(cc, IPPROTO_IPV6, IPV6_ADDRFORM, &v, sizeof v);
    printf("    已连接 setsockopt -> %d errno=%d %s\n", r, errno, strerror(errno));
    printf("    判定：%s\n", errno == ENOPROTOOPT ? "已修（选项已删）" : "未修（选项仍在）");
    close(cc); close(s); close(srv);
}

int main(void) {
    printf("=== Q12 CVE 存活前置探针 ===\n");
    errno = 0;
    long r = syscall(282, 0);   /* aarch64 userfaultfd；不是 323 */
    printf("[pre] userfaultfd -> %ld errno=%d %s\n", r, errno, strerror(errno));
    FILE *f = fopen("/proc/sys/vm/unprivileged_userfaultfd", "r");
    if (f) { char b[8] = {0}; if (fread(b, 1, 4, f)) printf("[pre] unprivileged_userfaultfd=%s\n", b); fclose(f); }
    f = fopen("/proc/sys/kernel/kptr_restrict", "r");
    if (f) { char b[8] = {0}; if (fread(b, 1, 4, f)) printf("[pre] kptr_restrict=%s\n", b); fclose(f); }
    p53361(); p143204(); p143466();
    printf("\n=== done ===\n");
    sync();
    return 0;
}

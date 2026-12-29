/* Q12: CVE 存活探针 —— 只做不产生破坏的行为判定，不真触发 UAF。
 *
 * 为什么不真触发：PANIC_ON_OOPS=y，竞争型 UAF 失手即重启；
 * 而且在无 /dev/kvm 的 TCG 上时序本身不可信，"在这赢了"也不算设备证据。
 *
 * ⚠ 状态：本文件是我重建的（原版连同 $HOME 一起被沙箱清空），
 *   **尚未编译、尚未运行**。跑它请用 ../harness/run-harness.sh，
 *   结论请贴实际 log 行，不要引用本文件里的期望值。
 *
 * 判定表（写在这只是让人知道每行输出该读成什么）：
 *   send/recv(MSG_OOB) 均成功          -> CVE-2026-53361 的漏洞前置成立
 *   send(MSG_OOB)=EOPNOTSUPP/EINVAL    -> 该路径已收紧，53361 出局
 *   断开后 listen()==0                 -> CVE-2026-143204 未修（对应报告 Q3）
 *   断开后 listen()==-EINVAL           -> 已修
 *   setsockopt(IPV6_ADDRFORM)==ENOPROTOOPT -> CVE-2026-143466 已修
 *   否则（ENOTCONN/EADDRNOTAVAIL）          -> 未修（对应报告 Q4）
 */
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
#define IPV6_ADDRFORM 1        /* linux/in6.h:155；7 是 IPV6_CHECKSUM */
#endif

static void probe_53361(void) {
    printf("\n--- CVE-2026-53361 (AF_UNIX unix_gc vs MSG_OOB) 前置 ---\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { printf("    socketpair errno=%d\n", errno); return; }
    errno = 0;
    ssize_t n = send(sv[0], "x", 1, MSG_OOB);
    int se = errno;
    printf("    send(MSG_OOB) -> %zd errno=%d %s\n", n, se, strerror(se));
    errno = 0;
    char c = 0;
    ssize_t m = recv(sv[1], &c, 1, MSG_OOB);
    int re = errno;
    printf("    recv(MSG_OOB) -> %zd errno=%d %s\n", m, re, strerror(re));
    close(sv[0]); close(sv[1]);      /* 注意：不制造悬垂，正常关闭即可 */
    if (n == 1 && m == 1)
        printf("    判定：前置成立 —— OOB 通路仍在，oob_skb 悬垂路径可能存在\n");
    else if (n < 0 && (se == EOPNOTSUPP || se == EINVAL))
        printf("    判定：出局 —— OOB 被拒，说明厂商已收紧该路径\n");
    else
        printf("    判定：证据不足，需再看 unix_gc 侧状态\n");
}

static void probe_143204(void) {
    printf("\n--- CVE-2026-143204 (TCP role-switch) 主判据 ---\n");
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(31337),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int l = socket(AF_INET, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (void *)&a, sizeof a) || listen(l, 1)) { printf("    预置失败 errno=%d\n", errno); return; }
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (void *)&a, sizeof a)) { printf("    connect errno=%d\n", errno); return; }
    int cl = accept(l, NULL, 0);
    if (cl < 0) { printf("    accept errno=%d\n", errno); return; }
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    errno = 0;
    int r1 = connect(cl, &u, sizeof u);
    printf("    connect(AF_UNSPEC) -> %d errno=%d\n", r1, errno);
    errno = 0;
    int r2 = listen(cl, 4);
    printf("    断开后 listen() -> %d errno=%d %s\n", r2, errno, strerror(errno));
    printf("    判定：%s\n", r2 == 0 ? "未修（适用）" :
           (errno == EINVAL ? "已修" : "异常，需复核实现"));
    close(cl); close(c); close(l);
}

static void probe_143466(void) {
    printf("\n--- CVE-2026-143466 (IPV6_ADDRFORM) ---\n");
    printf("    编译期常量 IPV6_ADDRFORM=%d\n", IPV6_ADDRFORM);
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) { printf("    socket6 errno=%d\n", errno); return; }
    int v = AF_INET;
    errno = 0;
    int r = setsockopt(s, IPPROTO_IPV6, IPV6_ADDRFORM, &v, sizeof v);
    printf("    未连接时 -> %d errno=%d（ENOPROTOOPT=已修；ENOTCONN=选项仍在）\n", r, errno);
    struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_port = htons(31338) };
    inet_pton(AF_INET6, "::1", &sa.sin6_addr);
    int srv = socket(AF_INET6, SOCK_STREAM, 0);
    if (!bind(srv, (void *)&sa, sizeof sa) && !listen(srv, 1)) {
        int cc = socket(AF_INET6, SOCK_STREAM, 0);
        if (!connect(cc, (void *)&sa, sizeof sa)) {
            errno = 0;
            int r3 = setsockopt(cc, IPPROTO_IPV6, IPV6_ADDRFORM, &v, sizeof v);
            printf("    已连接时 -> %d errno=%d %s\n", r3, errno, strerror(errno));
            printf("    判定：%s\n", errno == ENOPROTOOPT ? "已修（选项已删）" : "未修（选项仍在）");
        } else printf("    判定：不足 —— v6 回环连接建立失败 errno=%d\n", errno);
        close(cc);
    } else printf("    判定：不足 —— v6 bind/listen 失败 errno=%d\n", errno);
    close(s); close(srv);
}

int main(void) {
    printf("=== Q12 CVE 存活探针（仅行为判定）===\n");
    errno = 0;
    long r = syscall(282 /* aarch64 __NR_userfaultfd */, 0);
    printf("[pre] userfaultfd -> %ld errno=%d（EPERM=sysctl 挡；编号别用 323）\n", r, errno);
    FILE *f = fopen("/proc/sys/vm/unprivileged_userfaultfd", "r");
    if (f) { char b[8] = {0}; if (fread(b, 1, 4, f)) printf("[pre] unprivileged_userfaultfd=%s\n", b); fclose(f); }
    f = fopen("/proc/sys/kernel/kptr_restrict", "r");
    if (f) { char b[8] = {0}; if (fread(b, 1, 4, f)) printf("[pre] kptr_restrict=%s\n", b); fclose(f); }
    probe_53361();
    probe_143204();
    probe_143466();
    printf("\n=== done ===\n");
    sync();
    return 0;
}

/* probe143.c — CVE-2026-143204 (TCP OOO role-switch UAF) 本机内核可行性探针
 * 裸启动 guest（无 SELinux 策略）⇒ 测的是内核本身，不是 MAC。
 * 顺序：拉起 lo → 补丁状态行为判据(A 参考/B 主) → 链上其它原语可达性
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef SIOCSIFFLAGS
#define SIOCSIFFLAGS 0x8914
#endif
#ifndef SIOCGIFFLAGS
#define SIOCGIFFLAGS 0x8913
#endif

static void up_lo(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("  socket(AF_INET,SOCK_DGRAM,ctrl) -> %d errno=%d\n", s, s < 0 ? errno : 0);
    if (s < 0) return;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
    errno = 0;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0)
        printf("  SIOCGIFFLAGS lo -> errno=%d (%s)\n", errno, strerror(errno));
    else {
        ifr.ifr_flags |= IFF_UP | IFF_LOOPBACK;
        errno = 0;
        int r = ioctl(s, SIOCSIFFLAGS, &ifr);
        printf("  SIOCSIFFLAGS lo IFF_UP -> %d errno=%d (%s)\n", r, errno, r ? strerror(errno) : "");
    }
    close(s);
}

static int probeA(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(0);
    if (bind(srv, (void *)&a, sizeof a) || listen(srv, 1)) {
        printf("  A) setup 失败 errno=%d (%s)\n", errno, strerror(errno)); return -1;
    }
    socklen_t l = sizeof a;
    getsockname(srv, (void *)&a, &l);
    shutdown(srv, SHUT_RDWR);
    errno = 0;
    int r = connect(srv, (void *)&a, sizeof a), e = errno;
    printf("  A) listen->shutdown->connect -> %s\n",
           r == 0 ? "允许 (倾向未修)" :
           (e == EINVAL ? "EINVAL → 已修，不适用" :
           (e == ECONNREFUSED ? "ECONNREFUSED(未被 EINVAL 拦) → 倾向未修" : strerror(e))));
    close(srv);
    return e == EINVAL ? 1 : 0;
}

static int probeB(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int s1 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in b;
    memset(&b, 0, sizeof b);
    b.sin_family = AF_INET; b.sin_addr.s_addr = htonl(INADDR_LOOPBACK); b.sin_port = htons(0);
    if (bind(listener, (void *)&b, sizeof b) || listen(listener, 1)) {
        printf("  B) setup 失败 errno=%d (%s)\n", errno, strerror(errno)); return -1;
    }
    socklen_t l2 = sizeof b;
    getsockname(listener, (void *)&b, &l2);
    errno = 0;
    if (connect(s1, (void *)&b, sizeof b)) {
        printf("  B) 预连接失败 errno=%d (%s)\n", errno, strerror(errno));
        close(listener); close(s1); return -1;
    }
    int acc = accept(listener, NULL, NULL);
    printf("  B) accept -> %d\n", acc);
    struct sockaddr_storage unspec;
    memset(&unspec, 0, sizeof unspec);
    unspec.ss_family = AF_UNSPEC;
    errno = 0;
    int rc = connect(s1, (void *)&unspec, sizeof(sa_family_t)), ec = errno;
    errno = 0;
    int r2 = listen(s1, 1), e2 = errno;
    printf("  B) connect->AF_UNSPEC(%s)->listen -> %s\n",
           rc ? strerror(ec) : "ok",
           r2 == 0 ? "允许 → 未修（本 CVE 适用）" :
           (e2 == EINVAL ? "EINVAL → 已修（不适用）" : strerror(e2)));
    close(s1); close(listener); if (acc >= 0) close(acc);
    return r2 == 0 ? 0 : (e2 == EINVAL ? 1 : -1);
}

int main(void) {
    mkdir("/proc", 0755); mkdir("/sys", 0755);
    printf("\n===== 143204 内核可行性探针 =====\n");
    up_lo();

    printf("\n-- 补丁状态 --\n");
    int a = probeA();
    int b = probeB();
    printf("  结论: A=%s B=%s\n",
           a == 1 ? "已修" : (a == 0 ? "未修倾向" : "环境失败"),
           b == 1 ? "已修" : (b == 0 ? "未修（适用）" : "环境失败"));

    printf("\n-- 链上其它原语（无策略，故只看内核是否支持）--\n");
    {   int u[2];
        errno = 0;
        int r = socketpair(AF_UNIX, SOCK_STREAM, 0, u);
        printf("  socketpair(AF_UNIX,STREAM) -> %d errno=%d (%s)\n", r, r ? errno : 0, r ? strerror(errno) : "");
        if (r == 0) {
            /* blocked-sendmsg 的 512B ctl_buf：带 SCM_RIGHTS 的 sendmsg */
            int fd = socket(AF_UNIX, SOCK_STREAM, 0);
            char payload[8] = "x";
            struct iovec iov = { payload, sizeof payload };
            char cbuf[CMSG_SPACE(sizeof(int))];
            memset(cbuf, 0, sizeof cbuf);
            struct msghdr mh;
            memset(&mh, 0, sizeof mh);
            mh.msg_iov = &iov; mh.msg_iovlen = 1;
            mh.msg_control = cbuf; mh.msg_controllen = sizeof cbuf;
            struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
            cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            *(int *)CMSG_DATA(cm) = fd;
            errno = 0;
            long w = sendmsg(u[0], &mh, 0);
            printf("  sendmsg(SCM_RIGHTS) -> %ld errno=%d (%s)\n", w, errno, strerror(errno));
            close(fd); close(u[0]); close(u[1]);
        }
    }
    {   int s = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        errno = 0;
        int r = setsockopt(s, SOL_SOCKET, SO_PEEK_OFF, &one, sizeof one);
        printf("  setsockopt(SO_PEEK_OFF) -> %d errno=%d (%s)\n", r, errno, strerror(errno));
        struct tcp_info_opt { char raw[256 ]; };
        errno = 0;
        struct tcp_info_opt ti; socklen_t tl = sizeof ti;
        int g = getsockopt(s, IPPROTO_TCP, 11 /*TCP_INFO*/, ti.raw, &tl);
        printf("  getsockopt(TCP_INFO=11) -> %d errno=%d len=%d\n", g, errno, tl);
        close(s);
    }
    {   int s = socket(AF_INET, SOCK_DGRAM, 0);
        errno = 0;
        int r = connect(s, &(struct sockaddr_in){ .sin_family = AF_INET,
                        .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(53) },
                        sizeof(struct sockaddr_in));
        printf("  udp connect(127.0.0.1:53) -> %d errno=%d (%s)\n", r, errno, r ? strerror(errno) : "");
        close(s);
    }
    {   int f = open("/proc/self/net/tcp", O_RDONLY);
        printf("  open(/proc/self/net/tcp) -> %d errno=%d\n", f, f < 0 ? errno : 0);
        if (f >= 0) close(f);
    }
    fflush(stdout);
    for (volatile long i = 0;; i++);
    return 0;
}

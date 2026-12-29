/*
 * policy_replay.c — 在 qemu 里加载"从 NDL-W00 上 dump 出来的真合并策略"，
 * 然后一次性回答三个我们争了三天的问题：
 *
 *   Q1  非特权/init/shell 上下文能不能写 /sys/fs/selinux/enforce（以及失败到底是
 *       EACCES 还是 EINVAL——我之前那个"写实现不存在"的解释已被 config 推翻）
 *   Q2  借域是否真的可行：从 init 上下文 setexeccon 到某个域 + execve 一个
 *       带该域 entrypoint 的文件（可用 /system/bin/sh 的副本伪造标签来试）
 *   Q3  CVE-2026-143204 / 143466 的行为探针（纯 socket，零竞争、不会崩）
 *
 * 只读为主：除了写 enforce（期望被拒）之外不改系统状态。
 * 目标内核 = 从 boot.img 里抠出的同一份 Image，因此结构体/系统调用行为与真机一致；
 * 唯一差异是 SELinux 之外的设备/挂载环境（没有厂商额外 LSM 钩子）。
 *
 * 编译（Pi 4B/任意 aarch64 本机即可，不必交叉编译）：
 *   aarch64-linux-gnu-gcc -static -O2 -o policy_replay policy_replay.c
 * 放进 initramfs 当 /init 用（见 build.sh）。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <linux/netlink.h>

static char *strtrim(char *s);

/* libselinux 太重，initramfs 里直接手写这两个原语 */
static int fs_read(const char *p, char *buf, int n)
{
    int fd = open(p, O_RDONLY), r = -1;
    if (fd >= 0) { r = read(fd, buf, n - 1); if (r > 0) buf[r] = 0; close(fd); }
    return r;
}
static void show(const char *tag, const char *path)
{
    char b[256];
    int r = fs_read(path, b, sizeof b);
    printf("[%-16s] %-34s : %s", tag, path, r > 0 ? strtrim(b) : strerror(errno));
    fputc('\n', stdout);
}
static int try_write(const char *path, const void *buf, size_t len, const char *what)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0) { printf("  %-28s open → %s (%s)\n", path, strerror(errno), what); return -1; }
    int r = write(fd, buf, len);
    int e = errno;
    printf("  %-28s write(%zu) → %s (%s)\n", path, len, r < 0 ? "FAIL" : "OK",
           r < 0 ? strerror(e) : "");
    close(fd);
    return r < 0 ? -e : 0;
}

static void mount_basics(void)
{
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mkdir("/dev", 0755);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL);
    mkdir("/selinux", 0755);
    mount("selinuxfs", "/selinux", "selinuxfs", 0, NULL);
}

/* ---- 加载真策略（这就是 init 开机做的事） ---- */
static int load_policy(const char *file)
{
    int fd = open(file, O_RDONLY);
    if (fd < 0) { printf("[-] 打不开 %s: %s\n", file, strerror(errno)); return -1; }
    off_t sz = lseek(fd, 0, SEEK_END); lseek(fd, 0, SEEK_SET);
    char *buf = malloc(sz);
    if (read(fd, buf, sz) != sz) { printf("[-] 读策略失败\n"); free(buf); return -1; }
    int lfd = open("/selinux/load", O_WRONLY);
    if (lfd < 0) { printf("[-] /selinux/load: %s（说明策略已加载/非早期）\n", strerror(errno)); }
    ssize_t w = lfd >= 0 ? write(lfd, buf, sz) : -1;
    printf("[%s] security_load_policy(%lld 字节) → %s\n", w >= 0 ? "+" : "-",
           (long long)sz, w >= 0 ? "OK" : strerror(errno));
    if (lfd >= 0) close(lfd);
    free(buf); close(fd);
    return w >= 0 ? 0 : -1;
}

static const char *ctx(void)
{
    static char b[128];
    if (fs_read("/proc/self/attr/current", b, sizeof b) <= 0) strcpy(b, "?");
    return strtrim(b);
}

/* ---- CVE 行为探针 ---- */
static int probe_143204(void)
{
    /* 未修：listen→shutdown→connect 允许；已修(8cc3aef0cb19)：EINVAL */
    int srv = socket(AF_INET, SOCK_STREAM, 0), cln = socket(AF_INET, SOCK_STREAM, 0);
    int saved = errno; (void)saved;
    struct sockaddr_in a;
    socklen_t l = sizeof a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (void *)&a, sizeof a) || listen(srv, 1)) { printf("  143204 探针 setup 失败: %s\n", strerror(errno)); return -1; }
    getsockname(srv, (void *)&a, &l);
    shutdown(srv, SHUT_RDWR);
    int r = connect(srv, (void *)&a, sizeof a), e = errno;
    /* 判据只认 EINVAL：补丁的作用是让"以非 LISTEN 状态离过哈希表的 socket 再 connect"
       返回 EINVAL。ECONNREFUSED 表示该 socket 已不在监听哈希里（connect 没找到监听者），
       这属于"没有被 EINVAL 拦住"，对补丁判定来说与 r==0 同等：未修。
       注意：A 序列的成败依赖内核是否把 shutdown 后的监听 socket 立即摘表，因此
       **A 只作参考，B 才是主判据**。 */
    printf("  CVE-2026-143204  A) listen→shutdown→connect → %s  [参考]\n",
           (r == 0) ? "允许 → 倾向未修"
                    : (e == EINVAL ? "EINVAL → **已修，不适用**"
                                   : (e == ECONNREFUSED ? "ECONNREFUSED（未被 EINVAL 拦） → 倾向未修"
                                                        : strerror(e))));
    close(srv); close(cln);

    /* B) connect→connect(AF_UNSPEC)→listen */
    int s1 = socket(AF_INET, SOCK_STREAM, 0), s2 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in b; memset(&b, 0, sizeof b);
    b.sin_family = AF_INET; b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s2, (void *)&b, sizeof b) || listen(s2, 1)) return -1;
    socklen_t l2 = sizeof b; getsockname(s2, (void *)&b, &l2);
    if (connect(s1, (void *)&b, sizeof b)) { printf("  B) 预连接失败 %s\n", strerror(errno)); return -1; }
    struct sockaddr_storage unspec; memset(&unspec, 0, sizeof unspec);
    unspec.ss_family = AF_UNSPEC;                 /* connect(fd, ..., AF_UNSPEC) 断开连接 */
    int rc = connect(s1, (void *)&unspec, sizeof(sa_family_t));
    int r2 = listen(s1, 1), e2 = errno;
    printf("  CVE-2026-143204  B) connect→AF_UNSPEC(%s)→listen → %s  [主判据]\n",
           rc ? strerror(errno) : "ok",
           r2 == 0 ? "允许 → **未修（适用）**"
                   : (e2 == EINVAL ? "EINVAL → **已修（不适用）**" : strerror(e2)));
    close(s1); close(s2);
    return 0;
}

static void probe_143466(void)
{
#ifndef IPV6_ADDRFORM
#define IPV6_ADDRFORM 1        /* linux/in6.h:155；7 是 IPV6_CHECKSUM */
#endif
/* 编译期自检：常量写错会让这个探针静默退化成一次无效测试（本仓库曾写成 7）。 */
#ifdef IPV6_CHECKSUM
_Static_assert(IPV6_ADDRFORM != IPV6_CHECKSUM,
               "IPV6_ADDRFORM 与 IPV6_CHECKSUM 撞值：ADDRFORM 定义错误，探针无意义");
#endif
_Static_assert(IPV6_ADDRFORM == 1, "IPV6_ADDRFORM 必须为 1（linux/in6.h）");
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) { printf("  143466: 无 IPv6（%s）→ 不适用\n", strerror(errno)); return; }
    int v = AF_INET;
    int r = setsockopt(s, IPPROTO_IPV6, IPV6_ADDRFORM, &v, sizeof v), e = errno;
    close(s);
    printf("  CVE-2026-143466  setsockopt(IPV6_ADDRFORM) → %s\n",
           r == 0 ? "成功 = 转换功能存在（未修）"
                  : (e == ENOPROTOOPT ? "ENOPROTOOPT = **已修，不适用**"
                                      : (e == ENOTCONN ? "ENOTCONN = 选项存在但未连接（未修，需建连后重试）"
                                                       : strerror(e))));
}

static void probe_gates(void)
{
    printf("\n== 其它门 ==\n");
    printf("  unshare(CLONE_NEWUSER) → %s   （CONFIG_USER_NS 未开，预期 EINVAL/EPERM）\n",
           unshare(CLONE_NEWUSER) ? strerror(errno) : "允许(!)");
    show("lockdown", "/sys/kernel/security/lockdown");
    show("kptr_restrict", "/proc/sys/kernel/kptr_restrict");
    show("perf_paranoid", "/proc/sys/kernel/perf_event_paranoid");
    show("usermodehelper", "/proc/sys/kernel/modprobe");
    int fd = open("/proc/sys/kernel/modprobe", O_WRONLY);
    if (fd >= 0) { printf("  modprobe 可写=%s（STATIC_USERMODEHELPER 下无意义）\n",
                          write(fd, "/bin/true", 9) > 0 ? "是" : "否"); close(fd); }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    mount_basics();
    printf("### policy_replay：SELinux 当前状态\n");
    show("enforce", "/selinux/enforce");
    printf("  本进程上下文: %s\n", ctx());

    if (argc > 1) {
        printf("\n### 加载真合并策略 %s\n", argv[1]);
        if (load_policy(argv[1]) == 0) {
            printf("  加载后上下文: %s\n", ctx());
            printf("\n### Q1: enforce 能否被写（期望被拒；错误码是关键）\n");
            try_write("/selinux/enforce", "0", 1, "期望 EACCES/EPERM；若 EINVAL 说明另有原因");
            try_write("/sys/fs/selinux/enforce", "0", 1, "同上");
            show("enforce", "/selinux/enforce");
            printf("### Q2: 借域（setexeccon + execve）\n");
            printf("  说明：VM 里没有 /system，需把入口文件（如 toybox 副本）放到 /probe/bin 并\n"
                   "        用 setfilecon 手工打标签，或直接以 'exec_sid 是否被接受' 判定。\n");
            for (int i = 0; i < 2; i++) {
                const char *c = i ? "u:r:nonexistent_t:s0" : "u:r:init:s0";
                int fd = open("/proc/self/attr/exec", O_WRONLY);
                int r = fd >= 0 ? write(fd, c, strlen(c)) : -1, e = errno;
                if (fd >= 0) close(fd);
                printf("  setexeccon(\"%s\") → %s%s\n", c, r < 0 ? "FAIL" : "OK",
                       r < 0 ? strerror(e) : "");
            }
        }
    } else {
        printf("  （未给策略文件，只跑行为探针）\n");
    }

    printf("\n### Q3: CVE 行为探针\n");
    probe_143204();
    probe_143466();
    probe_gates();

    printf("\n### 提示：跑完了；qemu 请加 -no-reboot 以便保留 panic 日志\n");
    return 0;
}

static char *strtrim(char *s)
{
    char *e = s + strlen(s);
    while (e > s && (e[-1] == '\n' || e[-1] == ' ')) *--e = 0;
    return s;
}

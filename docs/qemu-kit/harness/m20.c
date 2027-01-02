/* m20.c — 测试台：挂载 → 加载设备真策略 → enforcing=1 → 内联跑 q20 矩阵 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#ifndef LINUX_REBOOT_CMD_RESTART2
#define LINUX_REBOOT_CMD_RESTART2 0x28121969
#endif
#include <unistd.h>
void q20_run(void);
static int mymount(const char *s, const char *t, const char *f) {
    mkdir(t, 0755);
    errno = 0;
    int r = mount(s, t, f, 0, NULL);
    printf("[m20] mount(%s,%s,%s) -> %s errno=%d\n", s, t, f, r ? "FAIL" : "OK", r ? errno : 0);
    return r;
}
static void pc(const char *tag) {
    int f = open("/proc/self/attr/current", O_RDONLY);
    char b[96] = {0};
    if (f < 0) { printf("[m20] %s open attr errno=%d\n", tag, errno); return; }
    ssize_t n = read(f, b, sizeof b - 1); close(f);
    printf("[m20] %s PID1 ctx=%s\n", tag, n > 0 ? b : "(空)");
}
static void enf(const char *tag) {
    int f = open("/sys/fs/selinux/enforce", O_RDONLY);
    char c = '?';
    if (f < 0) { printf("[m20] %s open(enforce) errno=%d\n", tag, errno); return; }
    ssize_t n = read(f, &c, 1); close(f);
    printf("[m20] %s enforce=%c (n=%zd)\n", tag, n == 1 ? c : '?', n);
}
int main(void) {
    printf("\n[m20] start\n");
    mymount("proc", "/proc", "proc");
    mymount("sysfs", "/sys", "sysfs");
    mymount("selinuxfs", "/sys/fs/selinux", "selinuxfs");
    pc("[开机]"); enf("[开机]");
    int fd = open("/sepolicy", O_RDONLY);
    if (fd < 0) { printf("[m20] /sepolicy errno=%d\n", errno); return 1; }
    static char buf[3 * 1024 * 1024];
    ssize_t n = 0, r;
    while ((r = read(fd, buf + n, sizeof buf - n)) > 0) n += r;
    close(fd);
    printf("[m20] sepolicy 读出 %zd B magic=%02x%02x%02x%02x\n", n,
           (unsigned)buf[0], (unsigned)buf[1], (unsigned)buf[2], (unsigned)buf[3]);
    errno = 0;
    int lf = open("/sys/fs/selinux/load", O_WRONLY);
    printf("[m20] open(load) fd=%d errno=%d\n", lf, lf < 0 ? errno : 0);
    if (lf >= 0) { errno = 0; ssize_t w = write(lf, buf, n);
        printf("[m20] security_load_policy(%zd) -> %zd errno=%d\n", n, w, errno); close(lf); }
    enf("[加载后]"); pc("[加载后]");
    fd = open("/sys/fs/selinux/enforce", O_WRONLY);
    if (fd >= 0) { errno = 0; ssize_t w = write(fd, "1", 1);
        printf("[m20] write(enforce,\"1\") -> %zd errno=%d\n", w, errno); close(fd); }
    enf("[置1后]");
    /* 试 exec 一条打了标签的路径，观察是否发生域转换（type_transition 不在我的 dump 里） */
    {
        ssize_t q = 0, qr;
        int qf = open("/q20", O_RDONLY);
        static char qb[1024 * 1024];
        if (qf >= 0) { while ((qr = read(qf, qb + q, sizeof qb - q)) > 0) q += qr; close(qf); }
        int of = open("/as_init", O_WRONLY | O_CREAT | O_TRUNC, 0755);
        if (of >= 0) { write(of, qb, q); close(of); }
        printf("[m20] 复制 /q20 -> /as_init (%zd B) open_errno=%d\n", q, of < 0 ? errno : 0);
        errno = 0;
        int xr = lsetxattr("/as_init", "security.selinux", "u:object_r:init_exec:s0", 25, 0);
        printf("[m20] lsetxattr(init_exec) -> %d errno=%d\n", xr, errno);
        pid_t p = fork();
        if (p == 0) { char *a[] = {"/as_init", NULL}, *e[] = {NULL};
            execve("/as_init", a, e); printf("[m20] child execve errno=%d\n", errno); _exit(9); }
        int st = 0; waitpid(p, &st, 0);
        printf("[m20] /as_init 退出 status=0x%x\n", st);
    }
    pc("[exec 尝试后]"); enf("[exec 尝试后]");
    printf("\n[m20] ---- 在 PID1 当前上下文内联跑 Q20 ----\n");
    q20_run();
    printf("[m20] sync + reboot\n"); sync();
    errno = 0; reboot(LINUX_REBOOT_CMD_RESTART2);
    printf("[m20] reboot errno=%d，挂住等 timeout 杀 qemu\n", errno);
    for (volatile long i = 0;; i++);
    return 0;
}

/* init：挂载必要 fs → 加载设备自带真策略 → 跑 q12 → 保持存活（外部杀 qemu）
 * 为什么要先加载策略：不加载时 SELinux 未初始化、无 AVD，socket 会被 EBADF/未定义行为污染判定。
 * 报告 Q1-Q10 也是这个做法（load 真策略后再测）。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

static void try_mount(const char *src, const char *tgt, const char *type, const char *data) {
    mkdir(tgt, 0755);
    if (mount(src, tgt, type, 0, data) && errno != EBUSY)
        printf("[init] mount %s -> errno=%d\n", tgt, errno);
}

int main(void) {
    printf("\n[init] starting\n");
    {   /* 诊断：initramfs 到底解压成什么样（上次 execve 得到 ENOENT） */
        DIR *d = opendir("/");
        if (d) { struct dirent *e; printf("[init] readdir /:");
                 while ((e = readdir(d))) { printf(" %s", e->d_name); }
                 printf("\n"); closedir(d); }
        struct stat st;
        printf("[init] stat /q12 -> %s (errno=%d)\n", stat("/q12", &st) ? "FAIL" : "OK", errno);

    }
    mkdir("/proc", 0755); mkdir("/sys", 0755); mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/selinux", 0755); mkdir("/selinux", 0755);
    try_mount("proc", "/proc", "proc", NULL);
    try_mount("sysfs", "/sys", "sysfs", NULL);
    try_mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", NULL);
    try_mount("selinuxfs", "/selinux", "selinuxfs", NULL);
    try_mount("tmpfs", "/tmp", "tmpfs", NULL);

    int fd = open("/sepolicy", O_RDONLY);
    if (fd >= 0) {
        static char buf[2 * 1024 * 1024];
        ssize_t n = 0, r;
        while ((r = read(fd, buf + n, sizeof buf - n)) > 0) n += r;
        close(fd);
        int lf = open("/sys/fs/selinux/load", O_WRONLY);
        if (lf < 0) lf = open("/selinux/load", O_WRONLY);
        if (lf >= 0) {
            errno = 0;
            ssize_t w = write(lf, buf, n);
            printf("[init] security_load_policy(%zd) -> %zd errno=%d\n", n, w, errno);
            close(lf);
        } else printf("[init] open load errno=%d\n", errno);
        int ef = open("/sys/fs/selinux/enforce", O_RDONLY);
        if (ef >= 0) { char c = '?'; if (read(ef, &c, 1) != 1) c = '?'; printf("[init] enforce=%c\n", c); close(ef); }
    } else printf("[init] no /sepolicy errno=%d — 判定将不可信\n", errno);

    fflush(stdout);
    int st = 0;
    pid_t p = fork();
    if (p == 0) {
        char *a[] = {"/q19", NULL};
        struct stat stt; if (stat("/q12", &stt)) printf("[init] /q19 不存在 errno=%d\n", errno);
        char *e[] = {NULL};
        execve(a[0], a, e);
        printf("[init] execve q12 errno=%d\n", errno);
        _exit(8);
    }
    waitpid(p, &st, 0);
    printf("[init] q12 status=0x%x\n", st);
    fflush(stdout);
    for (;;) sleep(5);   /* guest 无法自行关机（真策略下 reboot 被拒），靠外部 SIGTERM */
}

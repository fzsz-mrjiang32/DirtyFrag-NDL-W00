/* Q11: 设备自带真策略 + enforcing=1 下，验证 shell 域到底能不能借域。
 * 这一步是此前所有实验（Q2 用 kernel/init 域、Q7 只测 PR#1 路径）留下的空白。
 * 关键点：文件标签写在挂载目录的 security.selinux xattr 上，不需要策略之外的 file_contexts。
 *
 * 期望输出即结论，任何一行都不要猜：
 *   [policy] loaded ret=<n>            -> 真策略可加载（复现已知）
 *   [Q1] 1->0 是否 EINVAL              -> 须先看基线，见下方注释
 *   [SE] setcon("u:r:shell:s0") ...    -> init 能否进 shell 域（真机交付用的就是这条）
 *   [SE] setexeccon + exec shell_exec  -> 落地后 id -Z 是不是 u:r:shell:s0
 *   [IN shell] setexeccon(installd)    -> ★ 决定"零内核写借域"死活的那一行
 *   [BPF][UFFD] errno                   -> CONFIG 开着时策略是否真挡（静态判定的运行时对照）
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) { printf("    open %s -> errno=%d\n", p, errno); return -1; }
    errno = 0;
    ssize_t n = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    printf("    write %s \"%s\" -> %zd errno=%d\n", p, s, n, e);
    return e;
}

static const char *rdctx(void) {
    static char buf[128];
    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd < 0) return "?";
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return "(empty)";
    buf[n] = 0;
    return buf;
}

static void mkdirs(void) {
    mkdir("/selinux", 0755);
    mkdir("/sys", 0755);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/selinux", 0755);
    mkdir("/system", 0755);
    mkdir("/system/bin", 0755);
    mkdir("/data", 0755);
}

/* 我们自己的可执行文件复制一份并打上目标域所需的 *_exec 标签 */
static int label_copy(const char *dst, const char *ctx) {
    char self[256];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) strcpy(self, "/sbin/q11");
    self[n > 0 ? n : 0] = 0;
    int in = open(self, O_RDONLY), out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (in < 0 || out < 0) { printf("    copy %s -> errno=%d\n", dst, errno); return -1; }
    char b[65536];
    ssize_t r;
    while ((r = read(in, b, sizeof b)) > 0) { if (write(out, b, r) != r) break; }
    close(in); close(out);
    if (setxattr(dst, "security.selinux", ctx, strlen(ctx) + 1, 0) != 0)
        printf("    setxattr %s=%s -> errno=%d\n", dst, ctx, errno);
    return 0;
}

static void probe(const char *target) {
    printf("\n--- inside %s ---\n", target ? target : "(kernel)");
    char cur[128];
    strncpy(cur, rdctx(), sizeof cur - 1);
    printf("    current ctx = %s\n", cur);
    static const char *types[] = {"u:r:shell:s0", "u:r:dumpstate:s0", "u:r:installd:s0",
                                  "u:r:init:s0", "u:r:nonexistent_t:s0"};
    for (unsigned i = 0; i < sizeof types / sizeof *types; i++) {
        errno = 0;
        int fd = open("/proc/self/attr/exec", O_WRONLY);
        if (fd < 0) { printf("    [SE] open attr/exec -> errno=%d\n", errno); return; }
        ssize_t w = write(fd, types[i], strlen(types[i]));
        int e = errno;
        close(fd);
        printf("    [SE] setexeccon(%-22s) -> %zd errno=%d %s\n", types[i], w, e, strerror(e));
    }

    if (target) {
        pid_t p = fork();
        if (p == 0) {
            char buf[128];
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            snprintf(buf, sizeof buf, "%s", target);
            if (fd >= 0) { ssize_t q = write(fd, buf, strlen(buf)); (void)q; close(fd); }
            char *argv[] = {(char *)"/sbin/q11_child", NULL};
            char *envp[] = {(char *)"Q11_CHILD=1", NULL};
            execve("/sbin/q11_child", argv, envp);
            execve("/tmp/q11_child2", argv, envp);
            printf("    child execve -> errno=%d (%s)\n", errno, strerror(errno));
            _exit(9);
        }
        int st = 0;
        waitpid(p, &st, 0);
        printf("    [EXEC %s] exited=%d code=%d status=0x%x\n", target,
               WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1, st);
    }

    errno = 0;
    long r = syscall(439 /* __NR_bpf */, 2 /* BPF_PROG_LOAD */, 0, 0);
    printf("    [BPF] bpf() -> %ld errno=%d %s\n", r, errno, strerror(errno));
    errno = 0;
    /* aarch64 编号与 x86_64 不同：userfaultfd=282, prlimit64=261。
     * 上一版用 323 得到 ENOSYS —— 那是**我的编号错**，不是内核没开 USERFAULTFD。 */
    errno = 0;
    r = syscall(282 /* __NR_userfaultfd */, 0);
    printf("    [UFFD] userfaultfd(0) -> %ld errno=%d %s\n", r, errno, strerror(errno));
    errno = 0;
    r = syscall(160 /* __NR_uname */);   /* 应为 0，纯自检编号是否正确 */
    printf("    [SANS] uname() -> %ld errno=%d (自检 syscall 号用法)\n", r, errno);
}

int main(int argc, char **argv) {
    if (getenv("Q11_CHILD")) {
        char b[128];
        int fd = open("/proc/self/attr/current", O_RDONLY);
        ssize_t n = fd >= 0 ? read(fd, b, 127) : -1;
        if (n > 0) { b[n] = 0; printf("    CHILD ctx = %s\n", b); }
        if (fd >= 0) close(fd);
        errno = 0;
        int dfd = open("/sys/fs/selinux/enforce", O_RDONLY);
        if (dfd >= 0) { char c[8] = {0}; if (read(dfd, c, 1) == 1) printf("    CHILD enforce=%c\n", c[0]); close(dfd); }
        return (int)(n > 0 ? 0 : 1);
    }
    printf("=== Q11 shell-domain borrow probe ===\n");
    mkdirs();
    mount("proc", "/proc", "proc", 0, NULL);
    /* /tmp 是 rootfs 下挂点，策略给 kernel 域的 tmpfs 写权限挂在 tmpfs_data_file(=/data)上，
     * 所以裸挂 tmpfs 会被判成 device_t:dir 而 denied write。显式带 context 挂载。 */
    if (mount("tmpfs", "/tmp", "tmpfs", 0, "context=u:object_r:tmpfs_data_file:s0"))
        printf("    mount tmpfs(context) -> errno=%d\n", errno);
    if (access("/tmp", W_OK))
        printf("    /tmp still not writable (access errno=%d)\n", errno);
    /* /tmp 是 rootfs 下挂点，策略给 kernel 域的 tmpfs 写权限挂在 tmpfs_data_file(=/data)上，
     * 所以裸挂 tmpfs 会被判成 device_t:dir 而 denied write。显式带 context 挂载。 */
    if (mount("tmpfs", "/tmp", "tmpfs", 0, "context=u:object_r:tmpfs_data_file:s0"))
        printf("    mount tmpfs(context) -> errno=%d\n", errno);
    if (access("/tmp", W_OK))
        printf("    /tmp still not writable (access errno=%d)\n", errno);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    if (mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL))
        printf("    mount selinuxfs /sys/fs/selinux -> errno=%d\n", errno);
    mount("selinuxfs", "/selinux", "selinuxfs", 0, NULL);
    /* 自复制成 /sbin/q11 与 /sbin/q11_child：需要能被 exec 的独立路径 */
    label_copy("/sbin/q11", NULL);

    FILE *f = fopen("/sepolicy", "rb");
    if (!f) { printf("!! /sepolicy 不在 ramdisk: errno=%d\n", errno); return 1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *pol = malloc(sz);
    if (fread(pol, 1, sz, f) != (size_t)sz) { printf("!! policy 读不完\n"); return 1; }
    fclose(f);
    errno = 0;
    int fd = open("/sys/fs/selinux/load", O_WRONLY);
    if (fd < 0) fd = open("/selinux/load", O_WRONLY);
    if (fd < 0) { printf("!! open load -> errno=%d\n", errno); return 1; }
    ssize_t lr = write(fd, pol, sz);
    printf("[policy] write(%ld bytes) -> %zd errno=%d (%s)\n", sz, lr, errno, strerror(errno));
    close(fd);
    printf("[policy] context after load = %s\n", rdctx());

    /* 基线必查：开机 SELinux 是不是 enforcing。
     * Image 里没有 "androidboot.selinux"/"selinux=" 串（我已实测），
     * 且 SECURITY_SELINUX_BOOTPARAM 未开 ⇒ vendor_boot 里那句 cmdline 对内核无效，
     * 默认态应来自 init 加载策略时的 enforcing 参数（通常 0=permissive）。
     * 上一版我直接 write("0") 得 errno=0：那只是"值未变"走提前返回，
     * 不是硬拒失效。报告 Q1 测的是 1→0。这次严格排顺序。 */
    int ef = open("/sys/fs/selinux/enforce", O_RDONLY);
    char c0[8] = {0};
    if (ef >= 0) { if (read(ef, c0, 1) != 1) c0[0] = '?'; close(ef); }
    printf("[baseline] enforce at boot = %s\n", c0);
    printf("[Q1] enforce 写入序列：\n");
    wr("/sys/fs/selinux/enforce", "1");
    ef = open("/sys/fs/selinux/enforce", O_RDONLY);
    char c1[8] = {0};
    if (ef >= 0) { if (read(ef, c1, 1) != 1) c1[0] = '?'; close(ef); }
    printf("    after write(1) -> enforce=%s\n", c1);
    wr("/sys/fs/selinux/enforce", "0");   /* 报告 Q1 的那一条：1 -> 0 */
    ef = open("/sys/fs/selinux/enforce", O_RDONLY);
    char c2[8] = {0};
    if (ef >= 0) { if (read(ef, c2, 1) != 1) c2[0] = '?'; close(ef); }
    printf("    after write(0) -> enforce=%s（仍为 1 才说明硬拒生效）\n", c2);

    if (access("/sbin/q11_child", X_OK)) label_copy("/sbin/q11_child", NULL);

    printf("\n===== init 域内核自身的 setexeccon（真机 payload 用的就是这条）=====\n");
    probe(NULL);

    /* rootfs 目录不可写（策略 denied {write} rootfs:dir），改写到 /tmp=tmpfs */
    if (label_copy("/tmp/shrun", "u:object_r:shell_exec:s0") == 0) {
        printf("\n===== 落入 u:r:shell:s0（真机交付域）=====\n");
        probe("u:r:shell:s0");
    }
    if (label_copy("/tmp/dsrunc", "u:object_r:dumpstate_exec:s0") == 0) {
        printf("\n===== 落入 u:r:dumpstate:s0 =====\n");
        probe("u:r:dumpstate:s0");
    }
    if (label_copy("/tmp/installd_run", "u:object_r:installd_exec:s0") == 0) {
        printf("\n===== 落入 u:r:installd:s0 =====\n");
        probe("u:r:installd:s0");
    }
    printf("\n=== done ===\n");
    sync();
    return 0;
}

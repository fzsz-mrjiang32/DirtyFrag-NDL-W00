/* Q14: 3 阶段。phase0(kernel,enforce=1) -> 落 u:r:init:s0 -> 测 T1/T2/T3
 * 自调用靠 argv[1] 传阶段；子进程再 exec 自己时带着新阶段。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
static int cp(const char*a,const char*b,int m){int f=open(a,O_RDONLY);if(f<0)return -1;unlink(b);
 int o=open(b,O_WRONLY|O_CREAT|O_TRUNC,m);if(o<0){close(f);return -1;}char t[65536];ssize_t n;
 while((n=read(f,t,sizeof t))>0){if(write(o,t,n)!=n)break;}close(f);close(o);return 0;}
static void ctx(const char*tag){int f=open("/proc/self/attr/current",O_RDONLY);char b[128]={0};
 if(f>=0){if(read(f,b,127)<1)strcpy(b,"-");close(f);}printf("  %s ctx=%s\n",tag,b);}
static int runas(const char*path,const char*con){pid_t c=fork();if(c==0){
  if(con){int f=open("/proc/self/attr/exec",O_WRONLY);
    if(f>=0){size_t l=strlen(con);write(f,con,l);close(f);}}
  int fd=open("/dev/null",O_WRONLY);if(fd>=1){dup2(fd,1);dup2(fd,2);}
  char*a[]={path,NULL};char*e[]={NULL};execve(path,a,e);_exit(100+(errno>99?99:errno));}
 int st=0;waitpid(c,&st,0);
 if(WIFEXITED(st))return WEXITSTATUS(st);if(WIFSIGNALED(st))return 200+WTERMSIG(st);return -1;}
static void label(const char*p,const char*c){errno=0;
 int r=setxattr(p,"security.selinux",c,strlen(c)+1,0);char bk[128]={0};
 ssize_t g=getxattr(p,"security.selinux",bk,sizeof bk);
 printf("  label %-12s set=%d errno=%d(%s) get=%zd[%s]\n",p,r,errno,r?strerror(errno):"ok",g,g>0?bk:"-");
 return;}
static void phase(const char*tag,const char*con){ctx("self-ctx");
 printf("== %s ==\n",tag);
 int f=open("/sys/fs/selinux/enforce",O_RDONLY);if(f>=0){char c='?';if(read(f,&c,1)!=1)c='?';
  printf("  enforce=%c\n",c);close(f);}
 /* T1 创建/打标能力 */
 errno=0;int t=open("/probe_newfile",O_WRONLY|O_CREAT|O_TRUNC,0755);
 printf("  [T1a] create /probe_newfile -> %s errno=%d\n",t>=0?"OK":"FAIL",t>=0?0:errno);
 if(t>=0){write(t,"x",1);close(t);}
 if(t>=0){label("/probe_newfile","u:object_r:adbd_exec:s0");}
 /* T2 setexeccon 到各域是否被接受（写 attr/exec 的返回值即策略判定） */
 const char*tg[]={"u:r:shell:s0","u:r:adbd:s0","u:r:dumpstate:s0","u:r:installd:s0",
                  "u:r:init:s0","u:r:nonexistent_t:s0"};
 for(unsigned i=0;i<sizeof tg/sizeof*tg;i++){int fd=open("/proc/self/attr/exec",O_WRONLY);
  if(fd<0){printf("  [T2] open attr/exec errno=%d\n",errno);break;}
  errno=0;ssize_t w=write(fd,tg[i],strlen(tg[i]));int e=errno;close(fd);
  printf("  [T2] setexeccon(%-22s) -> %zd errno=%d %s\n",tg[i],w,e,strerror(e));}
 /* T2b 真正 exec 一个带 *_exec 标签的副本，看落地域（子进程自己打印 ctx 到 /dev/null 不行，
        所以用 exit code 编码 ctx 长度/首字节无法区分域；改为让子进程 exec 自己进 phase-report） */
 if(cp("/q14","/fake_adbd",0755)==0){
   label("/fake_adbd","u:object_r:adbd_exec:s0");
   /* 先清掉上一个上下文请求，让 typetransition 生效 */
   int fd=open("/proc/self/attr/exec",O_WRONLY);
   if(fd>=0){write(fd,"",0);close(fd);}
   errno=0;int st=runas("/fake_adbd",NULL);
   printf("  [T2b] exec /fake_adbd(无 setexeccon) -> code=%d%s\n",st,
          st==100?" (ENOENT)":st==100+13?" (EACCES=entrypoint/typetransition 不通过)":"");
   /* T2c：带 adbd 上下文 exec */
   st=runas("/fake_adbd","u:r:adbd:s0");
   printf("  [T2c] setexeccon(adbd)+exec       -> code=%d\n",st);}
 /* T3 execve 是否复用页缓存：先 exec warm，再覆盖，再 exec */
 if(cp("/q14","/pc_test",0755)==0){
   int st1=runas("/pc_test","u:r:init:s0");   /* warm：让程序页进页缓存 */
   int fd=open("/pc_test",O_WRONLY);ssize_t pw=-1;errno=0;
   if(fd>=0){pw=pwrite(fd,"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",46,0x2000);close(fd);}
   int st2=runas("/pc_test","u:r:init:s0");
   printf("  [T3] warm=%d pwrite=%zd errno=%d after=%d %s\n",st1,pw,errno,st2,
     (st1==st2)?"⇒ 结果一致：覆盖后行为未变（倾向 execve 复用常驻页/或破坏方式不致命）"
               :"⇒ 结果不同：execve 读到了新内容（倾向重读块设备）");}
 if(con){/* no-op */}}
int main(void){
 const char*me="/q14";
 if(getenv("Q_PHASE")){printf("\n---- CHILD ctx report ----\n");ctx("child");return 0;}
 mkdir("/proc",0755);mkdir("/sys",0755);mkdir("/sys/fs",0755);mkdir("/sys/fs/selinux",0755);
 mkdir("/selinux",0755);
 mount("proc","/proc","proc",0,NULL);mount("sysfs","/sys","sysfs",0,NULL);
 mount("selinuxfs","/sys/fs/selinux","selinuxfs",0,NULL);
 mount("selinuxfs","/selinux","selinuxfs",0,NULL);
 printf("=== Q14 payload 边界实证 ===\n");
 int fd=open("/sepolicy",O_RDONLY);if(fd<0){printf("!! no /sepolicy errno=%d\n",errno);return 1;}
 static char pol[2*1024*1024];ssize_t n=0,r;while((r=read(fd,pol+n,sizeof pol-n))>0)n+=r;close(fd);
 int lf=open("/sys/fs/selinux/load",O_WRONLY);errno=0;
 printf("[p] load(%zd) -> %zd errno=%d\n",n,write(lf,pol,n),errno);close(lf);
 lf=open("/sys/fs/selinux/enforce",O_WRONLY);errno=0;
 if(write(lf,"1",1)!=1)printf("[p] write enforce=1 errno=%d\n",errno);close(lf);
 phase("phase0 (kernel 域, enforce=1)",NULL);
 /* 落到 init 域：exec 一个 init 标签副本（真机载荷就在 init 域，这一步是贴近真实场景） */
 if(cp("/init","/as_init",0755)==0){
   label("/as_init","u:object_r:init_exec:s0");
   int st=runas("/as_init",NULL);
   printf("  [hop] /init -> /as_init(init_exec) exec code=%d%d\n",st,st);}
 printf("\n=== done ===\n");sync();return 0;}

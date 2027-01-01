#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void){
  mkdir("/proc",0755); mkdir("/sys",0755);
  mount("proc","/proc","proc",0,NULL); mount("sysfs","/sys","sysfs",0,NULL);
  printf("[ipoc] no-policy boot: SELinux 未初始化 ⇒ 无 MAC 干扰，专测内核原语本身\n");
  errno=0; int e=open("/sys/fs/selinux/enforce",O_RDONLY);
  printf("[ipoc] open(/sys/fs/selinux/enforce) -> %d errno=%d (%s)\n", e, e<0?errno:0, e<0?strerror(errno):"");
  if(e>=0) close(e);
  pid_t p=fork(); if(p==0){ char *a[]={"/glp",NULL},*ev[]={NULL}; execve("/glp",a,ev); printf("[ipoc] execve errno=%d\n",errno); _exit(9);}
  int st=0; waitpid(p,&st,0);
  printf("[ipoc] glp status=0x%x\n",st); fflush(stdout); sync();
  for(volatile long i=0;;i++); return 0;
}

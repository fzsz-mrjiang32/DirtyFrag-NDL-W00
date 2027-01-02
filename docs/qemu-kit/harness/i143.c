#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void){
  mkdir("/proc",0755);mkdir("/sys",0755);mkdir("/dev",0755);
  mount("proc","/proc","proc",0,NULL);mount("sysfs","/sys","sysfs",0,NULL);
  printf("[i143] bare boot, no selinux policy\n"); fflush(stdout);
  pid_t p=fork(); if(p==0){char*a[]={"/probe143",NULL},*e[]={NULL};execve("/probe143",a,e);printf("[i143] execve errno=%d\n",errno);_exit(9);}
  int st=0; waitpid(p,&st,0); printf("[i143] probe143 status=0x%x\n",st); fflush(stdout);
  pid_t q=fork(); if(q==0){char*a[]={"/glp",NULL},*e[]={NULL};execve("/glp",a,e);printf("[i143] execve glp errno=%d\n",errno);_exit(9);}
  waitpid(q,&st,0); printf("[i143] glp status=0x%x\n",st); fflush(stdout);
  sync(); reboot(0xfee1dead); reboot(0);
  for(volatile long i=0;;i++); return 0;
}

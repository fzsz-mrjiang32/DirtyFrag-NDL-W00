#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <linux/reboot.h>
#include <sys/reboot.h>
#include <sys/wait.h>
int main(void){
    int st=0; pid_t p=fork();
    if(p==0){ char *a[]={"/sbin/q11",NULL}; char *e[]={NULL}; execve(a[0],a,e); perror("execve q11"); _exit(8); }
    waitpid(p,&st,0);
    printf("\n[init] q11 exit status=0x%x\n", st);
    fflush(stdout);
    /* 不 reboot：让 timeout 结束会话，避免 panic 噪声掩盖结论 */
    sync(); sleep(2); reboot(0xfee1dead);
    for(;;) sleep(1);
    return 0;
}

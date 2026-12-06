/* WBS8 isolated-lab admin receiver, UDP/514. Runtime dependencies: none. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
static volatile sig_atomic_t done;
static void stop(int sig) { (void)sig; done=1; }
int main(int argc,char **argv) {
    if(argc!=2){fprintf(stderr,"usage: admin-syslog LOGFILE\n");return 2;}
    int out=open(argv[1],O_CREAT|O_APPEND|O_WRONLY,0600),sock=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(514),.sin_addr.s_addr=htonl(INADDR_ANY)};
    if(out<0||sock<0||bind(sock,(struct sockaddr *)&addr,sizeof(addr))){perror("syslog receiver");return 1;}
    struct sigaction action={.sa_handler=stop};sigemptyset(&action.sa_mask);
    sigaction(SIGINT,&action,0);sigaction(SIGTERM,&action,0);
    char buffer[8193];
    while(!done){
        ssize_t n=recv(sock,buffer,sizeof(buffer)-1,0);
        if(n<0){if(errno==EINTR)continue;perror("recv");return 1;}
        if(!n)continue;
        if(buffer[n-1]!='\n')buffer[n++]='\n';
        ssize_t off=0;
        while(off<n){ssize_t r=write(out,buffer+off,n-off);if(r<0){if(errno==EINTR)continue;perror("write");return 1;}off+=r;}
    }
    close(sock);close(out);return 0;
}

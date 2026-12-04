/* Camera-only TCP relay in an isolated receiver VM. No credentials or payload logs. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopped;
static void stop(int sig) { (void)sig; stopped=1; }
static int connect_camera(const char *camera,const char *source) {
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) return -1;
    struct sockaddr_in local={.sin_family=AF_INET},remote={.sin_family=AF_INET,.sin_port=htons(554)};
    if(inet_pton(AF_INET,source,&local.sin_addr)!=1 || inet_pton(AF_INET,camera,&remote.sin_addr)!=1 ||
       bind(fd,(void*)&local,sizeof(local))) {close(fd);return -1;}
    int flags=fcntl(fd,F_GETFL);
    fcntl(fd,F_SETFL,flags|O_NONBLOCK);
    int result=connect(fd,(void*)&remote,sizeof(remote));
    if(result && errno!=EINPROGRESS) {close(fd);return -1;}
    struct pollfd p={fd,POLLOUT,0};
    int error=0;socklen_t length=sizeof(error);
    if((result && poll(&p,1,4000)<=0) || getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&length) || error) {close(fd);return -1;}
    fcntl(fd,F_SETFL,flags);
    struct timeval timeout={3,0};
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    return fd;
}
static int send_buffer(int fd,const unsigned char *data,size_t size) {
    while(size && !stopped) {
        ssize_t n=send(fd,data,size,MSG_NOSIGNAL);
        if(n<=0) return -1;
        data+=n;size-=(size_t)n;
    }
    return size?-1:0;
}
static void relay(int client,const char *camera,const char *source,time_t deadline) {
    /* Health checks which send no RTSP data never open camera connections. */
    struct pollfd initial={client,POLLIN,0};
    unsigned char peek;
    if(poll(&initial,1,5000)<=0 || recv(client,&peek,1,MSG_PEEK)<=0) return;
    int remote=connect_camera(camera,source);
    if(remote<0) return;
    struct timeval timeout={3,0};
    setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    struct pollfd descriptors[2]={{client,POLLIN,0},{remote,POLLIN,0}};
    unsigned char buffer[32768];
    time_t last=time(NULL);
    while(!stopped && time(NULL)<deadline && time(NULL)-last<30) {
        int ready=poll(descriptors,2,500);
        if(ready<0 && errno==EINTR) continue;
        if(ready<0) break;
        if(!ready) continue;
        int failed=0;
        for(int i=0;i<2;i++) {
            if(descriptors[i].revents&(POLLIN|POLLHUP|POLLERR)) {
                ssize_t n=recv(descriptors[i].fd,buffer,sizeof(buffer),0);
                if(n<=0 || send_buffer(descriptors[1-i].fd,buffer,(size_t)n)) {failed=1;break;}
                last=time(NULL);
            }
        }
        if(failed) break;
    }
    close(remote);
}
int main(int argc,char **argv) {
    if(argc!=6) {fputs("usage: relay camera_ip source_ip management_ip role seconds\n",stderr);return 2;}
    struct in_addr address;
    for(int i=1;i<=3;i++) if(inet_pton(AF_INET,argv[i],&address)!=1) return 2;
    int seconds=atoi(argv[5]);
    if(seconds<1 || seconds>86400) return 2;
    signal(SIGPIPE,SIG_IGN);signal(SIGCHLD,SIG_IGN);signal(SIGTERM,stop);signal(SIGINT,stop);
    int listener=socket(AF_INET,SOCK_STREAM,0),reuse=1;
    if(listener<0) return 2;
    setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(8554)};
    inet_pton(AF_INET,argv[3],&local.sin_addr);
    if(bind(listener,(void*)&local,sizeof(local)) || listen(listener,4)) return 2;
    printf("MEDSEC_VIEWER_READY role=%s source=%s\n",argv[4],argv[2]);fflush(stdout);
    time_t deadline=time(NULL)+seconds;
    while(!stopped && time(NULL)<deadline) {
        struct pollfd p={listener,POLLIN,0};
        if(poll(&p,1,500)<=0) continue;
        int client=accept(listener,NULL,NULL);
        if(client<0) continue;
        pid_t pid=fork();
        if(pid==0) {close(listener);relay(client,argv[1],argv[2],deadline);close(client);_exit(0);}
        close(client);
        if(pid<0) break;
    }
    close(listener);return 0;
}

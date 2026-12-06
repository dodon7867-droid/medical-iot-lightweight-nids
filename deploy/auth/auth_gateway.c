/* Single-camera RTSP authentication observer on the isolated OpenWrt router.
 * Forwards the camera's Digest exchange, never stores Authorization or password.
 * Binary interleaved RTP and SDP bodies are skipped by the bounded parser. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HEADER_CAP 8192
#define MAX_CLIENTS 8
static volatile sig_atomic_t stopped;
static const char *camera,*log_path;
static unsigned long long boot_id;
static int audit_failed;
static void stop(int signal_number) { (void)signal_number;stopped=1; }
static unsigned long long now_us(void) { struct timeval t;gettimeofday(&t,NULL);return (unsigned long long)t.tv_sec*1000000+t.tv_usec; }
static unsigned long long monotonic_ms(void) { struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (unsigned long long)t.tv_sec*1000+t.tv_nsec/1000000; }
static void quote(FILE *f,const char *s) {
    fputc('"',f);
    for(const unsigned char *p=(const unsigned char*)s;*p;p++) {
        if(*p=='"'||*p=='\\') {fputc('\\',f);fputc(*p,f);}
        else if(*p<32||*p>126) fprintf(f,"\\u%04x",*p);
        else fputc(*p,f);
    }
    fputc('"',f);
}
typedef struct { int cseq,auth;char method[24],username[96]; } Request;
typedef struct { char buffer[HEADER_CAP+1];size_t used,body; } Parser;
typedef struct { char source[INET_ADDRSTRLEN];unsigned port,sequence;int authenticated,challenge_seen;Request requests[16];unsigned next; } Session;
static void record(Session *s,const Request *r,int status,const char *result) {
    char *line=NULL;size_t size=0;FILE *f=open_memstream(&line,&size);if(!f){audit_failed=1;return;}
    fprintf(f,"{\"version\":1,\"id\":\"%llx-%d-%u\",\"boot\":\"%llx\",\"ts_us\":%llu,\"mono_ms\":%llu,\"src\":",boot_id,(int)getpid(),++s->sequence,boot_id,now_us(),monotonic_ms());
    quote(f,s->source);fprintf(f,",\"sport\":%u,\"dst\":",s->port);quote(f,camera);
    fprintf(f,",\"dport\":554,\"proto\":6,\"method\":");quote(f,r->method);
    fprintf(f,",\"username\":");quote(f,r->username);
    fprintf(f,",\"authorization_present\":%s,\"status\":%d,\"result\":",r->auth?"true":"false",status);quote(f,result);fputs("}\n",f);fclose(f);
    int fd=open(log_path,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0600);
    if(fd>=0) {
        struct stat st;
        if(flock(fd,LOCK_EX)||fstat(fd,&st)||(st.st_size>2*1024*1024&&ftruncate(fd,0))||write(fd,line,size)!=(ssize_t)size)audit_failed=1;
        close(fd);
    } else audit_failed=1;
    free(line);
}
static int header(const char *message,const char *name,char *out,size_t capacity) {
    const char *line=strstr(message,"\r\n");if(!line)return 0;line+=2;size_t n=strlen(name);
    while(*line&&strncmp(line,"\r\n",2)) {
        const char *end=strstr(line,"\r\n");if(!end)return 0;
        if((size_t)(end-line)>n&&line[n]==':'&&!strncasecmp(line,name,n)) {
            const char *value=line+n+1;while(value<end&&(*value==' '||*value=='\t'))value++;
            size_t length=(size_t)(end-value);if(length>=capacity)length=capacity-1;
            memcpy(out,value,length);out[length]=0;return 1;
        }
        line=end+2;
    }
    return 0;
}
static int send_all(int fd,const void *data,size_t size) {
    const unsigned char *p=data;
    while(size&&!stopped) {ssize_t n=send(fd,p,size,MSG_NOSIGNAL);if(n<0&&errno==EINTR)continue;if(n<=0)return 0;p+=n;size-=(size_t)n;}
    return size==0;
}
static int message(Session *s,const char *text,int response,int client) {
    char value[4096];int cseq=header(text,"CSeq",value,sizeof(value))?atoi(value):-1;
    if(!response) {
        for(unsigned i=0;i<16;i++)if(s->requests[i].method[0]&&s->requests[i].cseq==cseq)return 0;
        Request *r=&s->requests[s->next++%16];memset(r,0,sizeof(*r));r->cseq=cseq;
        if(sscanf(text,"%23s",r->method)!=1)return 0;
        r->auth=header(text,"Authorization",value,sizeof(value));
        if(r->auth) {
            char *u=strcasestr(value,"username=\"");
            if(u) {u+=10;size_t n=strcspn(u,"\"\r\n");if(n>=sizeof(r->username))n=sizeof(r->username)-1;memcpy(r->username,u,n);}
        }
        if(!strcmp(r->method,"PLAY")&&!s->authenticated) {
            char reply[160];int n=snprintf(reply,sizeof(reply),"RTSP/1.0 403 Forbidden\r\nCSeq: %d\r\nContent-Length: 0\r\n\r\n",cseq);
            send_all(client,reply,(size_t)n);record(s,r,403,"unauthorized_request");return 0;
        }
        return 1;
    }
    int status=0;if(sscanf(text,"RTSP/1.0 %d",&status)!=1)return 0;
    Request *r=NULL;for(unsigned i=0;i<16;i++)if(s->requests[i].cseq==cseq&&s->requests[i].method[0])r=&s->requests[i];
    if(!r)return 1;
    int stale=header(text,"WWW-Authenticate",value,sizeof(value))&&(strcasestr(value,"stale=true")||strcasestr(value,"stale=\"true\""));
    const char *result="protocol_response";
    if(status==401||status==403) {
        if(status==401&&header(text,"WWW-Authenticate",value,sizeof(value))&&!strncasecmp(value,"Digest ",7))s->challenge_seen=1;
        result=stale?"challenge_refresh":r->auth?"auth_failure":"challenge";
        if(r->auth&&!stale)s->authenticated=0;
    } else if(status==200&&!strcmp(r->method,"DESCRIBE")) {
        if(r->auth&&s->challenge_seen) {s->authenticated=1;result="auth_success";}
        else result="authentication_not_required";
    }
    record(s,r,status,result);r->method[0]=0;return !audit_failed;
}
static int observe(Parser *p,Session *s,const unsigned char *data,size_t size,int response,int client) {
    while(size) {
        if(p->body) {size_t n=p->body<size?p->body:size;p->body-=n;data+=n;size-=n;continue;}
        if(p->used>=HEADER_CAP)return 0;
        p->buffer[p->used++]=(char)*data++;size--;
        if(p->buffer[0]=='$') {
            if(response&&!s->authenticated)return 0;
            if(p->used==4) {p->body=((unsigned char)p->buffer[2]<<8)|(unsigned char)p->buffer[3];p->used=0;}
            continue;
        }
        if(p->used>=4&&!memcmp(p->buffer+p->used-4,"\r\n\r\n",4)) {
            p->buffer[p->used]=0;
            if(!message(s,p->buffer,response,client))return 0;
            char length[40];p->body=header(p->buffer,"Content-Length",length,sizeof(length))?strtoul(length,NULL,10):0;
            if(p->body>1024*1024)return 0;
            p->used=0;
        }
    }
    return 1;
}
static int connect_camera(void) {
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return -1;
    struct sockaddr_in remote={.sin_family=AF_INET,.sin_port=htons(554)};inet_pton(AF_INET,camera,&remote.sin_addr);
    int flags=fcntl(fd,F_GETFL,0);fcntl(fd,F_SETFL,flags|O_NONBLOCK);
    int rc=connect(fd,(void*)&remote,sizeof(remote));
    if(rc&&errno!=EINPROGRESS){close(fd);return -1;}
    struct pollfd wait={fd,POLLOUT,0};int error=0;socklen_t length=sizeof(error);
    if((rc&&poll(&wait,1,4000)<=0)||getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&length)||error){close(fd);return -1;}
    fcntl(fd,F_SETFL,flags);struct timeval timeout={3,0};setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));return fd;
}
static void relay(int client,struct sockaddr_in *peer) {
    Session s={0};inet_ntop(AF_INET,&peer->sin_addr,s.source,sizeof(s.source));s.port=ntohs(peer->sin_port);
    if(strcmp(s.source,"10.0.40.10")&&strcmp(s.source,"203.0.113.7")&&strcmp(s.source,"203.0.113.50")&&strcmp(s.source,"203.0.113.80"))return;
    int remote=connect_camera();if(remote<0)return;
    Parser parsers[2];memset(parsers,0,sizeof(parsers));struct pollfd fds[2]={{client,POLLIN,0},{remote,POLLIN,0}};
    struct timeval timeout={3,0};setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    unsigned char buffer[32768];time_t last=time(NULL);
    while(!stopped&&time(NULL)-last<45) {
        int rc=poll(fds,2,500);if(rc<0&&errno==EINTR)continue;if(rc<0)break;if(!rc)continue;
        int failed=0;
        for(int i=0;i<2;i++)if(fds[i].revents&(POLLIN|POLLHUP|POLLERR)) {
            ssize_t n=recv(fds[i].fd,buffer,sizeof(buffer),0);
            if(n<=0||!observe(&parsers[i],&s,buffer,(size_t)n,i==1,client)||!send_all(fds[1-i].fd,buffer,(size_t)n)){failed=1;break;}
            last=time(NULL);
        }
        if(failed)break;
    }
    close(remote);
}
int main(int argc,char **argv) {
    if(argc!=3){fputs("usage: auth_gateway camera_ipv4 log_path\n",stderr);return 2;}
    struct in_addr ip;if(inet_pton(AF_INET,argv[1],&ip)!=1)return 2;
    camera=argv[1];log_path=argv[2];boot_id=now_us();umask(077);
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,stop);signal(SIGINT,stop);
    int listener=socket(AF_INET,SOCK_STREAM,0),one=1;if(listener<0)return 2;
    setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons(8554),.sin_addr.s_addr=INADDR_ANY};
    if(bind(listener,(void*)&address,sizeof(address))||listen(listener,MAX_CLIENTS)){perror("auth listener");close(listener);return 2;}
    pid_t children[MAX_CLIENTS]={0};puts("AUTH_GATEWAY_READY");fflush(stdout);
    while(!stopped) {
        int status;pid_t done;while((done=waitpid(-1,&status,WNOHANG))>0)for(int i=0;i<MAX_CLIENTS;i++)if(children[i]==done)children[i]=0;
        struct pollfd p={listener,POLLIN,0};if(poll(&p,1,500)<=0)continue;
        struct sockaddr_in peer;socklen_t length=sizeof(peer);int client=accept(listener,(void*)&peer,&length);if(client<0)continue;
        int slot=0;while(slot<MAX_CLIENTS&&children[slot])slot++;
        if(slot==MAX_CLIENTS){close(client);continue;}
        pid_t pid=fork();if(pid==0){close(listener);relay(client,&peer);close(client);_exit(0);}
        close(client);if(pid>0)children[slot]=pid;
    }
    close(listener);for(int i=0;i<MAX_CLIENTS;i++)if(children[i])kill(children[i],SIGTERM);
    while(waitpid(-1,NULL,0)>0){}return 0;
}

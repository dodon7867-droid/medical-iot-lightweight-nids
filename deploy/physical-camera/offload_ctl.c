/* Physical RTSP proxy capture: observe/disable TX segmentation and RX aggregation.
 * Captured client interfaces only; does not change camera/host settings. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
struct setting { const char *name; unsigned get, set; };
static const struct setting settings[] = {
    {"tso", ETHTOOL_GTSO, ETHTOOL_STSO},
    {"gso", ETHTOOL_GGSO, ETHTOOL_SGSO},
    {"gro", ETHTOOL_GGRO, ETHTOOL_SGRO}
};
static int call(int fd,const char *name,unsigned cmd,unsigned *value) {
    struct ifreq req; struct ethtool_value v;
    memset(&req,0,sizeof req);memset(&v,0,sizeof v);
    if(strlen(name)>=IFNAMSIZ){fputs("Interface name too long\n",stderr);return -1;}
    memcpy(req.ifr_name,name,strlen(name)+1);
    v.cmd=cmd;v.data=*value;req.ifr_data=(void *)&v;
    if(ioctl(fd,SIOCETHTOOL,&req)<0){perror(name);return -1;}
    *value=v.data;return 0;
}
int main(int argc,char **argv) {
    if(argc<3||(strcmp(argv[1],"off")&&strcmp(argv[1],"show"))) {
        fputs("usage: offload_ctl off|show eth0 [eth1 ...]\n",stderr);return 2;
    }
    int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0){perror("socket");return 1;}
    int bad=0;
    for(int i=2;i<argc;i++)for(unsigned j=0;j<sizeof settings/sizeof settings[0];j++) {
        unsigned v=0;
        if(!strcmp(argv[1],"off")&&call(fd,argv[i],settings[j].set,&v)){bad=1;continue;}
        if(call(fd,argv[i],settings[j].get,&v)){bad=1;continue;}
        printf("%s: %s %s\n",argv[i],settings[j].name,v?"on":"off");
        if(!strcmp(argv[1],"off")&&v)bad=1;
    }
    close(fd);return bad;
}

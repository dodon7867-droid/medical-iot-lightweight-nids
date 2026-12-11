/* gro_ctl: turn GRO on/off without ethtool.  usage: gro_ctl off|on|show eth0 [eth1 ...] */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>

static int gro(int fd, const char *ifname, unsigned cmd, unsigned *val) {
    struct ifreq ifr; struct ethtool_value ev;
    memset(&ifr, 0, sizeof ifr); memset(&ev, 0, sizeof ev);
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    ev.cmd = cmd; ev.data = val ? *val : 0;
    ifr.ifr_data = (void *)&ev;
    if (ioctl(fd, SIOCETHTOOL, &ifr) < 0) { perror(ifname); return -1; }
    if (val) *val = ev.data;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3 || (strcmp(argv[1], "off") && strcmp(argv[1], "on") && strcmp(argv[1], "show"))) {
        fprintf(stderr, "usage: %s off|on|show eth0 [eth1 ...]\n", argv[0]); return 2;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    int rc = 0;
    for (int i = 2; i < argc; i++) {
        unsigned v;
        if (strcmp(argv[1], "show")) {
            v = strcmp(argv[1], "on") == 0;
            if (gro(fd, argv[i], ETHTOOL_SGRO, &v)) { rc = 1; continue; }
        }
        v = 0;
        if (gro(fd, argv[i], ETHTOOL_GGRO, &v)) { rc = 1; continue; }
        printf("%s: generic-receive-offload %s\n", argv[i], v ? "on" : "off");
    }
    close(fd);
    return rc;
}

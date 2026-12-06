import * as fs from 'fs';
const HOME='/opt/nids-response',TMP='/tmp/nids';
let c=json(fs.readfile(HOME+'/config.json')),safe=[],life=[];
for(let key in ['login_connections_per_60s'])
    if(type(c[key])!='int'||c[key]<1||c[key]>10000)die('Invalid '+key);
for(let line in split(fs.readfile(HOME+'/devices.csv'),'\n')) {
    let p=split(trim(line),',');
    if(length(p)!=5||!match(p[1],/^([0-9]{1,3}\.){3}[0-9]{1,3}$/))continue;
    if(p[4]=='true'||p[3]=='1')push(safe,p[1]);
    if(p[3]=='1')push(life,p[1]);
}
if(type(c.login_ports)!='array'||!length(c.login_ports)||length(c.login_ports)>64)die('Invalid login_ports');
for(let p in c.login_ports)if(type(p)!='int'||p<1||p>65535)die('Invalid login port');
if(!length(safe)||!length(life))die('Safety device table missing');
let rules='destroy table inet nids\ntable inet nids {\n'+
 ' set blocklist { type ipv4_addr; flags timeout; size 4096; }\n'+
 ' set quarantine { type ipv4_addr; flags timeout; size 4096; }\n'+
 ' set exposed { type ipv4_addr . ipv4_addr . inet_service; flags dynamic,timeout; timeout 1d; size 4096; }\n'+
 ' set login_try { type ipv4_addr . ipv4_addr . inet_service; flags dynamic,timeout; timeout 60s; counter; size 4096; }\n'+
 ' set guessers { type ipv4_addr . ipv4_addr . inet_service; flags timeout; timeout 30m; size 4096; }\n'+
 ' chain count_login {\n'+
 '  add @login_try { ip saddr . ip daddr . tcp dport }\n'+
 ' }\n'+
 ' chain response_forward { type filter hook forward priority -10; policy accept;\n'+
 '  iifname "eth1" oifname "eth2" tcp dport { 21,23,80 } ct state established add @exposed { ip saddr . ip daddr . tcp dport }\n'+
 '  tcp dport { '+join(', ',c.login_ports)+' } ct state new tcp flags & (syn|ack) == syn ct mark & 0x40000000 == 0 ct mark set ct mark | 0x40000000 jump count_login\n'+
 '  ip saddr { '+join(', ',safe)+' } return\n'+
 '  ip daddr { '+join(', ',life)+' } return\n'+
 '  iifname "eth1" ip saddr @blocklist counter drop\n'+
 '  iifname "eth2" oifname != "eth2" ip saddr @quarantine counter drop\n'+
 ' }\n}\n';
let state=fs.readfile(TMP+'/state.json');
if(state)try {
    let s=json(state),boot=trim(fs.readfile('/proc/sys/kernel/random/boot_id'));
    let now=int(split(fs.readfile('/proc/uptime'),' ')[0]);
    if(s.boot==boot)for(let id,a in s.held||{}) {
        if(a.expires<=now || index(safe,a.ip)>=0 || index(['blocklist','quarantine'],a.set)<0)continue;
        if(!match(a.ip,/^([0-9]{1,3}\.){3}[0-9]{1,3}$/))continue;
        rules+='add element inet nids '+a.set+' { '+a.ip+' timeout '+(a.expires-now)+'s }\n';
    }
}catch(e){warn('Previous state ignored\n');}
fs.writefile(TMP+'/rules.nft',rules);
let p=fs.popen('nft -c -f /tmp/nids/rules.nft','r');p.read('all');
if(p.close()!=0)die('nft validation failed');
p=fs.popen('nft -f /tmp/nids/rules.nft','r');p.read('all');
if(p.close()!=0)die('nft installation failed');

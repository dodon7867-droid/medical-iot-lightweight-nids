// WBS 14 (communication profile, router side): profile.json -> nft table inet nids_profile.
// A new connection that the firewall let through (TCP SYN or a new UDP flow) and that the learned
// profile does not list is put into set offprofile; profile.uc reports it to controller.uc.
// profile.json is configs/profile_lab.json of the repo (src/s09_profile.py, learned on run A).
import * as fs from 'fs';
const HOME='/opt/nids-response',TMP='/tmp/nids';
function ip(s) {
    if (type(s)!='string' || !match(s,/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) return false;
    for (let p in split(s,'.')) if (int(p)>255 || sprintf('%d',int(p))!=p) return false;
    return true;
}
function proto(p) { if(p!='tcp' && p!='udp') die('profile.json: protocol must be tcp or udp: '+p); return p; }
function port(p) {
    if(p=='eph') return p;
    if(type(p)!='int' || p<1 || p>65535) die('profile.json: bad port '+p);
    return p;
}
let text=fs.readfile(HOME+'/profile.json');
if(!text) die('Missing '+HOME+'/profile.json (copy of configs/profile_lab.json)');
let prof=json(text);
// Sets: exact service port, or 'eph' (any port 32768-65535, as in the learner).
let S={in:[],in_eph:[],from:[],from_eph:[],to:[],to_eph:[]};
for(let e in prof.inside||[]) {
    if(length(e)!=4||!ip(e[0])||!ip(e[1])) die('profile.json: bad inside entry');
    let k=e[0]+' . '+e[1]+' . '+proto(e[2]);
    if(port(e[3])=='eph') push(S.in_eph,k); else push(S.in,k+' . '+e[3]);
}
for(let e in prof.from_outside||[]) {
    if(length(e)!=3||!ip(e[0])) die('profile.json: bad from_outside entry');
    let k=e[0]+' . '+proto(e[1]);
    if(port(e[2])=='eph') push(S.from_eph,k); else push(S.from,k+' . '+e[2]);
}
for(let e in prof.to_outside||[]) {
    if(length(e)!=3||!ip(e[0])) die('profile.json: bad to_outside entry');
    let k=e[0]+' . '+proto(e[1]);
    if(port(e[2])=='eph') push(S.to_eph,k); else push(S.to,k+' . '+e[2]);
}
let n=length(S.in)+length(S.in_eph)+length(S.from)+length(S.from_eph)+length(S.to)+length(S.to_eph);
if(!n) die('profile.json has no entries');
function set(name,typ,items) {
    return ' set '+name+' { type '+typ+';'+(length(items)?' elements = { '+join(', ',items)+' };':'')+' }\n';
}
const A='ipv4_addr',P='inet_proto',V='inet_service';
let rules='table inet nids_profile\ndelete table inet nids_profile\ntable inet nids_profile {\n'+
 set('p_in',A+' . '+A+' . '+P+' . '+V,S.in)+
 set('p_in_eph',A+' . '+A+' . '+P,S.in_eph)+
 set('p_from_out',A+' . '+P+' . '+V,S.from)+
 set('p_from_out_eph',A+' . '+P,S.from_eph)+
 set('p_to_out',A+' . '+P+' . '+V,S.to)+
 set('p_to_out_eph',A+' . '+P,S.to_eph)+
 // FTP clients that have sent commands (more than 300 bytes) on a control connection in the last 5 min.
 // The kit image has no FTP conntrack helper, so active-mode data connections (server -> client, both
 // ports 32768+) arrive as new connections; they are let pass for these pairs, as the learner leaves out
 // FTP data. A port scan (no commands) does not add its source.
 ' set ftp_peers { type '+A+' . '+A+'; flags dynamic,timeout; timeout 5m; size 1024; }\n'+
 ' set offprofile { type '+A+' . '+A+' . '+P+' . '+V+'; flags dynamic,timeout; timeout 10m; counter; size 4096; }\n'+
 ' chain check { type filter hook forward priority filter + 10; policy accept;\n'+
 '  tcp dport 21 ct state established ct original bytes > 300 update @ftp_peers { ip saddr . ip daddr }\n'+
 '  ct state != new return\n'+
 '  meta nfproto != ipv4 return\n'+
 '  meta l4proto != { tcp, udp } return\n'+
 '  meta l4proto tcp tcp flags & (syn|ack) != syn return\n'+
 '  ip saddr . ip daddr . meta l4proto . th dport @p_in return\n'+
 '  th dport >= 32768 ip saddr . ip daddr . meta l4proto @p_in_eph return\n'+
 '  ip saddr != 10.0.0.0/16 ip daddr . meta l4proto . th dport @p_from_out return\n'+
 '  ip saddr != 10.0.0.0/16 th dport >= 32768 ip daddr . meta l4proto @p_from_out_eph return\n'+
 '  ip daddr != 10.0.0.0/16 ip saddr . meta l4proto . th dport @p_to_out return\n'+
 '  ip daddr != 10.0.0.0/16 th dport >= 32768 ip saddr . meta l4proto @p_to_out_eph return\n'+
 '  tcp sport >= 32768 tcp dport >= 32768 ip daddr . ip saddr @ftp_peers return\n'+
 '  tcp sport >= 32768 tcp dport >= 32768 ip saddr . ip daddr @ftp_peers return\n'+
 '  tcp sport 20 ip daddr . ip saddr @ftp_peers return\n'+
 '  update @offprofile { ip saddr . ip daddr . meta l4proto . th dport }\n'+
 ' }\n}\n';
fs.mkdir(TMP);
fs.writefile(TMP+'/profile.nft',rules);
let p=fs.popen('nft -c -f '+TMP+'/profile.nft 2>&1','r'),out=p.read('all');
if(p.close()!=0) die('nft validation failed: '+out);
p=fs.popen('nft -f '+TMP+'/profile.nft 2>&1','r');out=p.read('all');
if(p.close()!=0) die('nft installation failed: '+out);
fs.writefile(TMP+'/profile_keys',sprintf('%d\n',n));
print(sprintf('nids_profile: %d keys loaded (inside %d, from outside %d, to outside %d)\n',n,
    length(S.in)+length(S.in_eph),length(S.from)+length(S.from_eph),length(S.to)+length(S.to_eph)));

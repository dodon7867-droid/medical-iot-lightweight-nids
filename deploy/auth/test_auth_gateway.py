"""Gateway parser and audit invariants; no real camera or credentials."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
HARNESS=r'''
#define main gateway_program
#include "AUTH_SOURCE"
#undef main
int main(int argc,char **argv) {
    if(argc!=3)return 2;
    log_path=argv[1];camera="192.0.2.20";boot_id=1234;
    Session s={0};strcpy(s.source,"203.0.113.50");s.port=42000;
    Parser request={0},response={0};int result=1;
    const char *a="DESCRIBE rtsp://camera/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    const char *b="RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm=\"camera\", nonce=\"fixture\"\r\nContent-Length: 0\r\n\r\n";
    const char *c="DESCRIBE rtsp://camera/ch0_0.h264 RTSP/1.0\r\nCSeq: 2\r\nAuthorization: Digest username=\"tester\", response=\"DO_NOT_LOG_ME\"\r\n\r\n";
    const char *failure="RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nContent-Length: 0\r\n\r\n";
    const char *success="RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Length: 4\r\n\r\nv=0\n";
    if(!strcmp(argv[2],"play")) {
        const char *p="PLAY rtsp://camera/ch0_0.h264 RTSP/1.0\r\nCSeq: 7\r\n\r\n";
        result=observe(&request,&s,(const unsigned char*)p,strlen(p),0,-1);
    } else if(!strcmp(argv[2],"oversize")) {
        unsigned char bytes[HEADER_CAP+2];memset(bytes,'A',sizeof(bytes));
        result=observe(&request,&s,bytes,sizeof(bytes),0,-1);
    } else {
        int fragmented=!strcmp(argv[2],"fragmented");
        const char *messages[]={a,b,c,!strcmp(argv[2],"failure")?failure:success};
        for(int i=0;i<4&&result;i++) {
            Parser *p=i%2?&response:&request;
            if(fragmented)for(size_t j=0;j<strlen(messages[i])&&result;j++)result=observe(p,&s,(const unsigned char*)messages[i]+j,1,i%2,-1);
            else result=observe(p,&s,(const unsigned char*)messages[i],strlen(messages[i]),i%2,-1);
        }
        if(!strcmp(argv[2],"binary")&&result) {
            const unsigned char bytes[]={'$',0,0,8,'R','T','S','P','4','0','1','!'};
            result=observe(&response,&s,bytes,sizeof(bytes),1,-1);
        }
    }
    printf("%d %d\n",result,s.authenticated);return 0;
}
'''


class GatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.dir=Path(cls.temp.name)
        source=cls.dir/'harness.c';source.write_text(HARNESS.replace('AUTH_SOURCE',str(HERE/'auth_gateway.c')))
        cls.binary=cls.dir/'gateway_test'
        subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror',str(source),'-o',str(cls.binary)],check=True)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def run_case(self,name):
        log=self.dir/(name+'.jsonl')
        if log.exists():log.unlink()
        result=subprocess.check_output([str(self.binary),str(log),name],text=True).strip()
        rows=[json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result,rows
    def test_anonymous_challenge_is_not_a_failed_authentication(self):
        result,rows=self.run_case('failure')
        self.assertEqual(rows[0]['result'],'challenge')
        self.assertFalse(rows[0]['authorization_present'])
        self.assertEqual([r['result'] for r in rows],['challenge','auth_failure'])
        self.assertEqual(result,'1 0')
    def test_camera_success_requires_an_authenticated_describe(self):
        result,rows=self.run_case('success')
        self.assertEqual(result,'1 1')
        self.assertEqual(rows[-1]['result'],'auth_success')
    def test_fragmented_headers_and_sdp_body_are_parsed_once(self):
        result,rows=self.run_case('fragmented')
        self.assertEqual(result,'1 1');self.assertEqual(len(rows),2)
    def test_interleaved_binary_payload_is_not_parsed_as_authentication(self):
        result,rows=self.run_case('binary')
        self.assertEqual(result,'1 1');self.assertEqual(len(rows),2)
    def test_unauthorized_play_is_denied_without_forwarding(self):
        result,rows=self.run_case('play')
        self.assertEqual(result,'0 0');self.assertEqual(rows[0]['status'],403)
    def test_oversized_headers_fail_closed(self):
        result,rows=self.run_case('oversize')
        self.assertEqual(result,'0 0');self.assertEqual(rows,[])
    def test_audit_omits_authorization_secret_and_has_private_permissions(self):
        _,rows=self.run_case('failure')
        p=self.dir/'failure.jsonl'
        self.assertNotIn('DO_NOT_LOG_ME',p.read_text());self.assertEqual(p.stat().st_mode&0o777,0o600)
        self.assertEqual(rows[-1]['username'],'tester')

if __name__=='__main__':unittest.main()

#!/usr/bin/env python3
"""Local presentation gateway. Keeps physical and virtual controls separate.

No private operator token is read or injected. Physical authorization stays at
the existing console. Only fixed loopback services and explicit routes exist.
"""
import argparse,http.client,json,re
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parent
PHYSICAL_GET={'/api/bootstrap','/api/state','/api/auth/logs.jsonl','/api/video/admin.jpg','/api/video/remote.jpg',
              '/app.js','/recovery.js','/model.js','/styles.css'}
PHYSICAL_POST={'/api/operator/end-trial','/api/operator/recover','/api/recovery/normal','/api/test/login','/api/action'}
VIRTUAL_GET={'/api/operator','/events.jsonl','/api/verdicts'}
VIRTUAL_POST={'/api/scenario','/api/block','/api/dismiss','/api/release','/api/probe'}

def redact_state(body):
    value=json.loads(body)
    auth=value.get('auth',{})
    for row in auth.get('logs',[]):
        if 'username' in row:row['username']='[audited ID]'
    if 'username' in auth:auth['username']='[audited ID]'
    for row in auth.get('terminal',[]):
        row['message']=re.sub(r'(--id\s+)\S+',r'\1[audited-ID]',row.get('message',''))
    return json.dumps(value,ensure_ascii=False).encode()

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass # Never log one-use tickets or login bodies.
    def trusted(self):
        hosts={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}
        navigation=(self.command=='GET' and self.headers.get('Sec-Fetch-Mode')=='navigate'
                    and self.headers.get('Sec-Fetch-Dest')=='document'
                    and urlsplit(self.path).path in {'/','/nids-presentation.html','/guide','/virtual-probe','/camera-console','/live-console'})
        return (self.headers.get('Host') in hosts and
                (navigation or (self.headers.get('Origin') in (None,*('http://'+x for x in hosts)) and
                                self.headers.get('Sec-Fetch-Site')!='cross-site')))
    def send(self,status,body,kind='application/json',headers=(),embed=False):
        if not isinstance(body,bytes):body=json.dumps(body).encode()
        self.send_response(status);self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer')
        # The only embeddable console is same-origin within this local gateway.
        csp="default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'"
        self.send_header('Content-Security-Policy',csp)
        for k,v in headers:self.send_header(k,v)
        try:
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError,ConnectionResetError,ConnectionAbortedError):pass
    def proxy(self,port,path,body=None):
        headers={k:self.headers[k] for k in ('Cookie','Content-Type','X-CSRF-Token','X-Test-Token','X-Operator-Token','X-NIDS-Token') if k in self.headers}
        # The external origin is checked BEFORE translating to the fixed upstream.
        if self.command=='POST':headers['Origin']=f'http://127.0.0.1:{port}'
        connection=http.client.HTTPConnection('127.0.0.1',port,timeout=65)
        try:
            connection.request(self.command,path,body,headers)
            res=connection.getresponse();raw=res.read(3_000_001)
            if len(raw)>3_000_000:raise ValueError('Oversize upstream response')
            extra=[]
            for key,value in res.getheaders():
                if key.lower()=='set-cookie':extra.append((key,value))
                if key.lower()=='location':extra.append((key,'/live-console' if value=='/' else value))
                if key.lower() in ('x-nids-event-source','x-router-time'):extra.append((key,value))
            if path=='/api/state' and res.status==200:raw=redact_state(raw)
            if path=='/api/auth/logs.jsonl' and res.status==200:
                rows=[json.loads(line) for line in raw.splitlines() if line.strip()]
                for row in rows:
                    if 'username' in row:row['username']='[audited ID]'
                raw=('\n'.join(json.dumps(row,ensure_ascii=False) for row in rows)+'\n').encode()
            return self.send(res.status,raw,res.getheader('Content-Type','application/json'),extra)
        except (OSError,ValueError,http.client.HTTPException):
            return self.send(503,{'ok':False,'error':'Selected lab service is unavailable. Check the integration guide.'})
        finally:connection.close()
    def do_GET(self):
        if not self.trusted():return self.send(403,{'error':'Untrusted local request'})
        path=urlsplit(self.path).path
        if path in PHYSICAL_GET:return self.proxy(self.server.physical,path)
        if path in VIRTUAL_GET:return self.proxy(self.server.virtual,path)
        if path=='/camera-console':return self.proxy(self.server.physical,'/')
        if re.fullmatch('/operator/[A-Za-z0-9_-]{20,128}',path):return self.proxy(self.server.physical,path)
        files={'/':'portal.html','/nids-presentation.html':'nids-presentation.html','/integration.js':'integration.js',
               '/live-console':'live-console.html','/live-console.css':'live-console.css','/live-console.js':'live-console.js','/live-contract.js':'live-contract.js',
               '/guide':'integration-guide.html','/virtual-probe':'virtual-probe.html','/virtual-probe.js':'virtual-probe.js'}
        if path not in files:return self.send(404,{'error':'Not found'})
        file=ROOT/files[path]
        if not file.is_file():return self.send(404,{'error':'Not yet available'})
        kinds={'.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.html':'text/html; charset=utf-8'}
        return self.send(200,file.read_bytes(),kinds.get(file.suffix,'application/octet-stream'))
    def do_POST(self):
        if not self.trusted():return self.send(403,{'error':'Untrusted local request'})
        path=urlsplit(self.path).path
        if path not in PHYSICAL_POST|VIRTUAL_POST:return self.send(404,{'error':'Unknown action'})
        if self.headers.get('Transfer-Encoding') or self.headers.get('Content-Type','').split(';')[0]!='application/json':return self.send(415,{'error':'JSON required'})
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=4096:raise ValueError()
        except ValueError:return self.send(400,{'error':'Invalid request size'})
        body=self.rfile.read(length)
        return self.proxy(self.server.physical if path in PHYSICAL_POST else self.server.virtual,path,body)

def serve(port=8883,physical=8765,virtual=8884):
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
    server.daemon_threads=True;server.physical=physical;server.virtual=virtual
    return server

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--port',type=int,default=8883)
    a=p.parse_args()
    with serve(a.port) as server:
        print(f'Integration: http://127.0.0.1:{a.port}',flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass

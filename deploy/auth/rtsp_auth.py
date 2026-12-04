"""Bounded real RTSP Digest DESCRIBE; no credentials or header values are logged."""
import hashlib
import re
import secrets
import socket
import time
from urllib.request import parse_http_list,parse_keqv_list


def read_response(sock):
    data=bytearray()
    while b'\r\n\r\n' not in data:
        part=sock.recv(4096)
        if not part:raise ConnectionError('RTSP connection closed')
        data.extend(part)
        if len(data)>16384:raise ValueError('RTSP response header too large')
    head,body=bytes(data).split(b'\r\n\r\n',1)
    lines=head.decode('iso-8859-1').split('\r\n')
    match=re.fullmatch(r'RTSP/1\.0 (\d{3})(?: .*)?',lines[0])
    if not match:raise ValueError('Unexpected RTSP status')
    headers={}
    for line in lines[1:]:
        key,value=line.split(':',1);headers[key.lower()]=value.strip()
    length=int(headers.get('content-length','0'))
    if not 0<=length<=1024*1024:raise ValueError('RTSP response body too large')
    while len(body)<length:
        part=sock.recv(min(4096,length-len(body)))
        if not part:raise ConnectionError('Incomplete RTSP response')
        body+=part
    return int(match[1]),headers


def describe(port,camera,username,password):
    if not isinstance(username,str) or not 1<=len(username)<=64 or any(ord(c)<32 or c in '\\"' for c in username):
        raise ValueError('Invalid user ID')
    if not isinstance(password,str) or not 1<=len(password)<=256:raise ValueError('Invalid password')
    uri=f'rtsp://{camera}/ch0_0.h264'
    started=time.monotonic()
    with socket.create_connection(('127.0.0.1',port),timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(f'DESCRIBE {uri} RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n'.encode())
        status,headers=read_response(sock)
        if status!=401:return {'status':status,'authorized':False,'reason':'authentication_not_required' if status==200 else 'unexpected_challenge','elapsed_s':time.monotonic()-started}
        challenge=headers.get('www-authenticate','')
        if not challenge.lower().startswith('digest '):raise ValueError('Unsupported camera authentication scheme')
        params=parse_keqv_list(parse_http_list(challenge[7:]))
        algorithm=params.get('algorithm','MD5').upper()
        if algorithm not in ('MD5','MD5-SESS','SHA-256','SHA-256-SESS'):raise ValueError('Unsupported Digest algorithm')
        realm,nonce=params['realm'],params['nonce']
        digest=hashlib.md5 if algorithm.startswith('MD5') else hashlib.sha256
        def h(value):return digest(value.encode('utf-8')).hexdigest()
        cnonce=secrets.token_hex(12);ha1=h(f'{username}:{realm}:{password}')
        if algorithm.endswith('-SESS'):ha1=h(f'{ha1}:{nonce}:{cnonce}')
        qops=[v.strip() for v in params.get('qop','').split(',') if v.strip()]
        if qops and 'auth' not in qops:raise ValueError('Unsupported Digest qop')
        response=h(f'{ha1}:{nonce}:00000001:{cnonce}:auth:{h("DESCRIBE:"+uri)}') if qops else h(f'{ha1}:{nonce}:{h("DESCRIBE:"+uri)}')
        def quoted(value):return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'
        fields={'username':username,'realm':realm,'nonce':nonce,'uri':uri,'response':response}
        if 'opaque' in params:fields['opaque']=params['opaque']
        auth='Digest '+', '.join(k+'='+quoted(v) for k,v in fields.items())
        if algorithm!='MD5':auth+=f', algorithm={algorithm}'
        if qops:auth+=f', qop=auth, nc=00000001, cnonce="{cnonce}"'
        elif algorithm.endswith('-SESS'):auth+=f', cnonce="{cnonce}"'
        sock.sendall(f'DESCRIBE {uri} RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\nAuthorization: {auth}\r\n\r\n'.encode())
        status,_=read_response(sock)
        return {'status':status,'authorized':status==200,'reason':'accepted' if status==200 else 'rejected','elapsed_s':time.monotonic()-started}

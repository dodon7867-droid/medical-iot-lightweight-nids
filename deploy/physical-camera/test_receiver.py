#!/usr/bin/env python3
"""A mock RTSP camera checks Digest, early RTCP and H.264 RTP framing."""
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.request import parse_http_list, parse_keqv_list

BINARY = Path(os.environ.get('RECEIVER_BINARY', str(Path.home() / 'nids-lab/physical-camera/build/rtsp_receiver')))


class Camera:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.errors = []
        self.played = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            connection, _ = self.listener.accept()
            with connection:
                connection.settimeout(4)
                buffered = b''
                while True:
                    while b'\r\n\r\n' not in buffered:
                        data = connection.recv(4096)
                        if not data:
                            return
                        buffered += data
                    request, buffered = buffered.split(b'\r\n\r\n', 1)
                    lines = request.decode().split('\r\n')
                    method, uri, _ = lines[0].split(' ')
                    headers = dict(line.split(': ', 1) for line in lines[1:])
                    cseq = headers['CSeq']
                    if 'Authorization' not in headers:
                        connection.sendall(f'RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm="test", nonce="nonce-1", qop="auth"\r\n\r\n'.encode())
                        continue
                    auth = parse_keqv_list(parse_http_list(headers['Authorization'][7:]))
                    md5 = lambda value: hashlib.md5(value.encode()).hexdigest()
                    expected = md5(f"{md5('demo:test:demo-secret')}:nonce-1:{auth['nc']}:{auth['cnonce']}:auth:{md5(method + ':' + uri)}")
                    if auth.get('response') != expected:
                        connection.sendall(f'RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n\r\n'.encode())
                        return
                    extra, body = '', b''
                    if method == 'DESCRIBE':
                        body = b'v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n'
                        extra = f'Content-Base: rtsp://127.0.0.1:{self.port}/ch0_0.h264/\r\n'
                    elif method == 'SETUP':
                        if 'RTP/AVP/TCP' not in headers['Transport']:
                            raise AssertionError('TCP transport required')
                        extra = 'Session: session-1;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n'
                    elif method == 'PLAY':
                        self.played = True
                        # Regression: RTCP arrives before the PLAY response.
                        connection.sendall(b'$\x01\x00\x08' + b'\x80\xc8\x00\x01\x00\x00\x00\x01')
                    connection.sendall(f'RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n{extra}Content-Length: {len(body)}\r\n\r\n'.encode() + body)
                    if method == 'PLAY':
                        for sequence in range(100):
                            packet = struct.pack('!BBHII', 0x80, 96, sequence, sequence*3000, 1) + b'\x65mock-payload'
                            connection.sendall(b'$\x00' + struct.pack('!H', len(packet)) + packet)
                            time.sleep(0.04)
                        return
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:
            self.errors.append(str(error))
        finally:
            self.listener.close()


class ReceiverTests(unittest.TestCase):
    def run_receiver(self, password):
        camera = Camera()
        with tempfile.TemporaryDirectory() as folder:
            credentials = Path(folder) / 'credentials'
            credentials.write_text('demo\n' + password + '\n')
            result = subprocess.run([str(BINARY), '127.0.0.1', '127.0.0.1', 'mock', '2', str(credentials), str(camera.port)],
                                    text=True, capture_output=True, timeout=8)
        camera.thread.join(timeout=3)
        self.assertFalse(camera.errors, camera.errors)
        self.assertNotIn(password, result.stdout + result.stderr)
        records = [json.loads(line.split(' ', 1)[1]) for line in result.stdout.splitlines() if line.startswith('MEDSEC_MEDIA ')]
        return camera, result, records

    def test_digest_qop_and_early_rtcp_before_play(self):
        camera, result, records = self.run_receiver('demo-secret')
        self.assertTrue(camera.played)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertGreater(records[-1]['rtp_packets'], 10)
        self.assertGreater(records[-1]['idr_nalus'], 10)
        self.assertEqual(records[-1]['rtcp_packets'], 1)

    def test_wrong_password_stops_without_playing_or_retrying(self):
        camera, result, records = self.run_receiver('incorrect-demo')
        self.assertFalse(camera.played)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(sum(record['state'] == 'auth_failed' for record in records), 1)
        self.assertFalse(any(record['state'] == 'reconnecting' for record in records))


if __name__ == '__main__':
    unittest.main()

"""Local-only RTSP decoding; only the latest small JPEG remains in memory."""
import io
import json
from pathlib import Path
import threading
import time
from urllib.parse import quote


class VideoStream:
    def __init__(self,role,port,state,credentials=None):
        self.role,self.port,self.state=role,port,Path(state)
        self.lock=threading.Lock()
        self.stop_event=threading.Event()
        self.jpeg=None
        self.frames=0
        self.packets=0
        self.encoded_bytes=0
        self.last_frame=0.0
        self.status='connecting'
        self.reconnects=0
        self.credentials=credentials
        if role=='remote' and credentials is None:self.status='awaiting_credentials'
        self.thread=threading.Thread(target=self.run,name=f'video-{role}',daemon=True)

    def start(self):self.thread.start()

    def run(self):
        try:
            import av
        except ImportError:
            with self.lock:self.status='dependency_unavailable'
            return
        av.logging.set_level(av.logging.PANIC)
        try:
            if self.credentials is None and self.role!='admin':return
            credentials=self.credentials if self.credentials is not None else json.loads((self.state/'rtsp_credentials.json').read_text())
            user=quote(credentials['username'],safe='')
            password=quote(credentials['password'],safe='')
            url=f'rtsp://{user}:{password}@127.0.0.1:{self.port}/ch0_0.h264'
        except (OSError,ValueError,KeyError):
            with self.lock:self.status='credentials_unavailable'
            return
        while not self.stop_event.is_set():
            container=None
            try:
                container=av.open(url,options={'rtsp_transport':'tcp'},timeout=(4.0,3.0))
                stream=container.streams.video[0]
                stream.codec_context.thread_count=1
                last_jpeg=0.0
                for packet in container.demux(stream):
                    if self.stop_event.is_set():break
                    with self.lock:
                        self.packets+=1
                        self.encoded_bytes+=packet.size
                    for frame in packet.decode():
                        if self.stop_event.is_set():break
                        moment=time.time()
                        with self.lock:
                            self.frames+=1
                            self.last_frame=moment
                            self.status='live'
                        if moment-last_jpeg>=0.5:
                            image=frame.to_image()
                            image.thumbnail((640,360))
                            buffer=io.BytesIO()
                            image.save(buffer,format='JPEG',quality=72)
                            with self.lock:
                                if not self.stop_event.is_set():self.jpeg=buffer.getvalue()
                            last_jpeg=moment
            except Exception:
                # FFmpeg exceptions can include a credential-bearing URL: never log their text.
                with self.lock:
                    self.status='reconnecting'
                    self.reconnects+=1
            finally:
                if container is not None:
                    try:container.close()
                    except Exception:pass
            self.stop_event.wait(1)
        with self.lock:self.status='stopped'

    def snapshot(self):
        with self.lock:
            age=time.time()-self.last_frame if self.last_frame else None
            return {'role':self.role,'status':self.status,'decoded_frames':self.frames,'encoded_packets':self.packets,
                    'encoded_bytes':self.encoded_bytes,'frame_age_s':age,'reconnects':self.reconnects,
                    'live':bool(self.last_frame and age<4 and self.status=='live')}

    def image(self):
        with self.lock:return self.jpeg

    def clear(self,status='awaiting_credentials'):
        with self.lock:self.jpeg=None;self.last_frame=0;self.status=status

    def close(self,clear=False):
        self.stop_event.set()
        if clear:self.clear()
        if self.thread.ident is not None:self.thread.join(timeout=9)
        self.credentials=None

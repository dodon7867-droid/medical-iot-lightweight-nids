"""Open the local gateway; never stops or replaces another port owner."""
from pathlib import Path
import os,socket,subprocess,sys,time,urllib.request,urllib.error,webbrowser
B=Path(__file__).resolve().parent
P=B/'integrated/nids-dashboard/presentation'
if not P.is_dir():P=B/'nids-dashboard/presentation'
if not P.is_dir():P=B/'integrated-dashboard/presentation'
URL='http://127.0.0.1:8883/'
def ready():
    try:
        with urllib.request.urlopen(URL,timeout=2) as r:return b'MedSec demonstration' in r.read(15000)
    except (OSError,urllib.error.URLError):return False
if not ready():
    with socket.socket() as s:
        s.settimeout(1)
        if s.connect_ex(('127.0.0.1',8883))==0:raise SystemExit('Port 8883 is in use by another service. It was not stopped.')
    with (B/'gateway.log').open('ab') as out,(B/'gateway-error.log').open('ab') as err:
        subprocess.Popen([sys.executable,str(P/'integration_server.py')],stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                         creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
    for _ in range(20):
        if ready():break
        time.sleep(.5)
    else:raise SystemExit('Gateway not ready. Check gateway-error.log.')
webbrowser.open(URL)
print('Opened MedSec integration. Physical 8765 and virtual relay 8884 remain separate services.')

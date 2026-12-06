#!/usr/bin/env python3
"""Read-only management-port audit while the authenticated camera stream is live.

Does not enable/disable services, authenticate to management, or reboot a camera.
TCP refusal is a network observation, not proof of a saved firmware setting.
"""
import argparse,errno,json,os,socket,time,urllib.request
from pathlib import Path

def tcp_probe(camera,port):
    try:
        with socket.create_connection((camera,port),timeout=3):return 'open'
    except ConnectionRefusedError:return 'connection_refused'
    except TimeoutError:return 'timeout_inconclusive'
    except OSError as e:return 'connection_refused' if e.errno==errno.ECONNREFUSED else 'unreachable_inconclusive'

def audit(camera,samples=3):
    import ipaddress
    camera=str(ipaddress.IPv4Address(camera));rows=[]
    for i in range(samples):
        with urllib.request.urlopen('http://127.0.0.1:8765/api/state',timeout=8) as r:s=json.load(r)
        rows.append({'at_unix':time.time(),'normal_live':s['videos']['admin']['live'],'normal_frames':s['videos']['admin']['decoded_frames'],
          'test_frames':s['videos']['remote']['decoded_frames'],'ports':{str(p):tcp_probe(camera,p) for p in [21,23,80,554]}})
        if i<samples-1:time.sleep(5)
    result={'scope':'WSL-host TCP checks during actual OpenWrt/receiver-VM camera streaming','camera':camera,'samples':rows,
      'management_authentication_attempted':False,'camera_settings_modified':False,'internet_exposure_tested':False,
      'saved_firmware_service_configuration_verified':False,
      'normal_video_continuity':all(r['normal_live'] for r in rows) and rows[-1]['normal_frames']>rows[0]['normal_frames'],
      'ftp_telnet_reachable_during_observation':any(r['ports'][p]=='open' for r in rows for p in ['21','23']),
      'ftp_telnet_conclusively_refused':all(r['ports'][p]=='connection_refused' for r in rows for p in ['21','23']),
      'source':'https://github.com/alienatedsec/yi-hack-v5','source_note':'Upstream documents FTP enabled and Telnet disabled by default; actual installation must be measured.',
      'limit':'No camera power-cycle or school hotspot test. HTTP config endpoint required authentication (401); saved flags and running daemon processes were not inspected.'}
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--camera-ip');p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    state=Path(os.environ.get('STATE_DIR',str(Path.home()/'nids-lab/physical-camera')))
    camera=a.camera_ip or (state/'camera_ip').read_text().strip();r=audit(camera)
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps({k:r[k] for k in ['normal_video_continuity','ftp_telnet_reachable_during_observation','ftp_telnet_conclusively_refused','camera_settings_modified']}))
    raise SystemExit(0 if r['normal_video_continuity'] and r['ftp_telnet_conclusively_refused'] else 1)

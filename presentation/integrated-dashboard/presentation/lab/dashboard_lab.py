#!/usr/bin/env python3
"""Run four isolated, disposable QEMU guests for the presentation dashboard."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent.parent
IMAGE_DIR = PROJECT / 'nids-lab/lab-v1'
RESPONSE_REPOSITORY = PROJECT / 'medical-iot-lightweight-nids'
RESPONSE_REVISION = '6d74d09c619624d0332979443131c95c4a817de3'
RESPONSE_BUNDLE = HERE / f'response-{RESPONSE_REVISION[:7]}.tar'
GUESTS = ('router', 'camera', 'normal', 'test')
VIEWERS = {'normal': ('10.0.40.10', '10.0.40.1', 'admin'), 'test': ('203.0.113.7', '203.0.113.1', 'wan')}
PORTS = {'router': 31982, 'normal': 31983, 'test': 31984}
CAMERA = '10.0.30.21'


def command(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def monitor(state, name, message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        conn.connect(str(state / f'{name}.mon'))
        received = b''
        while b'(qemu)' not in received:
            data = conn.recv(4096)
            if not data:
                raise RuntimeError(f'{name} monitor closed before the prompt')
            received += data
        conn.sendall((message + '\n').encode())
        # Wait for QEMU's response before disconnecting from the monitor.
        while True:
            data = conn.recv(4096)
            if not data or b'(qemu)' in data:
                break


def console_script(state, guest, script):
    tag = secrets.token_hex(6)
    writes = [": >/tmp/dashboard-init.sh"]
    for line in script.splitlines():
        writes.append("printf '%s\\n' " + shlex.quote(line) + " >>/tmp/dashboard-init.sh")
    writes.append(f"sh /tmp/dashboard-init.sh; printf '\\nINIT_%s %s\\n' '{tag}' \"$?\"")
    deadline = time.monotonic() + 300
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(1)
        conn.connect(str(state / f'{guest}.serial'))
        buf = b''
        while time.monotonic() < deadline:
            conn.sendall(b'\r')
            try:
                buf = (buf + conn.recv(65536))[-8192:]
            except socket.timeout:
                pass
            if re.search(rb'root@OpenWrt:[^\r\n]*#', buf):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f'{guest} console not ready: {buf[-220:]!r}')
        for line in writes:
            conn.sendall((line + '\r').encode())
            time.sleep(.035)
        buf = b''
        while time.monotonic() < deadline:
            try:
                buf += conn.recv(65536)
            except socket.timeout:
                continue
            result = re.search(rb'INIT_' + tag.encode() + rb' (\d+)\r?\n', buf)
            if result:
                if result[1] != b'0':
                    raise RuntimeError(f'{guest} network provisioning failed')
                return
        raise RuntimeError(f'{guest} did not finish provisioning')


def qemu_reconnect_option():
    version = command(['qemu-system-x86_64', '--version'], capture_output=True, text=True).stdout
    match = re.search(r'QEMU emulator version (\d+)\.(\d+)', version)
    if not match or int(match[1]) < 6:
        raise RuntimeError('QEMU 6 or newer is required.')
    return 'loopback-multicast'


def net_link(state, zone, mac, *, reconnect=None, identifier=None):
    # QEMU 6.2 compatibility. Separate from physical .2 and common KIT .3.
    ident = identifier or zone
    port = 11001 + ('admin','wan','cctv','clinic','monitor').index(zone)
    return ['-netdev', f'socket,id={ident},mcast=230.0.0.4:{port},localaddr=127.0.0.1',
            '-device', f'e1000,netdev={ident},mac={mac},id={ident}nic']


def management(port, mac):
    return ['-netdev', f'user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:22',
            '-device', f'e1000,netdev=mgmt,mac={mac}']


def launch(state, name, reconnect, image_dir):
    accel = 'kvm' if platform.machine() == 'x86_64' and os.access('/dev/kvm', os.W_OK) else 'tcg'
    args = ['qemu-system-x86_64', '-name', 'dashboard-' + name, '-accel',
            accel, '-smp', '1',
            '-m', '192' if name == 'camera' else '128', '-display', 'none', '-daemonize',
            '-pidfile', str(state / f'{name}.pid'), '-snapshot',
            '-chardev', f'socket,id=terminal,path={state}/{name}.serial,server=on,wait=off,logfile={state}/{name}.boot',
            '-serial', 'chardev:terminal',
            '-monitor', f'unix:{state}/{name}.mon,server=on,wait=off']
    if name == 'camera':
        args += ['-drive', f'file={image_dir}/camera.qcow2,format=qcow2']
        args += net_link(state, 'cctv', '52:54:00:00:30:21', reconnect=reconnect)
    else:
        args += ['-drive', f'file={image_dir}/openwrt.img,format=raw']
        if name == 'router':
            for index, zone in enumerate(('admin', 'wan', 'cctv', 'clinic', 'monitor'), 1):
                args += net_link(state, zone, f'52:54:00:aa:00:0{index}')
            args += management(PORTS[name], '52:54:00:aa:00:06')
        else:
            args.append('-S')
            is_test = name == 'test'
            args += net_link(state, VIEWERS[name][2], '52:54:00:00:71:07' if is_test else '52:54:00:00:40:10',
                             reconnect=reconnect, identifier='client')
            args += management(PORTS[name], '52:54:00:ed:00:02' if is_test else '52:54:00:ed:00:01')
    command(args)
    if name in VIEWERS:
        monitor(state, name, 'set_link clientnic off')
        monitor(state, name, 'cont')


def ssh(state, guest, cmd, **kwargs):
    return command(['ssh', '-F', str(state / 'ssh-config'), guest, cmd], timeout=20, **kwargs)


def provision(state, guest):
    key = shlex.quote((state / 'id.pub').read_text().strip())
    script = (f"set -e\nmkdir -p /etc/dropbear\nprintf '%s\\n' {key} >/etc/dropbear/authorized_keys\n"
              "chmod 600 /etc/dropbear/authorized_keys\n")
    if guest in VIEWERS:
        ip, gateway, _ = VIEWERS[guest]
        script += f"""for svc in firewall dnsmasq odhcpd; do /etc/init.d/$svc disable || true; /etc/init.d/$svc stop >/dev/null 2>&1 || true; done
cat >/etc/config/network <<'EOF'
config interface 'loopback'
 option device 'lo'
 option proto 'static'
 option ipaddr '127.0.0.1'
 option netmask '255.0.0.0'
config interface 'lab'
 option device 'eth0'
 option proto 'static'
 option ipaddr '{ip}'
 option netmask '255.255.255.0'
config interface 'mgmt'
 option device 'eth1'
 option proto 'static'
 option ipaddr '10.0.2.15'
 option netmask '255.255.255.0'
config route 'camera'
 option interface 'lab'
 option target '{CAMERA}/32'
 option gateway '{gateway}'
EOF
/etc/init.d/network restart >/dev/null 2>&1
/etc/init.d/firewall stop >/dev/null 2>&1 || true
/etc/init.d/dropbear restart >/dev/null 2>&1
"""
    else:
        script += """uci set network.mgmt.proto='static'
uci set network.mgmt.ipaddr='10.0.2.15'
uci set network.mgmt.netmask='255.255.255.0'
uci commit network
/etc/init.d/network restart >/dev/null 2>&1
/etc/init.d/dropbear restart >/dev/null 2>&1
"""
    console_script(state, guest, script)
    if guest in VIEWERS:
        monitor(state, guest, 'set_link clientnic on')
    for attempt in range(37):
        try:
            ssh(state, guest, 'echo ready', capture_output=True)
            break
        except subprocess.SubprocessError as exc:
            if attempt in (5, 15):
                print(f'{guest}: waiting for management SSH', flush=True)
            if attempt == 36:
                raise RuntimeError(f'{guest} management SSH unavailable: {getattr(exc, "stderr", b"")!r}')
            time.sleep(1)
    print(f'{guest}: management ready', flush=True)


def install_response(state):
    bundled = RESPONSE_BUNDLE.is_file()
    with (RESPONSE_BUNDLE.open('rb') if bundled else tempfile.TemporaryFile()) as archive:
        if not bundled:
            try:
                command(['git', '-C', str(RESPONSE_REPOSITORY), 'archive',
                         RESPONSE_REVISION + ':deploy/response'], stdout=archive, stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as exc:
                raise RuntimeError(f'The local repository must contain response revision {RESPONSE_REVISION}. '
                                   + exc.stderr.decode(errors='replace').strip()) from exc
            archive.seek(0)
        ssh(state, 'router', '''set -e
mkdir -p /opt/nids-response /tmp/nids/inbox
cd /opt/nids-response
tar xf -
cp config.example.json config.json
chmod +x responder release.sh nids-response.init nids-profile.init
cp nids-response.init /etc/init.d/nids-response
cp nids-profile.init /etc/init.d/nids-profile
touch /tmp/nids/events.jsonl
/etc/init.d/nids-response restart
/etc/init.d/nids-profile restart
''', stdin=archive)


def start(state, image_dir):
    if state.exists() and any(state.iterdir()):
        raise RuntimeError(f'{state} must be an empty, private run directory')
    if any(c in str(state) for c in ('"', '\n', ',', ' ')) or len(str(state)) > 65:
        raise RuntimeError('Use a short run directory without commas, spaces, quotes or newlines')
    executables = ['qemu-system-x86_64', 'ssh', 'ssh-keygen']
    if not RESPONSE_BUNDLE.is_file():
        executables.append('git')
    for executable in executables:
        if not shutil.which(executable):
            raise RuntimeError(f'{executable} is required')
    reconnect = qemu_reconnect_option()
    for name in ('camera.qcow2', 'openwrt.img'):
        if not (image_dir / name).is_file():
            raise RuntimeError(f'Missing image {image_dir/name}. Provide the kit directory with --image-dir.')
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    state.chmod(0o700)
    (state / '.dashboard-vms').write_text('isolated dashboard lab\n')
    try:
        command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(state / 'id')])
        config = ''.join(f'Host {name}\n  HostName 127.0.0.1\n  Port {port}\n' for name, port in PORTS.items())
        config += (f'Host *\n  User root\n  IdentitiesOnly yes\n  IdentityFile "{state}/id"\n'
                   f'  UserKnownHostsFile "{state}/known_hosts"\n  StrictHostKeyChecking accept-new\n'
                   '  LogLevel ERROR\n  BatchMode yes\n  ConnectTimeout 3\n')
        (state / 'ssh-config').write_text(config)
        for name in GUESTS:
            launch(state, name, reconnect, image_dir)
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda n: provision(state, n), ('router', 'normal', 'test')))
        install_response(state)
        for name in VIEWERS:
            ssh(state, name, 'cat >/tmp/dashboard-heartbeat.sh', input=(HERE / 'heartbeat.sh').read_bytes())
            ssh(state, name, 'sh /tmp/dashboard-heartbeat.sh </dev/null >/tmp/dashboard-heartbeat.log 2>&1 &')
        for attempt in range(45):
            snapshots = [json.loads(ssh(state, name, 'if test -s /tmp/nids-viewer.json; then cat /tmp/nids-viewer.json; else echo {}; fi',
                                        capture_output=True).stdout or '{}') for name in VIEWERS]
            if all(s.get('seq', 0) > 0 for s in snapshots):
                break
            time.sleep(1)
        else:
            raise RuntimeError('Both viewers must receive a camera response before start completes')
        print(f'Live VM management aliases and identity: {state}/ssh-config', flush=True)
    except BaseException:
        stop(state)
        raise


def stop(state):
    if not (state / '.dashboard-vms').is_file():
        raise RuntimeError(f'{state} does not contain an owned dashboard lab')
    # A host reboot can leave PID files and socket inodes behind. Never act on
    # a reused PID. Remove only this owned session's stale PID marker.
    for name in GUESTS:
        file=state / f'{name}.pid'
        if not file.exists():continue
        pid=file.read_text().strip()
        if not pid.isdigit():raise RuntimeError('Invalid owned guest PID marker')
        proc=Path('/proc')/pid/'cmdline'
        if proc.exists():
            args=proc.read_bytes().split(b'\0')
            if b'qemu-system-x86_64' not in Path(args[0].decode()).name.encode() or ('dashboard-'+name).encode() not in args:
                raise RuntimeError('Guest PID was reused; inspect the stale session before stopping')
        else:file.unlink()
    for name in reversed(GUESTS):
        if not (state / f'{name}.mon').is_socket():
            continue
        try:
            monitor(state, name, 'quit')
        except (ConnectionRefusedError, ConnectionResetError, FileNotFoundError):
            pass
    for _ in range(60):
        if not any((state / f'{name}.pid').exists() for name in GUESTS):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError('One or more QEMU guests remain; run down again to check')
    names = ['id', 'id.pub', 'ssh-config', 'known_hosts', '.dashboard-vms']
    for guest in GUESTS:
        names.extend((f'{guest}.mon', f'{guest}.serial', f'{guest}.boot'))
    names.extend(f'{zone}.net' for zone in ('admin', 'wan', 'cctv', 'clinic', 'monitor'))
    for name in names:
        (state / name).unlink(missing_ok=True)
    print('Dashboard guests stopped; session identity removed.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['up', 'down'])
    parser.add_argument('--state-dir', type=Path, default=Path(f'/tmp/nids-operator-{os.getuid()}'))
    parser.add_argument('--image-dir', type=Path, default=IMAGE_DIR,
                        help='directory containing the existing lab-v1 openwrt.img and camera.qcow2 (up only)')
    args = parser.parse_args()
    try:
        state = args.state_dir.resolve()
        if args.action == 'up':
            start(state, args.image_dir.resolve())
        else:
            stop(state)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))

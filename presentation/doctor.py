#!/usr/bin/env python3
"""Read-only prerequisites check. Never starts guests or reads secret contents."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=('slides', 'physical', 'virtual'), default='slides')
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--image-dir', type=Path, default=Path.home() / 'nids-lab/lab-v1')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    page = root / 'presentation/integrated-dashboard/presentation'
    checks = []

    def check(label, ok):
        checks.append(bool(ok))
        print(('OK      ' if ok else 'MISSING ') + label)

    for name in ('nids-presentation.html', 'integration_server.py', 'live-console.html',
                 'live-console.css', 'live-console.js', 'live-contract.js', 'integration-guide.html'):
        check('presentation/' + name, (page / name).is_file())
    deck = page / 'nids-presentation.html'
    check('eight substantive slides', deck.is_file() and all(
        f'id="slide-{i}"' in deck.read_text(encoding='utf-8') for i in range(1, 9)))
    check('Python 3.9 or newer', sys.version_info >= (3, 9))
    if args.profile != 'slides':
        check('Linux/WSL host for guest services', sys.platform.startswith('linux'))
        for binary in ('qemu-system-x86_64', 'qemu-img', 'debugfs', 'ssh', 'socat'):
            check('host tool: ' + binary, shutil.which(binary) is not None)
        names = ('openwrt.img', 'admin.qcow2', 'remote.qcow2') if args.profile == 'physical' else ('openwrt.img', 'camera.qcow2')
        for name in names:
            check('approved source image: ' + name, (args.image_dir / name).is_file())
        state = args.state_dir or Path.home() / ('nids-lab/physical-camera' if args.profile == 'physical' else 'nids-lab/dashboard-integration')
        check('prepared state directory', state.is_dir())
        check('owned SSH configuration', (state / 'ssh-config').is_file())
        if args.profile == 'physical':
            for module in ('av', 'PIL'):
                check('Python dependency: ' + module, importlib.util.find_spec(module) is not None)
            for name in ('camera_ip', 'rtsp_credentials.json'):
                check('private local configuration exists: ' + name, (state / name).is_file())
            check('built offload helper', (state / 'build/offload_ctl_openwrt').is_file())
        print('Guest reachability, SDK ABI, authentication and real enforcement still require live acceptance.')
    print('READY for this prerequisite profile.' if all(checks) else 'INCOMPLETE: follow docs/REPRODUCTION.md; no services or settings were changed.')
    return 0 if all(checks) else 1


if __name__ == '__main__':
    raise SystemExit(main())

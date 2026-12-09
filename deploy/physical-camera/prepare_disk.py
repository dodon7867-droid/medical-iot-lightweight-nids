#!/usr/bin/env python3
"""Provision a NEW private ext4 disk copy, without mounting or changing its source.

The kit uses MBR disks. debugfs operates only on an extracted, offline root
partition. No password is changed; the router receives a lab-specific SSH key.
"""
import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True)


def quoted(path):
    value = str(path)
    if any(c in value for c in '\n\r"\\'):
        raise ValueError('Unsupported character in debugfs path')
    return f'"{value}"'


def prepare(source, target, role, payload, extras=()):
    if target.exists():
        raise ValueError(f'기존 디스크를 덮어쓰지 않습니다: {target}')
    if target.resolve() == source.resolve():
        raise ValueError('Source and target must differ')
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='prepare-', dir=target.parent) as scratch:
        scratch = Path(scratch)
        disk = scratch / 'disk.raw'
        if role == 'router':
            shutil.copyfile(source, disk)
        else:
            run('qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', str(source), str(disk))
        with disk.open('rb') as stream:
            mbr = stream.read(512)
            if mbr[510:512] != b'\x55\xaa':
                raise ValueError('Expected MBR disk')
            candidates = []
            for index in range(4):
                entry = 446 + 16 * index
                start, sectors = struct.unpack_from('<II', mbr, entry + 8)
                if mbr[entry + 4] != 0x83 or not sectors:
                    continue
                stream.seek(start * 512 + 1024 + 56)
                if stream.read(2) == b'\x53\xef':
                    candidates.append((start * 512, sectors * 512))
            # The root filesystem is the last Linux ext filesystem in this kit.
            if not candidates:
                raise ValueError('No ext filesystem in kit disk')
            offset, length = candidates[-1]
            stream.seek(offset)
            partition = scratch / 'root.ext4'
            with partition.open('wb') as output:
                remaining = length
                while remaining:
                    block = stream.read(min(1024 * 1024, remaining))
                    if not block:
                        raise ValueError('Partition extends beyond disk')
                    if block == bytes(len(block)):
                        output.seek(len(block), 1)
                    else:
                        output.write(block)
                    remaining -= len(block)
                output.truncate(length)
        commands = []
        if role == 'router':
            key = payload.read_text().strip()
            if not key.startswith('ssh-ed25519 ') or '\n' in key:
                raise ValueError('Expected a single Ed25519 public key')
            existing = scratch / 'authorized_keys'
            result = run('debugfs', '-R', f'dump /etc/dropbear/authorized_keys {quoted(existing)}', str(partition))
            content = existing.read_text() if existing.exists() else ''
            existing.write_text(content.rstrip() + '\n' + key + '\n')
            commands += ['mkdir /etc/dropbear', 'rm /etc/dropbear/authorized_keys',
                         f'write {quoted(existing)} /etc/dropbear/authorized_keys',
                         'set_inode_field /etc/dropbear/authorized_keys mode 0100600']
            expected = '/etc/dropbear/authorized_keys'
            expected_bytes = existing.read_bytes()
        else:
            # OpenRC executes *.start files after networking is available.
            commands += [f'write {quoted(payload)} /etc/local.d/medsec-physical.start',
                         'set_inode_field /etc/local.d/medsec-physical.start mode 0100755']
            expected = '/etc/local.d/medsec-physical.start'
            expected_bytes = payload.read_bytes()
        expected_files = [(expected, expected_bytes)]
        for extra_source, destination, mode in extras:
            if not destination.startswith('/') or any(p in ('.', '..') for p in destination.split('/')):
                raise ValueError('Invalid guest destination')
            parts = destination.strip('/').split('/')
            for depth in range(1, len(parts)):
                commands.append('mkdir ' + quoted('/' + '/'.join(parts[:depth])))
            commands += [f'rm {quoted(destination)}',
                         f'write {quoted(extra_source)} {quoted(destination)}',
                         f'set_inode_field {quoted(destination)} mode 0100{mode:03o}']
            expected_files.append((destination, extra_source.read_bytes()))
        batch = scratch / 'debugfs.commands'
        batch.write_text('\n'.join(commands) + '\n')
        run('debugfs', '-w', '-f', str(batch), str(partition))
        for index, (expected, expected_bytes) in enumerate(expected_files):
            check = scratch / f'readback-{index}'
            run('debugfs', '-R', f'dump {quoted(expected)} {quoted(check)}', str(partition))
            if not check.exists() or check.read_bytes() != expected_bytes:
                raise RuntimeError('Offline provisioning readback failed')
        if partition.stat().st_size != length:
            raise RuntimeError('Partition size changed')
        with disk.open('r+b') as output, partition.open('rb') as stream:
            position = offset
            while block := stream.read(1024 * 1024):
                output.seek(position)
                original = output.read(len(block))
                if original != block:
                    output.seek(position)
                    output.write(block)
                position += len(block)
        os.chmod(disk, 0o600)
        # Atomic creation, refusing a concurrent overwrite.
        os.link(disk, target)
    print(f'Prepared private {role} disk: {target}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=('router', 'admin', 'remote'))
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    parser.add_argument('payload', type=Path)
    args = parser.parse_args()
    prepare(args.source, args.target, args.role, args.payload)

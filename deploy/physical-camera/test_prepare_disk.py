#!/usr/bin/env python3
"""Exercise offline provisioning on small disposable MBR/ext4 images."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from prepare_disk import prepare


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class DiskTests(unittest.TestCase):
    def test_private_clone_provisioning_preserves_source_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            filesystem = root / 'fs.ext4'
            with filesystem.open('wb') as handle:
                handle.truncate(16 * 1024 * 1024)
            subprocess.run(['mkfs.ext4', '-q', '-F', str(filesystem)], check=True)
            commands = root / 'commands'
            commands.write_text('mkdir /etc\nmkdir /etc/dropbear\nmkdir /etc/local.d\n')
            subprocess.run(['debugfs', '-w', '-f', str(commands), str(filesystem)],
                           check=True, capture_output=True)
            source = root / 'source.raw'
            mbr = bytearray(512)
            mbr[450] = 0x83
            struct.pack_into('<II', mbr, 454, 2048, filesystem.stat().st_size // 512)
            mbr[510:512] = b'\x55\xaa'
            with source.open('wb') as output, filesystem.open('rb') as stream:
                output.write(mbr)
                output.seek(2048 * 512)
                shutil.copyfileobj(stream, output)
            before = digest(source)
            key = root / 'key'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
            target = root / 'private-router.raw'
            prepare(source, target, 'router', key.with_suffix('.pub'))
            self.assertEqual(digest(source), before)
            self.assertEqual(target.stat().st_size, source.stat().st_size)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(digest(target), before)
            saved = digest(target)
            with self.assertRaises(ValueError):
                prepare(source, target, 'router', key.with_suffix('.pub'))
            self.assertEqual(digest(target), saved)
            qcow = root / 'source.qcow2'
            subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(source), str(qcow)], check=True)
            qcow_before = digest(qcow)
            startup = root / 'client.start'
            startup.write_text('#!/bin/sh\necho disposable-test\n')
            extra = root / 'extra'
            extra.write_bytes(b'disposable-credential-fixture\n')
            prepare(qcow, root / 'private-client.raw', 'admin', startup,
                    [(extra, '/root/test.credentials', 0o600)])
            self.assertEqual(digest(qcow), qcow_before)


if __name__ == '__main__':
    unittest.main()

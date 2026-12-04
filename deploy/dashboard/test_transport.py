"""Private SSH multiplexing lifetime; no network or firewall changes."""
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from firewall import Firewall


class TransportTests(unittest.TestCase):
    def test_control_socket_directory_is_private_unique_and_removed(self):
        with tempfile.TemporaryDirectory() as state:
            a=Firewall(state,'192.168.219.184',persistent=True)
            b=Firewall(state,'192.168.219.184',persistent=True)
            paths=[Path(f.control_directory.name) for f in (a,b)]
            self.assertNotEqual(paths[0],paths[1])
            for path in paths:self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o700)
            with patch('firewall.subprocess.run',return_value=subprocess.CompletedProcess([],0)) as invoke:
                a.close();b.close()
            self.assertEqual(invoke.call_count,2)
            self.assertTrue(all(not p.exists() for p in paths))
            for call in invoke.call_args_list:
                self.assertIn('exit',call.args[0])
                self.assertEqual(call.kwargs['timeout'],3)

    def test_control_is_closed_even_when_kernel_cleanup_cannot_be_confirmed(self):
        with tempfile.TemporaryDirectory() as state:
            fw=Firewall(state,'192.168.219.184',persistent=True)
            path=Path(fw.control_directory.name)
            fw.created=True
            with patch.object(fw,'snapshot',side_effect=RuntimeError('unconfirmed')):
                with patch('firewall.subprocess.run',side_effect=subprocess.TimeoutExpired('ssh',3)):
                    with self.assertRaises(RuntimeError):fw.close()
            self.assertFalse(path.exists())
            self.assertIsNone(fw.control_directory)


if __name__=='__main__':unittest.main()

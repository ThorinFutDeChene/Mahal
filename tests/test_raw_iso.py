import hashlib
import tempfile
import unittest
from unittest.mock import patch
from src import raw_iso

class TransferTests(unittest.TestCase):
    def test_transfer(self):
        with tempfile.TemporaryFile() as s, tempfile.TemporaryFile() as t:
            data = b'a'*1536
            s.write(data); s.flush(); t.truncate(4096)
            with patch.object(raw_iso.raw_integrity, 'geometry', return_value=(4096,512)):
                result = raw_iso.transfer(s.fileno(),t.fileno(),{},hashlib.sha256(data).hexdigest(),lambda:None,lambda *a:None,chunk=1024)
            self.assertEqual(result['verified_bytes'],1536)
            t.seek(0); self.assertEqual(t.read(1536),data)
    def test_wrong_hash_no_write(self):
        with tempfile.TemporaryFile() as s, tempfile.TemporaryFile() as t:
            s.write(b'a'*512); s.flush(); t.truncate(4096)
            with patch.object(raw_iso.raw_integrity,'geometry',return_value=(4096,512)):
                with self.assertRaises(ValueError):
                    raw_iso.transfer(s.fileno(),t.fileno(),{},'0'*64,lambda:None,lambda *a:None,chunk=512)
            t.seek(0); self.assertEqual(t.read(),b'\0'*4096)
    def test_sync_before_verify(self):
        with tempfile.TemporaryFile() as s, tempfile.TemporaryFile() as t:
            data = b'a'*1536
            s.write(data); s.flush(); t.truncate(4096)
            events = []
            with patch.object(raw_iso.raw_integrity, 'geometry', return_value=(4096,512)):
                raw_iso.transfer(s.fileno(),t.fileno(),{},hashlib.sha256(data).hexdigest(),lambda:None,lambda *a:events.append(a),chunk=512,sync_window=1024)
            self.assertIn(('sync',1024,1536),events)
            self.assertLess(events.index(('sync',1536,1536)),events.index(('verify',512,1536)))
    def test_interrupt_sync(self):
        with tempfile.TemporaryFile() as s, tempfile.TemporaryFile() as t:
            data = b'a'*1024
            s.write(data); s.flush(); t.truncate(4096)
            def emit(phase,*args):
                if phase == 'write':
                    raise InterruptedError('stop')
            with patch.object(raw_iso.raw_integrity,'geometry',return_value=(4096,512)), patch.object(raw_iso.os,'fsync') as sync:
                with self.assertRaises(InterruptedError):
                    raw_iso.transfer(s.fileno(),t.fileno(),{},hashlib.sha256(data).hexdigest(),lambda:None,emit,chunk=512)
                sync.assert_called_once_with(t.fileno())
    def test_invalid_sync_interval_no_write(self):
        with tempfile.TemporaryFile() as s, tempfile.TemporaryFile() as t:
            data = b'a'*512
            s.write(data); s.flush(); t.truncate(4096)
            with patch.object(raw_iso.raw_integrity, 'geometry', return_value=(4096,512)):
                with self.assertRaises(ValueError):
                    raw_iso.transfer(s.fileno(),t.fileno(),{},hashlib.sha256(data).hexdigest(),lambda:None,lambda *a:None,chunk=512,sync_interval=0)
            t.seek(0); self.assertEqual(t.read(),b'\0'*4096)
    def test_timer_sync(self):
        with tempfile.TemporaryFile() as s, tempfile.TemporaryFile() as t:
            data = b'a'*1536
            s.write(data); s.flush(); t.truncate(4096)
            events = []
            with patch.object(raw_iso.raw_integrity,'geometry',return_value=(4096,512)), patch.object(raw_iso.time,'monotonic',side_effect=range(100)):
                raw_iso.transfer(s.fileno(),t.fileno(),{},hashlib.sha256(data).hexdigest(),lambda:None,lambda *a:events.append(a),chunk=512,sync_interval=1)
            self.assertIn(('sync',512,1536),events)

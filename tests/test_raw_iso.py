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

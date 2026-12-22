import io
import struct
import unittest
from src.hybrid_iso import probe


def image():
    b = bytearray(128*2048)
    b[510:512] = b'\x55\xaa'
    b[450] = 0x17
    struct.pack_into('<II', b, 454, 0, len(b)//512)
    for i, t in [(16,1),(17,0),(18,255)]:
        b[i*2048:i*2048+7] = bytes([t])+b'CD001\x01'
    b[17*2048+7:17*2048+30] = b'EL TORITO SPECIFICATION'
    struct.pack_into('<I', b, 17*2048+71, 20)
    c=20*2048
    b[c]=1
    b[c+30:c+32]=b'\x55\xaa'
    struct.pack_into('<H', b,c+28,(-sum(struct.unpack_from('<16H',b,c)))%65536)
    b[c+32]=0x88
    struct.pack_into('<HI',b,c+38,4,24)
    return b

class ProbeTests(unittest.TestCase):
    def test_candidate(self):
        self.assertTrue(probe(io.BytesIO(image()))['raw_candidate'])
    def test_optical_only(self):
        b=image(); b[510:512]=b'\0\0'
        self.assertFalse(probe(io.BytesIO(b))['raw_candidate'])
    def test_protective_only(self):
        b=image(); b[450]=0xee
        self.assertFalse(probe(io.BytesIO(b))['raw_candidate'])
    def test_bad_catalog(self):
        b=image(); b[20*2048+28]^=1
        self.assertFalse(probe(io.BytesIO(b))['raw_candidate'])
    def test_outside_partition(self):
        b=image(); struct.pack_into('<I',b,458,999999)
        self.assertFalse(probe(io.BytesIO(b))['raw_candidate'])
    def test_truncated(self):
        self.assertFalse(probe(io.BytesIO(image()[:4096]))['raw_candidate'])
    def test_empty(self):
        self.assertFalse(probe(io.BytesIO())['raw_candidate'])
    def test_not_certified(self):
        self.assertFalse(probe(io.BytesIO(image()))['boot_certified'])

if __name__ == '__main__': unittest.main()

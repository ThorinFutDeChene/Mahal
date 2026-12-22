"""Read-only DEV42.1 probe. Structural evidence, not a boot certificate."""
import os
import stat
import struct
import zlib


def probe(stream):
    """Probe a seekable ISO stream; never open a target device."""
    size = stream.seek(0, os.SEEK_END)
    def read(offset, length):
        if offset < 0 or offset + length > size:
            return b''
        stream.seek(offset)
        return stream.read(length)
    mbr = read(0, 512)
    iso = False
    catalog = None
    for sector in range(16, 80):
        d = read(sector * 2048, 2048)
        if len(d) != 2048 or d[1:6] != b'CD001' or d[6] != 1:
            break
        if d[0] == 1:
            iso = True
        if d[0] == 0 and d[7:39].rstrip(b'\0 ') == b'EL TORITO SPECIFICATION':
            catalog = struct.unpack_from('<I', d, 71)[0]
        if d[0] == 255:
            break
    boot = False
    if catalog is not None and catalog >= 16:
        c = read(catalog * 2048, 2048)
        if (len(c) == 2048 and c[0] == 1 and c[30:32] == b'\x55\xaa'
                and sum(struct.unpack('<16H', c[:32])) % 65536 == 0):
            # Initial entry or section entries; require an in-image boot extent.
            for i in range(32, len(c), 32):
                e = c[i:i+32]
                count, lba = struct.unpack_from('<HI', e, 6)
                if e[0] == 0x88 and count and lba and lba*2048 + count*512 <= size:
                    boot = True
                    break
    partitions = []
    protective = False
    if len(mbr) == 512 and mbr[510:] == b'\x55\xaa':
        for i in range(446, 510, 16):
            flag, typ = mbr[i], mbr[i+4]
            start, count = struct.unpack_from('<II', mbr, i+8)
            if typ == 0xee:
                protective = True
            elif flag in (0, 128) and typ and count and (start+count)*512 <= size:
                partitions.append(typ)
    gpt = False
    if protective:
        h = read(512, 512)
        if len(h) == 512 and h[:8] == b'EFI PART':
            n, crc = struct.unpack_from('<II', h, 12)
            if 92 <= n <= 512 and zlib.crc32(h[:16]+b'\0'*4+h[20:n]) == crc:
                current, backup, first, last = struct.unpack_from('<QQQQ', h, 24)
                table, entries, width, checksum = struct.unpack_from('<QIII', h, 72)
                if (current == 1 and 1 < backup < size//512 and 1 < first <= last < size//512
                        and 0 < entries <= 4096 and 128 <= width <= 1024 and width % 8 == 0):
                    data = read(table*512, entries*width)
                    if len(data) == entries*width and zlib.crc32(data) == checksum:
                        for i in range(0, len(data), width):
                            e = data[i:i+width]
                            a,b = struct.unpack_from('<QQ', e, 32)
                            if e[:16] == bytes.fromhex('28732ac11ff8d211ba4b00a0c93ec93b') and first <= a <= b <= last:
                                gpt = True
    candidate = iso and boot and (bool(partitions) or gpt)
    return dict(iso9660=iso, el_torito_boot=boot, mbr_partition_types=partitions,
                gpt_efi_partition=gpt, raw_candidate=candidate, size_bytes=size,
                boot_certified=False)


def probe_path(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('Image ISO : fichier ordinaire requis')
        return probe(stream)

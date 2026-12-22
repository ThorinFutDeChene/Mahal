"""DEV42.2: isolated image transfer core; not a privileged entry point."""
import hashlib
import mmap
import os
import stat
import time
try:
    from . import raw_integrity
except ImportError:
    import raw_integrity


def transfer(source, target, expected, digest, check, emit, *, chunk=4*1024*1024, sync_window=64*1024*1024, sync_interval=15.0):
    """Use an already authorized exclusive O_DIRECT block descriptor.

    Caller must retain the existing deployment lock and authorization and
    provide cancellation, power and storage checks. No path is opened here.
    """
    capacity, sector = raw_integrity.geometry(target, expected)
    st = os.fstat(source)
    size = st.st_size
    if not stat.S_ISREG(st.st_mode) or size <= 0 or size > capacity or size % sector or chunk <= 0 or chunk % sector:
        raise ValueError('Image ou geometrie incompatible')
    def identity():
        s = os.fstat(source)
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns
    initial = identity()
    def guard():
        check()
        if identity() != initial or raw_integrity.geometry(target, expected) != (capacity, sector):
            raise RuntimeError('Source ou cible modifiee')
    # Validate the exact source before the first write.
    h = hashlib.sha256()
    for offset in range(0, size, chunk):
        guard()
        data = os.pread(source, min(chunk, size-offset), offset)
        if len(data) != min(chunk, size-offset):
            raise OSError('Lecture source incomplete')
        h.update(data)
    if h.hexdigest() != digest:
        raise ValueError('Empreinte source divergente')
    if sync_window <= 0 or not 0 < sync_interval <= 60:
        raise ValueError("Fenetre de synchronisation invalide")
    window = sync_window
    minimum = min(window, max(chunk, 8*1024*1024))
    last_sync = time.monotonic()
    attempted = False
    written = synced = 0
    def sync():
        nonlocal synced, window, last_sync
        started = time.monotonic()
        os.fsync(target)
        last_sync = time.monotonic()
        elapsed = last_sync - started
        if elapsed >= 2.0:
            window = max(minimum, window // 2)
        elif elapsed < 0.5:
            window = min(sync_window, window * 2)
        synced = written
        emit("sync", synced, size)
    try:
        with mmap.mmap(-1, chunk) as buf, memoryview(buf) as view:
            h = hashlib.sha256()
            for offset in range(0, size, chunk):
                guard()
                n = min(chunk, size-offset)
                data = os.pread(source, n, offset)
                if len(data) != n:
                    raise OSError('Lecture source incomplete')
                h.update(data)
                view[:n] = data
                attempted = True
                if os.pwritev(target, [view[:n]], offset) != n:
                    raise OSError('Ecriture incomplete')
                written = offset+n
                emit('write', written, size)
                if written - synced >= window or time.monotonic() - last_sync >= sync_interval:
                    sync()
            if h.hexdigest() != digest:
                raise ValueError('Source divergente pendant copie')
            sync()
            guard()
            h = hashlib.sha256()
            for offset in range(0, size, chunk):
                guard()
                n = min(chunk, size-offset)
                if os.preadv(target, [view[:n]], offset) != n:
                    raise OSError('Relecture incomplete')
                h.update(view[:n])
                emit('verify', offset+n, size)
            guard()
            if h.hexdigest() != digest:
                raise ValueError('Empreinte cible divergente')
    finally:
        if attempted:
            os.fsync(target)
    guard()
    return {'written_bytes': size, 'verified_bytes': size, 'sha256': digest, 'boot_certified': False}

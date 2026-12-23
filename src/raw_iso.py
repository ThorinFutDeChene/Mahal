"""DEV42.2: isolated image transfer core; not a privileged entry point."""
import hashlib
import mmap
import os
import stat
import time
if "raw_integrity" not in globals():
    try:
        from . import raw_integrity
    except ImportError:
        import raw_integrity


def transfer(source, target, expected, digest, check, emit, *, chunk=4*1024*1024, sync_window=64*1024*1024, sync_interval=15.0, before_write=None, stage=None, sync_target=None, observe=None):
    """Use an already authorized exclusive O_DIRECT block descriptor.

    Caller must retain the existing deployment lock and authorization and
    provide cancellation, power and storage checks. No path is opened here.
    An optional one-shot authorization callback runs after source preflight
    and immediately before the first write, never during verification.
    """
    stage = stage or (lambda *args: None)
    sync_target = sync_target or (lambda reason, **details: os.fsync(target))
    def timed(kind, call, *args):
        if observe is None:
            return call(*args)
        start = time.monotonic()
        try:
            return call(*args)
        finally:
            observe(kind, max(0.0,time.monotonic()-start))
    capacity, sector = raw_integrity.geometry(target, expected)
    st = os.fstat(source)
    size = st.st_size
    if not stat.S_ISREG(st.st_mode) or size <= 0 or size > capacity or size % sector or chunk <= 0 or chunk % sector:
        raise ValueError('Image ou geometrie incompatible')
    def identity():
        s = os.fstat(source)
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns
    initial = identity()
    def validate():
        check()
        if identity() != initial or raw_integrity.geometry(target, expected) != (capacity, sector):
            raise RuntimeError('Source ou cible modifiee')
    def guard():
        timed('guard', validate)
    # Validate the exact source before the first write.
    h = hashlib.sha256()
    for offset in range(0, size, chunk):
        guard()
        data = timed("source_read", os.pread, source, min(chunk, size-offset), offset)
        if len(data) != min(chunk, size-offset):
            raise OSError('Lecture source incomplete')
        h.update(data)
        stage("preflight", offset+len(data), size)
    if h.hexdigest() != digest:
        raise ValueError('Empreinte source divergente')
    if sync_window <= 0 or not 0 < sync_interval <= 60:
        raise ValueError("Fenetre de synchronisation invalide")
    window = sync_window
    minimum = min(window, max(chunk, 8*1024*1024))
    last_sync = time.monotonic()
    attempted = False
    written = synced = 0
    def sync(reason, trigger):
        nonlocal synced, window, last_sync
        started = time.monotonic()
        measured = sync_target(reason, trigger=trigger, window_bytes=window, interval_seconds=sync_interval)
        last_sync = time.monotonic()
        elapsed = measured if measured is not None else last_sync - started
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
                data = timed("source_read", os.pread, source, n, offset)
                if len(data) != n:
                    raise OSError('Lecture source incomplete')
                h.update(data)
                view[:n] = data
                if offset == 0 and before_write is not None:
                    before_write()
                    if identity() != initial or raw_integrity.geometry(target, expected) != (capacity, sector):
                        raise RuntimeError('Source ou cible modifiee avant ecriture')
                if offset == 0:
                    stage("copy", 0, size)
                    last_sync = time.monotonic()
                attempted = True
                with view[:n] as block:
                    if timed("target_write", os.pwritev, target, [block], offset) != n:
                        raise OSError('Ecriture incomplete')
                written = offset+n
                emit('write', written, size)
                if written - synced >= window or time.monotonic() - last_sync >= sync_interval:
                    sync("raw_periodic", "bytes" if written-synced >= window else "time")
            if h.hexdigest() != digest:
                raise ValueError('Source divergente pendant copie')
            sync("raw_final", "copy_complete")
            guard()
            stage("verify", 0, size)
            h = hashlib.sha256()
            for offset in range(0, size, chunk):
                guard()
                n = min(chunk, size-offset)
                with view[:n] as block:
                    if timed("target_read", os.preadv, target, [block], offset) != n:
                        raise OSError('Relecture incomplete')
                    h.update(block)
                emit('verify', offset+n, size)
            guard()
            if h.hexdigest() != digest:
                raise ValueError('Empreinte cible divergente')
    finally:
        if attempted:
            sync_target("raw_exit")
    guard()
    return {'written_bytes': size, 'verified_bytes': size, 'sha256': digest, 'boot_certified': False}


class RawReadError(OSError):
    """An actual target read failed (not a source/guard/log failure)."""


def readonly_digest(target, expected, size, check, emit, *, chunk=4*1024*1024):
    """Hash exactly the image prefix of an already pinned RO descriptor."""
    import fcntl
    if fcntl.fcntl(target, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
        raise ValueError('Descripteur cible non ouvert en lecture seule')
    capacity, sector = raw_integrity.geometry(target, expected)
    if type(size) is not int or size <= 0 or size > capacity or size % sector or chunk <= 0 or chunk % sector:
        raise ValueError('Image ou geometrie incompatible')
    def guard():
        check()
        if raw_integrity.geometry(target, expected) != (capacity, sector):
            raise RuntimeError('Geometrie cible modifiee')
    h = hashlib.sha256()
    with mmap.mmap(-1, chunk) as buf, memoryview(buf) as view:
        for offset in range(0, size, chunk):
            guard()
            n = min(chunk, size-offset)
            with view[:n] as block:
                try:
                    count = os.preadv(target, [block], offset)
                except OSError as exc:
                    raise RawReadError(str(exc)) from exc
                if count != n:
                    raise RawReadError('Lecture RAW incomplete a '+str(offset))
                h.update(block)
            emit(offset+n, size)
        guard()
    return h.hexdigest()

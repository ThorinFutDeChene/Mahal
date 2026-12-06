"""Mahal file-based USB benchmarks, GPL-3.0-only.

Only normal files, created exclusively on the selected mounted USB filesystem.
The privileged supervisor in mahal.py holds the common operation lock; this
module runs as the invoking user, never as root. No raw device writes.
"""
import contextlib
import datetime as dt
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import tempfile
import threading
import time
import uuid

MIB = 2 ** 20
CHUNK = 4 * MIB
SIZES = (64, 256, 1024, 2048, 3072)
SMALL_SIZES = (4096, 16384, 65536, 262144)
SMALL_REPEAT = 500
DEFAULT_SIZE = 256
RESERVE = 64 * MIB
SYNC_WINDOW = 64 * MIB
UNSUPPORTED = {errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS}


class Cancelled(RuntimeError):
    pass


def require_user():
    if os.getuid() == 0 or os.geteuid() == 0:
        raise RuntimeError('Le benchmark ne doit jamais écrire en root.')


def test_size(value):
    if not isinstance(value, int) or isinstance(value, bool) or value not in SIZES:
        raise ValueError('Taille de benchmark non autorisée.')
    return value * MIB



def load_f3():
    import importlib.util
    import sys
    name = 'mahal_f3_integrity'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('f3_integrity.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_probe():
    import importlib.util
    import sys
    name='mahal_f3probe_capacity'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('f3probe_capacity.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None);raise
    return sys.modules[name]


def profile(value):
    """Strict allowlist shared by the root supervisor and unprivileged worker."""
    if value == 'raw':
        return 'raw-full', None
    if value == 'probe':
        return 'f3probe', None
    if value in ('raw-read','f3-read','f3-clean'):
        return value, None
    if value in ('f3','f3-keep','f3-cold'):
        return 'f3-free-space', None  # resolved from the verified mounted volume
    if value == 'small':
        return 'small-files', sum(SMALL_SIZES) * SMALL_REPEAT
    if not isinstance(value, str) or value not in tuple(str(n) for n in SIZES):
        raise ValueError('Profil de benchmark non autorisé.')
    return ('prolonged' if value == '3072' else 'sequential'), test_size(int(value))


def latency_stats(samples):
    # Nearest-rank percentiles. Input times are measured in seconds.
    if not samples:
        return None
    import math
    values = sorted(samples)
    def percentile(p):
        return round(values[max(0, math.ceil(p * len(values)) - 1)] * 1000, 3)
    return dict(count=len(values), mean_ms=round(sum(values)*1000/len(values),3),
                p50_ms=percentile(.5), p95_ms=percentile(.95),
                p99_ms=percentile(.99), max_ms=round(values[-1]*1000,3))


def sync_directory(fd):
    try:
        os.fsync(fd)
        return True
    except OSError as exc:
        if exc.errno not in UNSUPPORTED:
            raise
        return False


def read_small_file(dfd, name, original, size, direct):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                 (os.O_DIRECT if direct else 0), dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not same_inode(st, original) or st.st_size != size or st.st_nlink != 1:
            raise RuntimeError('Fichier de benchmark remplacé ou taille modifiée.')
        digest = hashlib.sha256()
        done = 0
        with mmap.mmap(-1, size) as buf:
            while done < size:
                view = memoryview(buf)[:size-done]
                try:
                    n = os.readv(fd, [view])
                    if n <= 0 or n > len(view):
                        raise RuntimeError('Lecture de taille incohérente.')
                    digest.update(view[:n])
                finally:
                    view.release()
                done += n
        if os.fstat(fd).st_size != size:
            raise RuntimeError('Taille modifiée pendant la lecture.')
        if not direct:
            fadvise_drop(fd)
        return digest.hexdigest()
    finally:
        os.close(fd)


def run_small_files(dfd, guard, cancelled, emit, *, repeat=SMALL_REPEAT, force_buffered=False):
    """Only a newly created directory and an explicit inventory of owned files.

    Never recursively delete a directory, even on cancellation. Root path and
    mount are pinned by fd; a changed identity prevents further cleanup.
    Each file is synced before closing. No global cache drop.
    """
    if type(repeat) is not int or not 1 <= repeat <= SMALL_REPEAT:
        raise ValueError('Nombre de fichiers non autorisé.')
    sizes = SMALL_SIZES * repeat
    total = sum(sizes)
    count = len(sizes)
    report = dict(profile='small-files', bytes=total, files=count, sizes_bytes=list(SMALL_SIZES),
                  files_per_size=repeat, files_written=0, files_verified=0,
                  written_bytes=0, verified_bytes=0, status='error', cleanup='not-created',
                  write=None, read=None, integrity=None, error=None,
                  direct_files=0, buffered_files=0, directory_sync=True)
    name = '.mahal-benchmark-' + uuid.uuid4().hex + '.dir'
    owned = []
    tfd = None
    created = False
    ws, rs, ss = [], [], []
    cache_drop = True
    write_start = read_start = None
    def check(force=False):
        if cancelled():
            raise Cancelled('Annulation demandée.')
        guard.check(force=force)
    def verify_directory():
        a = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        b = os.fstat(tfd)
        if not stat.S_ISDIR(a.st_mode) or not same_inode(a,b) or fd_mount(tfd)['id'] != fd_mount(dfd)['id']:
            raise RuntimeError('Dossier temporaire remplacé ou remonté.')
    try:
        check(True)
        v = os.fstatvfs(dfd)
        allocation = max(v.f_frsize, v.f_bsize, 1)
        # Estimate per-file cluster rounding plus conservative directory overhead.
        needed = sum(((n+allocation-1)//allocation)*allocation for n in sizes) + count*allocation
        report['required_estimated_bytes'] = needed + RESERVE
        report['free_before_bytes'] = space_check(dfd, needed)
        if v.f_files and v.f_favail < count+1:
            raise RuntimeError('Nombre d’inodes disponibles insuffisant.')
        os.mkdir(name, 0o700, dir_fd=dfd)
        created = True
        report.update(cleanup='pending', temporary_file=name)
        tfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
        verify_directory()
        write_start = time.monotonic()
        report['directory_sync'] = sync_directory(dfd)
        emit('write', 0, total, None, f'Création de {count} fichiers temporaires')
        for i, size in enumerate(sizes):
            check()
            verify_directory()
            data = os.urandom(size)
            digest = hashlib.sha256(data).hexdigest()
            filename = f'{i:05d}.dat'
            t = time.monotonic()
            fd = os.open(filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=tfd)
            try:
                owned.append((filename, os.fstat(fd), size, digest))
                write_all(fd, data)
                report['written_bytes'] += size
                started = time.monotonic()
                os.fsync(fd)
                ss.append(elapsed(started))
                cache_drop = fadvise_drop(fd) and cache_drop
            finally:
                os.close(fd)
            ws.append(elapsed(t))
            report['files_written'] += 1
            emit('write', report['written_bytes'], total, rate(report['written_bytes'], elapsed(write_start)),
                 f"Fichiers créés et synchronisés : {i+1}/{count}")
        check(True)
        verify_directory()
        emit('sync', total, total, None, 'Synchronisation du dossier temporaire')
        report['directory_sync'] = sync_directory(tfd) and report['directory_sync']
        duration = elapsed(write_start)
        report['write'] = dict(seconds=round(duration,6), mib_s=rate(total,duration),
                               files_s=round(count/duration,2), sync_count=len(ss),
                               sync_seconds=round(sum(ss),6), mode='per-file-fsync')
        report['cache_drop_requested'] = cache_drop
        direct = not force_buffered and hasattr(os,'O_DIRECT')
        read_start = time.monotonic()
        emit('read', 0, total, None, 'Relecture et vérification SHA-256 de chaque fichier')
        for i,(filename, original, size, digest) in enumerate(owned):
            check()
            verify_directory()
            t = time.monotonic()
            try:
                actual = read_small_file(tfd, filename, original, size, direct)
            except OSError as exc:
                if not direct or exc.errno not in UNSUPPORTED:
                    raise
                report['direct_fallback'] = str(exc)
                direct = False
                actual = read_small_file(tfd, filename, original, size, False)
            if actual != digest:
                report['integrity'] = False
                report['mismatch']=dict(expected_sha256=digest,actual_sha256=actual,file_index=i,bytes=size)
                raise RuntimeError('Empreinte SHA-256 différente : '+filename)
            rs.append(elapsed(t))
            report['direct_files' if direct else 'buffered_files'] += 1
            report['files_verified'] += 1
            report['verified_bytes'] += size
            emit('read', report['verified_bytes'], total, rate(report['verified_bytes'], elapsed(read_start)),
                 f"Fichiers vérifiés : {i+1}/{count} ({'O_DIRECT' if direct else 'tamponné'})")
        check(True)
        verify_directory()
        duration = elapsed(read_start)
        report['read'] = dict(seconds=round(duration,6), mib_s=rate(total,duration), files_s=round(count/duration,2),
                              mode='mixed' if report['direct_files'] and report['buffered_files'] else ('direct' if direct else 'buffered'))
        report.update(status='success', integrity=True)
    except Cancelled as exc:
        report.update(status='cancelled', error=str(exc))
    except Exception as exc:
        report.update(status='error', error=str(exc))
    finally:
        report['latencies'] = dict(write_file=latency_stats(ws), fsync_file=latency_stats(ss), read_verify_file=latency_stats(rs))
        if created:
            try:
                if tfd is None:
                    raise RuntimeError('Impossible de confirmer l’identité du dossier créé.')
                guard.check(force=True) # even when cancelled, do not clean a changed mount
                verify_directory()
                for filename, original, _, _ in owned:
                    try:
                        st = os.stat(filename, dir_fd=tfd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or not same_inode(st,original) or st.st_nlink != 1:
                        raise RuntimeError('Fichier remplacé : nettoyage interrompu, aucune suppression de ce fichier.')
                    os.unlink(filename, dir_fd=tfd)
                if os.listdir(tfd):
                    raise RuntimeError('Contenu inattendu : dossier temporaire conservé.')
                report['directory_sync'] = sync_directory(tfd) and report['directory_sync']
                guard.check(force=True)
                verify_directory()
                os.rmdir(name, dir_fd=dfd)
                report['directory_sync'] = sync_directory(dfd) and report['directory_sync']
                report['cleanup'] = 'deleted' if report['directory_sync'] else 'deleted-directory-sync-unavailable'
            except Exception as exc:
                report.update(cleanup='failed', cleanup_error=str(exc))
                if report['status'] == 'success':
                    report.update(status='error',error='Test réussi, nettoyage non confirmé.')
            finally:
                if tfd is not None:
                    os.close(tfd)
    return report


def unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), value)


def mount_records(text):
    for line in text.splitlines():
        left, sep, right = line.partition(' - ')
        a, b = left.split(), right.split()
        if sep and len(a) >= 6 and len(b) >= 3:
            yield dict(id=a[0], major_minor=a[2], root=unescape(a[3]),
                       path=unescape(a[4]), options=a[5], filesystem=b[0],
                       source=unescape(b[1]), super_options=b[2])


def fd_mount(fd):
    info = Path(f'/proc/self/fdinfo/{fd}').read_text()
    match = re.search(r'^mnt_id:\s*(\d+)\s*$', info, re.M)
    if not match:
        raise RuntimeError('Identifiant de montage indisponible.')
    matches = [r for r in mount_records(Path('/proc/self/mountinfo').read_text())
               if r['id'] == match.group(1)]
    if len(matches) != 1:
        raise RuntimeError('Montage du support disparu ou ambigu.')
    return matches[0]


def validate_mount(record, path, major_minor):
    if (record['path'] != path or record['root'] != '/' or
            record['major_minor'] != major_minor):
        raise RuntimeError('Sélectionne la racine d’un volume USB monté (pas un bind mount ou un dossier). '
                           'Les montages FUSE dont le périphérique ne peut pas être vérifié sont refusés.')
    if 'rw' not in record['options'].split(',') or 'ro' in record['super_options'].split(','):
        raise RuntimeError('Le volume est monté en lecture seule.')


def same_inode(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


class MountGuard:
    def __init__(self, path, fd, major_minor, disk):
        self.path, self.fd, self.major_minor = path, fd, major_minor
        self.record = fd_mount(fd)
        validate_mount(self.record, path, major_minor)
        self.st = os.fstat(fd)
        if f'{os.major(self.st.st_dev)}:{os.minor(self.st.st_dev)}' != major_minor:
            raise RuntimeError('Le montage ne correspond pas au périphérique sélectionné.')
        self.sysfs = Path(disk['sysfs'])
        self.diskseq = disk.get('diskseq')
        self.sysstat = self.sysfs.stat()
        self.last = 0.0
        self.check(force=True)

    def check(self, force=False):
        now = time.monotonic()
        if not force and now - self.last < 0.5:
            return
        self.last = now
        if (not same_inode(self.st, os.stat(self.path, follow_symlinks=False)) or
                not same_inode(self.sysstat, self.sysfs.stat())):
            raise RuntimeError('Support ou montage modifié pendant le benchmark.')
        if self.diskseq is not None and (self.sysfs / 'diskseq').read_text().strip() != self.diskseq:
            raise RuntimeError('Identité du disque USB modifiée.')
        record = fd_mount(self.fd)
        validate_mount(record, self.path, self.major_minor)
        if record['id'] != self.record['id']:
            raise RuntimeError('Le volume a été remonté.')


def space_check(fd, total):
    v = os.fstatvfs(fd)
    free = v.f_bavail * v.f_frsize
    if free < total + RESERVE:
        raise RuntimeError(f'Espace libre insuffisant : {free / MIB:.0f} Mio disponibles ; '
                           f'{(total + RESERVE) / MIB:.0f} Mio requis, réserve comprise.')
    return free


def write_all(fd, data):
    view = memoryview(data)
    try:
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError('Écriture incomplète.')
            view = view[count:]
    finally:
        view.release()


def fadvise_drop(fd, offset=0, length=0):
    if not hasattr(os, 'posix_fadvise'):
        return False
    try:
        os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
        return True
    except OSError:
        return False


def elapsed(start):
    return max(time.monotonic() - start, 1e-9)


def rate(total, seconds):
    return round(total / MIB / max(seconds, 1e-9), 2)


def open_same(dfd, name, original, flags):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not same_inode(st, os.fstat(original)):
            raise RuntimeError('Le fichier de test a été remplacé.')
        return fd
    except BaseException:
        os.close(fd)
        raise


def remove_own(dfd, name, original):
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return 'absent'
    if not stat.S_ISREG(st.st_mode) or not same_inode(st, os.fstat(original)):
        raise RuntimeError('Le fichier de test a changé ; aucune suppression automatique.')
    os.unlink(name, dir_fd=dfd)
    # Some filesystems reject directory fsync. File data was separately synced.
    try:
        os.fsync(dfd)
    except OSError:
        return 'deleted-directory-sync-unavailable'
    return 'deleted'


def read_file(dfd, name, original, total, check, emit, direct):
    flags = os.O_RDONLY | (os.O_DIRECT if direct else 0)
    fd = open_same(dfd, name, original, flags)
    count, io_seconds, dropped = 0, 0.0, 0
    digest = hashlib.sha256()
    start = time.monotonic()
    try:
        with mmap.mmap(-1, CHUNK) as buf:
            while count < total:
                check()
                t = time.monotonic()
                n = os.readv(fd, [buf])
                io_seconds += elapsed(t)
                if n <= 0 or count + n > total:
                    raise RuntimeError('Taille de relecture inattendue.')
                view = memoryview(buf)[:n]
                try:
                    digest.update(view)
                finally:
                    view.release()
                count += n
                if not direct and count - dropped >= SYNC_WINDOW:
                    fadvise_drop(fd, dropped, count - dropped)
                    dropped = count
                emit('read', count, total, rate(count, elapsed(start)),
                     'Lecture directe + SHA-256' if direct else 'Lecture tamponnée + SHA-256')
        if os.fstat(fd).st_size != total:
            raise RuntimeError('Taille du fichier de test modifiée.')
    finally:
        os.close(fd)
    seconds = elapsed(start)
    return dict(seconds=round(seconds, 6), mib_s=rate(total, seconds),
                read_syscalls_seconds=round(io_seconds, 6), sha256=digest.hexdigest(),
                mode='direct' if direct else 'buffered')


def run_io(dfd, total, guard, cancelled, emit, *, force_buffered=False, chunk=CHUNK):
    """File-only core; guard and cancellation supplied by the production worker.
    Small files in a temporary directory are used by unit tests, never a disk device.
    """
    report = dict(bytes=total, status='error', cleanup='not-created',
                  write=None, read=None, integrity=None, error=None)
    name = '.mahal-benchmark-' + uuid.uuid4().hex + '.tmp'
    fd = None

    def check(force=False):
        if cancelled():
            raise Cancelled('Annulation demandée.')
        guard.check(force=force)

    try:
        check(True)
        report['free_before_bytes'] = space_check(dfd, total)
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dfd)
        report['temporary_file'] = name
        report['cleanup'] = 'pending'
        digest = hashlib.sha256()
        done = 0
        io_seconds = sync = 0.0
        synced = sync_count = 0
        cache_drop = True
        start = time.monotonic()
        while done < total:
            check()
            data = os.urandom(min(chunk, total - done))
            digest.update(data)
            t = time.monotonic()
            write_all(fd, data)
            io_seconds += elapsed(t)
            done += len(data)
            emit('write', done, total, rate(done, elapsed(start)), 'Écriture de données aléatoires')
            # Limit dirty file cache. Include every sync in the measured workload.
            if done - synced >= SYNC_WINDOW or done == total:
                emit('sync', done, total, None, 'Synchronisation des écritures (fsync)')
                t = time.monotonic()
                os.fsync(fd)
                sync += elapsed(t)
                sync_count += 1
                cache_drop = fadvise_drop(fd, synced, done - synced) and cache_drop
                synced = done
        seconds = elapsed(start)
        report['write'] = dict(seconds=round(seconds, 6), mib_s=rate(total, seconds),
                               write_syscalls_seconds=round(io_seconds, 6), sync_seconds=round(sync, 6),
                               sync_count=sync_count, sync_window_bytes=SYNC_WINDOW,
                               mode='buffered+fsync', sha256=digest.hexdigest())
        check(True)
        report['cache_drop_requested'] = fadvise_drop(fd) and cache_drop
        direct = not force_buffered and hasattr(os, 'O_DIRECT')
        if direct:
            try:
                report['read'] = read_file(dfd, name, fd, total, check, emit, True)
            except OSError as exc:
                if exc.errno not in UNSUPPORTED:
                    raise
                report['direct_fallback'] = str(exc)
                fadvise_drop(fd)
                emit('read', 0, total, None, 'O_DIRECT non pris en charge : relecture tamponnée depuis le début')
        if report['read'] is None:
            report['read'] = read_file(dfd, name, fd, total, check, emit, False)
        check(True)
        report['integrity'] = report['write']['sha256'] == report['read']['sha256']
        if not report['integrity']:
            raise RuntimeError('Empreintes SHA-256 différentes : erreur d’intégrité.')
        report['status'] = 'success'
    except Cancelled as exc:
        report.update(status='cancelled', error=str(exc))
    except Exception as exc:
        report.update(status='error', error=str(exc))
    finally:
        if fd is not None:
            try:
                report['cleanup'] = remove_own(dfd, name, fd)
            except Exception as exc:
                report.update(cleanup='failed', cleanup_error=str(exc))
                if report['status'] == 'success':
                    report.update(status='error', error='Test réussi, nettoyage du fichier non confirmé.')
            finally:
                os.close(fd)
    return report


def apply_battery_stop(report, reading):
    if reading is None:
        return
    report['battery_stop'] = reading
    if report['status'] == 'cancelled':
        report['status'] = 'interrupted'
        reason = ('réserve d’autonomie estimée insuffisante' if reading.get('stop_reason')=='estimated_reserve' else 'charge sous 10 % hors secteur')
        report['error'] = ('Batterie critique : '+reason+'. Les fichiers F3 sont conservés ; utiliser le manifeste si exploitable, sinon relancer sur un volume vide et sauvegardé, sur secteur.' if report.get('profile') == 'f3-free-space' else 'Batterie critique : '+reason+'. Relancer le benchmark sur secteur ; aucune reprise de benchmark.')


result_sink=None


def emit_json(event):
    if result_sink is not None: result_sink(event)
    print(json.dumps(event, ensure_ascii=False), flush=True)


def worker(engine, payload, selection, lock_fd=None):
    require_user()
    kind, total = profile(selection)
    if kind in ('raw-full','f3probe','raw-read','f3-read','f3-clean') or selection=='f3-cold':
        raise RuntimeError('Ce profil exige son propre worker autorisé.')
    # Revalidate the selection AFTER privilege drop, using the existing engine protections.
    user = engine.pwd.getpwuid(os.getuid()).pw_name
    disk, node, path = engine.selected_disk(payload['path'], user)
    if (engine.identity(disk) != payload['disk'] or node['maj:min'] != payload['major_minor'] or
            node.get('uuid') != payload['uuid'] or node.get('partuuid') != payload['partuuid']):
        raise RuntimeError('La clé ou la partition a changé depuis la sélection.')
    if node.get('ro'):
        raise RuntimeError('Partition en lecture seule.')
    if kind == 'f3-free-space':
        load_f3().eligible(engine, disk, node, path)
        if selection == 'f3-keep' and (node.get('fstype') not in ('vfat','exfat') or not node.get('uuid')):
            raise RuntimeError('Conservation pour relecture : volume FAT32/exFAT identifié requis.')
        # Revalidate the actual selected root, not just its advertised size.
        total = 0
    # The descriptor pins the original directory; subsequent I/O cannot follow a new mount.
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    stop = False
    last = -1.0
    power_monitor = engine.BatteryMonitor(on_event=lambda e: emit_json(dict(event='power',power=e)))
    power_stop = None

    def on_signal(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    def cancelled():
        nonlocal stop, power_stop
        if not stop:
            power_stop = power_monitor.poll()
            if power_stop is not None:
                stop = True
                emit_json(dict(event='progress',phase='sync',bytes=0,total=total,mib_s=None,
                               message='Batterie critique : arrêt du test et synchronisation ciblée.'))
        # GUI closes the pipe on crash; EOF is cancellation, too. Never poll a terminal.
        if not stop and not os.isatty(0) and select.select([0], [], [], 0)[0]:
            os.read(0, 128)
            stop = True
        return stop

    def emit(phase, n, total, speed, message):
        nonlocal last
        now = time.monotonic()
        if n == 0 or n == total or phase == 'sync' or now - last >= .25:
            emit_json(dict(event='progress', phase=phase, bytes=n, total=total,
                           mib_s=speed, message=message))
            last = now

    try:
        guard = MountGuard(path, dfd, node['maj:min'], payload['disk'])
        usb = engine.load_diagnostics().usb_details(engine.load_diagnostics().block_sysfs(disk['kname']))
        if kind == 'f3-free-space':
            archive_factory=engine.load_tool_output().user_factory(engine,payload.get('operation_id'),dfd)
            report = load_f3().run(dfd, guard, cancelled, emit, fd_mount=fd_mount, lock_fd=lock_fd, retain=selection=='f3-keep',archive_factory=archive_factory)
        else:
            report = (run_small_files(dfd, guard, cancelled, emit) if kind == "small-files"
                      else run_io(dfd, total, guard, cancelled, emit))
        apply_battery_stop(report, power_stop)
        report.update(power_monitor.audit())
        f3_limits = report.get('limitations') if kind == 'f3-free-space' else None
        report.update(schema=2, profile=kind, mahal_version=engine.VERSION, boot_id=engine.boot_id(),
                      environment=dict(kernel=os.uname().release,machine=engine.history_machine()), timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),
                      disk=payload['disk'], volume=dict(path=path, uuid=node.get('uuid'),
                      partuuid=node.get('partuuid'), capacity_bytes=node.get('size'), filesystem=guard.record['filesystem'],
                      mount_options=guard.record['options'], super_options=guard.record['super_options']),
                      usb=usb, limitations=f3_limits or ['Débit applicatif : génération aléatoire et SHA-256 inclus.',
                      ('Fsync par fichier, latences applicatives ; les caches internes restent actifs.' if kind == 'small-files' else 'Fsync tous les 64 Mio et à la fin ; les caches internes du support restent actifs.'),
                      'O_DIRECT est demandé lorsque possible ; le mode tamponné ne garantit pas une lecture sans cache.',
                      'Un test partiel ne certifie ni la capacité réelle ni la fiabilité de toute la mémoire.'])
        emit_json(dict(event='result', report=report))
        return 0 if report['status'] == 'success' else 1
    finally:
        os.close(dfd)


def save_report(report, base=None):
    if base is None:
        base = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share') / 'mahal' / 'benchmarks'
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.benchmark-', dir=base)
    path = base / (dt.datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex + '.json')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    return path


def summary(report):
    if report.get('profile')=='f3-clean':
        import importlib.util
        spec=importlib.util.spec_from_file_location('mahal_f3_cold_summary',Path(__file__).with_name('f3_cold.py'))
        module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        return module.summary(report)
    if report.get('profile') == 'f3probe':
        return load_probe().summary(report)
    if report.get('profile') == 'raw-full':
        import importlib.util
        spec = importlib.util.spec_from_file_location('mahal_raw_integrity_summary',Path(__file__).with_name('raw_integrity.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.summary(report)
    if report.get('profile') == 'f3-free-space':
        return load_f3().summary(report)
    lines = [f"Résultat : {dict(success='réussi', cancelled='annulé', interrupted='interrompu', error='échec').get(report['status'], report['status'])}",
             f"Taille : {report['bytes']/MIB:g} Mio"]
    if report.get('profile') == 'small-files':
        lines.append(f"Petits fichiers : {report['files_written']}/{report['files']} écrits ; {report['files_verified']}/{report['files']} vérifiés.")
    if report.get('write'):
        w = report['write']
        lines.append(f"Écriture synchronisée : {w['mib_s']:.2f} Mio/s ({w['seconds']:.2f} s, fsync {w['sync_seconds']:.2f} s)")
        if 'files_s' in w:
            lines.append(f"Écriture : {w['files_s']:.2f} fichiers/s")
    if report.get('read'):
        r = report['read']
        mode = {'direct':'O_DIRECT accepté (contournement du cache demandé)', 'mixed':'mixte O_DIRECT/tamponnée (cache non garanti)'}.get(r['mode'],'tamponnée (cache non garanti)')
        lines.append(f"Lecture + SHA-256 : {r['mib_s']:.2f} Mio/s ({r['seconds']:.2f} s, {mode})")
    if report.get('profile') == 'small-files':
        lines.append(f"Relectures : {report['direct_files']} directes, {report['buffered_files']} tamponnées.")
        if report.get('read'):
            lines.append(f"Lecture : {report['read']['files_s']:.2f} fichiers/s")
        for key,label in [('write_file','Création + écriture + fsync'),('fsync_file','Fsync'),('read_verify_file','Lecture + SHA-256')]:
            stats = report.get('latencies',{}).get(key)
            if stats:
                lines.append(f"{label} : médiane {stats['p50_ms']:.3f} ms, P95 {stats['p95_ms']:.3f} ms, P99 {stats['p99_ms']:.3f} ms, max {stats['max_ms']:.3f} ms ({stats['count']} mesures)")
    if report.get('integrity') is not None:
        lines.append('Intégrité SHA-256 : ' + ('identique' if report['integrity'] else 'DIFFÉRENTE'))
    speed = (report.get('usb') or {}).get('speed', {})
    lines.append('Liaison négociée : ' + (speed.get('label') or 'inconnue'))
    if report.get('error'):
        lines.append(report['error'])
    if report['cleanup'] == 'failed':
        lines.append('Nettoyage non confirmé : ' + report.get('temporary_file', '') + ' — ' + report.get('cleanup_error', ''))
    elif report['cleanup'].startswith('deleted'):
        lines.append(('Dossier et fichiers temporaires supprimés.' if report.get('profile') == 'small-files' else 'Fichier temporaire supprimé.') + (' Synchronisation du dossier non prise en charge.' if report['cleanup'] != 'deleted' else ''))
    elif report['cleanup'] == 'absent':
        lines.append('Fichier temporaire déjà absent.')
    lines.append('Mesures applicatives, pas le débit théorique du bus. Test partiel, pas une certification de capacité.')
    return '\n'.join(lines)


def show_dialog(parent, payload, executable, reports, *, raw=False, history_context=None, cleanup=False, power_check=None):
    require_user()
    import gi
    gi.require_version('Gtk', '3.0')
    from gi.repository import Gtk, GLib
    dialog = Gtk.Dialog(title='Mahal — Nettoyage ciblé F3' if cleanup else 'Mahal — Capacité et qualification brute (destructif)' if raw else 'Mahal — Benchmark USB', transient_for=parent, modal=True)
    dialog.set_default_size(790, 560)
    dialog.add_button('Éjecter la clé USB', 1)
    dialog.add_button('Fermer', Gtk.ResponseType.CLOSE)
    area = dialog.get_content_area()
    area.set_spacing(12)
    area.set_border_width(14)
    desc = Gtk.Label(label=f"Volume : {payload['path']}\n{payload['disk'].get('model') or 'USB'} — {payload['disk']['path']}", xalign=0)
    desc.set_line_wrap(True)
    desc.set_selectable(True)
    area.pack_start(desc, False, False, 0)
    warning = Gtk.Label(label='Écriture et relecture de fichiers temporaires. Aucun formatage. Sauvegarder la clé : un support défectueux ou contrefait peut corrompre ses données existantes.', xalign=0)
    if raw:
        warning.set_markup('<span foreground="#b00020" weight="bold">ATTENTION : les données et partitions peuvent être détruites. F3probe estime la capacité par un test rapide ; le contrôle brut écrit et relit tout le disque. Sauvegarde obligatoire ; aucun formatage ni restauration automatique.</span>')
    if cleanup: warning.set_text('Supprime uniquement les fichiers F3 du manifeste sélectionné, après contrôle complet. Aucun formatage. Une interruption peut laisser un nettoyage partiel. Le volume doit être remonté RW manuellement.')
    warning.set_line_wrap(True)
    area.pack_start(warning, False, False, 0)
    power_info = Gtk.Label(label='', xalign=0)
    power_info.set_line_wrap(True); power_info.set_selectable(True)
    area.pack_start(power_info, False, False, 0)
    row = Gtk.Box(spacing=8)
    size = Gtk.ComboBoxText()
    for n in SIZES:
        size.append(str(n), f'{n} Mio' if n < 1024 else (f'{n//1024} Gio — prolongé' if n == 3072 else f'{n//1024} Gio'))
    size.append('small', '2 000 petits fichiers — latences (166 Mio)')
    size.append('f3', 'F3 — espace libre (nettoyage après réussite)')
    size.append('f3-keep', 'F3 — conserver pour relecture (FAT32/exFAT)')
    size.append('f3-cold','F3 à froid — démontage, FSCK, purge, lecture RO et rétention')
    if cleanup:
        size.remove_all(); size.append('f3-clean','Nettoyage ciblé du manifeste F3'); size.set_active_id('f3-clean')
    elif raw:
        size.remove_all()
        size.append('probe','F3probe — contrôle rapide de capacité (DESTRUCTIF)')
        size.append('raw','Contrôle intégral du disque (DESTRUCTIF)')
        size.set_active_id('probe')
    else:
        size.set_active_id(str(DEFAULT_SIZE))
    start = Gtk.Button(label='Supprimer les fichiers F3' if cleanup else 'Lancer le contrôle destructif' if raw else 'Lancer le benchmark')
    cancel = Gtk.Button(label='Annuler le test')
    row.pack_start(Gtk.Label(label='Profil :'), False, False, 0)
    for w in (size, start, cancel):
        row.pack_start(w, False, False, 0)
    area.pack_start(row, False, False, 0)
    bars = {}
    for phase, label in [('write', 'Suppression ciblée' if cleanup else 'Écriture'), ('read', 'Pas de relecture' if cleanup else 'Lecture et vérification')]:
        area.pack_start(Gtk.Label(label=label, xalign=0), False, False, 0)
        bar = Gtk.ProgressBar(show_text=True)
        bar.set_text('0 %')
        area.pack_start(bar, False, False, 0)
        bars[phase] = bar
    info = Gtk.Label(label=('Prêt. Polkit autorise l’ouverture exclusive du disque ; les E/S sont ensuite non privilégiées.' if raw else 'Prêt. Autorisation Polkit nécessaire uniquement pour le verrou système.'), xalign=0)
    info.set_line_wrap(True)
    info.set_selectable(True)
    area.pack_start(info, True, True, 0)
    state = dict(busy=False, proc=None, stop=False)
    lock = threading.Lock()

    def sensitivity():
        start.set_sensitive(not state['busy'])
        size.set_sensitive(not state['busy'] and not cleanup)
        cancel.set_sensitive(state['busy'] and not state['stop'])
        dialog.set_response_sensitive(Gtk.ResponseType.CLOSE, not state['busy'])
        dialog.set_response_sensitive(1, not state['busy'])

    def event(data):
        phase = data['phase']
        if phase == 'probe':
            bars['write'].pulse();bars['write'].set_text('F3probe : progression inconnue')
            bars['read'].set_text('Écriture / lecture combinées')
            info.set_text(data['message']);return False
        if phase == 'sync':
            phase = 'write'
        if phase in bars:
            fraction = min(1.0, data['bytes'] / max(1, data['total']))
            bars[phase].set_fraction(fraction)
            bars[phase].set_text(f'{fraction*100:.0f} %')
        if data.get('phase') == 'read' and data.get('bytes') == 0 and size.get_active_id() in ('f3','f3-keep','f3-cold'):
            bars['read'].pulse()
            bars['read'].set_text('Validation F3 en cours')
        info.set_text(data['message'] + (f" — {data['mib_s']:.1f} Mio/s" if data.get('mib_s') is not None else ''))
        return False

    def send_cancel():
        with lock:
            proc = state['proc']
            if proc and proc.stdin:
                with contextlib.suppress(OSError, ValueError):
                    proc.stdin.write(b'cancel\n')
                    proc.stdin.flush()
                    proc.stdin.close()

    def on_cancel(*_):
        state['stop'] = True
        info.set_text('Annulation demandée ; attente de la fin de l’E/S en cours…')
        sensitivity()
        send_cancel()

    def done(report, error):
        state['busy'] = False
        state['stop'] = False
        if report is None:
            message = ('Contrôle intégral indisponible : ' if raw else 'Benchmark indisponible : ') + (error or 'Aucun résultat ; vérifier le support.')
            if raw:
                info.set_markup('<span foreground="#b00020" weight="bold">' + GLib.markup_escape_text(message) + '</span>')
            else:
                info.set_text(message)
        else:
            message = summary(report) + ('\n' + error if error else '')
            if report.get('profile')=='f3probe':
                bars['write'].set_fraction(0);bars['write'].set_text('Test rapide terminé')
                bars['read'].set_fraction(0);bars['read'].set_text('Couverture exhaustive non mesurée')
            if report.get('profile') in ('f3-free-space','raw-full','f3probe') and report.get('status') != 'success':
                info.set_markup('<span foreground="#b00020" weight="bold">' + GLib.markup_escape_text(message) + '</span>')
            else:
                info.set_text(message)
        sensitivity()
        return False

    def run(*_):
        if state['busy']:
            return
        selection = size.get_active_id()
        kind,total = profile(selection)
        is_f3 = kind == 'f3-free-space'
        if cleanup:
            description='nettoyage ciblé du manifeste F3'
            confirm=Gtk.MessageDialog(transient_for=dialog,modal=True,message_type=Gtk.MessageType.WARNING,buttons=Gtk.ButtonsType.OK_CANCEL,text='Supprimer définitivement les fichiers F3 ?')
            ref=payload['reference']
            confirm.format_secondary_text(payload['path']+' — '+ref['directory']+' — '+str(ref['count'])+' fichiers, '+str(ref['bytes'])+' octets. Saisissez NETTOYER-F3. Cette opération supprime uniquement les fichiers de test validés ; aucune remise en état des données.')
            entry=Gtk.Entry(); confirm.get_content_area().pack_start(entry,False,False,4); entry.show()
            confirm.set_default_response(Gtk.ResponseType.CANCEL); confirm.set_response_sensitive(Gtk.ResponseType.OK,False)
            entry.connect('changed',lambda w:confirm.set_response_sensitive(Gtk.ResponseType.OK,w.get_text()=='NETTOYER-F3'))
            accepted=confirm.run()==Gtk.ResponseType.OK and entry.get_text()=='NETTOYER-F3'; confirm.destroy()
            if not accepted: return
            payload['confirmation']='NETTOYER-F3'
        elif raw:
            is_probe = kind == 'f3probe'
            confirmation = 'F3PROBE' if is_probe else 'EFFACER'
            description = ('contrôle F3probe destructif de ' if is_probe else 'contrôle destructif intégral de ') + str(payload['disk']['size']) + ' octets'
            if is_probe:
                try: load_probe().prerequisites()
                except (OSError,RuntimeError) as exc:
                    info.set_text(str(exc)+' — F3 8/9 et gcc/libc6-dev requis.');return
            confirm = Gtk.MessageDialog(transient_for=dialog, modal=True, message_type=Gtk.MessageType.WARNING,
                                        buttons=Gtk.ButtonsType.OK_CANCEL, text='F3PROBE DESTRUCTIF ?' if is_probe else 'EFFACER TOUT LE DISQUE USB ?')
            confirm.format_secondary_text(f"{payload['disk'].get('model') or 'USB'} — {payload['disk']['path']} — {payload['disk']['size']/2**30:.2f} Gio\nSérie : {payload['disk'].get('serial') or 'inconnue'}\nPartitions et fichiers peuvent être détruits. Saisissez {confirmation} pour confirmer." + ('\nEstimation rapide, durée variable (parfois plus de 15 minutes). Aucune garantie de fiabilité ni préparation automatique d’un volume.' if is_probe else ''))
            entry = Gtk.Entry()
            confirm.get_content_area().pack_start(entry,False,False,4)
            entry.show()
            confirm.set_default_response(Gtk.ResponseType.CANCEL)
            confirm.set_response_sensitive(Gtk.ResponseType.OK,False)
            entry.connect('changed',lambda w:confirm.set_response_sensitive(Gtk.ResponseType.OK,w.get_text()==confirmation))
            accepted = confirm.run()==Gtk.ResponseType.OK and entry.get_text()==confirmation
            confirm.destroy()
            if not accepted:
                return
            payload['confirmation']=confirmation
        else:
            description = ('Remplissage et vérification de tout l’espace libre (F3)' if is_f3 else f'{total/MIB:.2f} Mio' + (' répartis en 2 000 fichiers synchronisés individuellement' if kind == 'small-files' else ' dans un fichier'))
            confirm = Gtk.MessageDialog(transient_for=dialog, modal=True, message_type=Gtk.MessageType.WARNING,
                                        buttons=Gtk.ButtonsType.OK_CANCEL, text='Confirmer le test F3 ?' if is_f3 else 'Confirmer le test d’écriture ?')
            confirm.format_secondary_text((f'F3 remplira l’espace libre de {payload["path"]}. Le test exige un volume vide, unique et sauvegardé. Une clé contrefaite peut corrompre tout son contenu. Le test peut durer plusieurs heures ; brancher le PC au secteur. Les fichiers F3 seront conservés en cas d’échec ou d’arrêt.' + (' Les fichiers seront aussi conservés après réussite : le volume restera rempli pour les prochaines passes RO.' if selection=='f3-keep' else ' Démontage normal, FSCK sans réparation, purge ciblée et remontage RO automatiques ; fichiers conservés. UDisks peut refuser la transition : aucune lecture ne sera déclarée réussie. Volume FAT/exFAT déjà formaté, vide et sauvegardé requis.' if selection=='f3-cold' else '') if is_f3 else f'{description} seront écrits puis relus sur {payload["path"]}. Utiliser uniquement un support sauvegardé.'))
            confirm.set_default_response(Gtk.ResponseType.CANCEL)
            accepted = confirm.run() == Gtk.ResponseType.OK
            confirm.destroy()
            if not accepted:
                return
        if power_check is not None and not power_check(dialog):
            return
        power_info.set_text('')
        if selection=='f3-cold':
            payload.update(confirmation='F3FROID',boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        try:
            operation = reports.Operation({'small-files':'benchmark-petits-fichiers','prolonged':'benchmark-prolonge','sequential':'benchmark-sequentiel','f3-free-space':'integrite-f3','raw-full':'integrite-bloc','f3probe':'capacite-f3probe','f3-clean':'nettoyage-f3'}[kind], payload['disk'].get('model') or 'USB')
            if is_f3: payload['operation_id']=operation.ident
            progress_detail = dict(history_context or {})
            progress_detail.update(profile=kind, disk=dict(payload['disk']), status='running', verdict='inconclusive')
            if selection=='f3-cold': progress_detail['protocol']='f3-cold-v1'
            if cleanup: progress_detail.update(reference=payload['reference'],origin_report=payload['reference']['origin'])
            operation.event(f'Test de {description} demandé ; autorisation et contrôle du volume.',detail=progress_detail)
        except Exception as exc:
            info.set_text('Rapport non initialisé : ' + str(exc))
            return
        state.update(busy=True, proc=None, stop=False)
        for bar in bars.values():
            bar.set_fraction(0)
            bar.set_text('0 %')
        info.set_text('Autorisation Polkit et contrôle du volume…')
        sensitivity()

        def thread():
            report, error = None, None
            tail = []
            last_record = 0.0
            last_phase = None
            journal_error = None
            try:
                args = ['/usr/bin/pkexec', '/usr/bin/python3', '-I', '-B', executable,
                        '--benchmark', json.dumps(payload, ensure_ascii=False), selection]
                with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT) as proc:
                    with lock:
                        state['proc'] = proc
                    if state['stop']:
                        send_cancel()
                    for raw_line in proc.stdout:
                        text = raw_line.decode('utf-8', errors='replace').strip()
                        try:
                            data = json.loads(text)
                            if data.get('event') == 'progress':
                                GLib.idle_add(event, data)
                                now = time.monotonic()
                                if data.get('phase') != last_phase or now - last_record >= 3:
                                    try:
                                        if kind == 'raw-full':
                                            if data['phase'] in ('write','sync'):
                                                progress_detail['written_bytes']=data['bytes']
                                            elif data['phase']=='read':
                                                progress_detail['verified_bytes']=data['bytes']
                                        progress_detail['progress']=data
                                        operation.event(data['message'], detail=progress_detail)
                                    except Exception as exc:
                                        journal_error = str(exc)
                                    last_record = now
                                    last_phase = data.get('phase')
                            elif data.get('event') == 'power':
                                power_event = data['power']
                                GLib.idle_add(power_info.set_text, str(power_event['message']))
                                progress_detail['power_events'] = (progress_detail.get('power_events',[]) + [power_event])[-64:]
                                progress_detail['power_last'] = power_event['reading']
                                progress_detail['power_event_count'] = progress_detail.get('power_event_count',0)+1
                                try: operation.event(power_event['message'], detail=progress_detail)
                                except Exception as exc: journal_error = str(exc)
                            elif data.get('event') == 'checkpoint' and selection=='f3-cold':
                                progress_detail.update(data['report'])
                                try: operation.event('Écriture F3 synchronisée ; manifeste enregistré, lecture RO en attente.',detail=progress_detail)
                                except Exception as exc: journal_error=str(exc)
                            elif data.get('event') == 'result':
                                report = data['report']
                        except (ValueError, AttributeError, KeyError, TypeError):
                            tail.append(text)
                            tail = tail[-10:]
                    proc.wait()
                if report is not None:
                    if (proc.returncode==0)!=(report.get('status')=='success'):
                        report.update(status='error',integrity=None,verdict='inconclusive',error='Code de retour et résultat du worker contradictoires.')
                    try:
                        path = operation.event(summary(report), report['status'], report)
                        error = 'Rapport : ' + str(path)
                        if journal_error:
                            error += '\nJournal partiel : ' + journal_error
                    except Exception as exc:
                        error = 'Rapport non enregistré : ' + str(exc)
                else:
                    error = '\n'.join(tail) or 'Service interrompu avant résultat.'
                    terminal='cancelled' if state['stop'] else ('error' if proc.returncode else 'interrupted')
                    if selection=='f3-cold':
                        progress_detail.update(status=terminal,integrity=None,verdict='inconclusive',error=error)
                        operation.event(error,terminal,progress_detail)
                    else: operation.event(error,terminal)
            except Exception as exc:
                error = str(exc)
                try:
                    operation.event(error, 'error')
                except Exception as save_error:
                    error += '\nRapport non enregistré : ' + str(save_error)
            finally:
                with lock:
                    state['proc'] = None
                GLib.idle_add(done, report, error)
        threading.Thread(target=thread, daemon=True).start()

    start.connect('clicked', run)
    cancel.connect('clicked', on_cancel)
    dialog.connect('delete-event', lambda *_: state['busy'])
    sensitivity()
    dialog.show_all()
    while True:
        response = dialog.run()
        if not state['busy']:
            break
    dialog.destroy()
    return response == 1


def self_test():
    import unittest
    from unittest.mock import Mock, patch
    import sys
    module = sys.modules[__name__]

    class Tests(unittest.TestCase):
        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            self.addCleanup(self.tmp.cleanup)
            self.path = Path(self.tmp.name)
            self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, self.fd)
            self.guard = Mock()
            self.events = []

        def run_small(self, cancelled=lambda: False, **kwargs):
            return run_io(self.fd, 8192, self.guard, cancelled, lambda *e: self.events.append(e),
                          chunk=4096, **kwargs)

        def test_battery_benchmark_stop_records_reason_preserves_cleanup(self):
            report=self.run_small(cancelled=lambda:True,force_buffered=True)
            self.assertEqual(report['status'],'cancelled')
            reading={'source':'battery','percent':9}
            apply_battery_stop(report,reading)
            self.assertEqual(report['status'],'interrupted')
            self.assertEqual(report['battery_stop'],reading)
            self.assertEqual(report['cleanup'],'not-created')
            self.assertEqual(list(self.path.iterdir()),[])

        def test_battery_benchmark_stop_during_writes(self):
            # After the first completed write, stop and remove only the test file.
            report=self.run_small(cancelled=lambda:bool(self.events),force_buffered=True)
            self.assertEqual(report['status'],'cancelled')
            apply_battery_stop(report,{'source':'battery','percent':9})
            self.assertEqual(report['status'],'interrupted')
            self.assertIn(report['cleanup'],('deleted','deleted-directory-sync-unavailable'))
            self.assertEqual(list(self.path.iterdir()),[])

        def test_sizes(self):
            self.assertEqual(test_size(256), 256*MIB)
            for v in (0, 4096, '256', True):
                with self.assertRaises(ValueError):
                    test_size(v)

        def test_mountinfo_escaped(self):
            r = list(mount_records(r'44 22 8:17 / /media/u/USB\040KEY rw,nosuid - vfat /dev/sdb1 rw'))[0]
            self.assertEqual(r['path'], '/media/u/USB KEY')
            validate_mount(r, '/media/u/USB KEY', '8:17')
            for field, value in [('major_minor', '8:1'), ('root', '/sub'), ('path', '/other'), ('options', 'ro')]:
                with self.assertRaises(RuntimeError):
                    validate_mount(dict(r, **{field:value}), r['path'], '8:17')

        def test_success_and_cleanup(self):
            report = self.run_small(force_buffered=True)
            self.assertEqual(report['status'], 'success', report)
            self.assertTrue(report['integrity'])
            self.assertEqual(report['read']['mode'], 'buffered')
            self.assertIn('sync_seconds', report['write'])
            self.assertEqual(list(self.path.iterdir()), [])

        def test_direct_or_fallback(self):
            report = self.run_small()
            self.assertEqual(report['status'], 'success', report)
            self.assertIn(report['read']['mode'], ('direct','buffered'))
            self.assertTrue(report['integrity'])

        def test_direct_unsupported(self):
            real = read_file
            def fake(*args):
                if args[-1]:
                    raise OSError(errno.EINVAL, 'unsupported')
                return real(*args)
            with patch.object(module, 'read_file', side_effect=fake):
                report = self.run_small()
            self.assertEqual(report['status'], 'success', report)
            self.assertEqual(report['read']['mode'], 'buffered')
            self.assertIn('direct_fallback', report)

        def test_direct_io_error_no_fallback(self):
            with patch.object(module, 'read_file', side_effect=OSError(errno.EIO, 'device error')) as reader:
                report = self.run_small()
            self.assertEqual(report['status'], 'error')
            reader.assert_called_once()
            self.assertEqual(list(self.path.iterdir()), [])

        def test_low_space_before_create(self):
            with patch.object(os, 'fstatvfs', return_value=Mock(f_bavail=1, f_frsize=1)):
                report = self.run_small(force_buffered=True)
            self.assertEqual(report['cleanup'], 'not-created')
            self.assertIn('Espace libre', report['error'])
            self.assertEqual(list(self.path.iterdir()), [])

        def test_cancel_before_create(self):
            report = self.run_small(cancelled=lambda: True, force_buffered=True)
            self.assertEqual(report['status'], 'cancelled')
            self.assertEqual(report['cleanup'], 'not-created')

        def test_cancel_during_write(self):
            report = self.run_small(cancelled=lambda: len(self.events)>0, force_buffered=True)
            self.assertEqual(report['status'], 'cancelled')
            self.assertEqual(list(self.path.iterdir()), [])

        def test_changed_mount(self):
            self.guard.check.side_effect = [None, RuntimeError('mount changed')]
            report = self.run_small(force_buffered=True)
            self.assertEqual(report['status'], 'error')
            self.assertEqual(list(self.path.iterdir()), [])

        def test_integrity_failure(self):
            fake = dict(seconds=1, mib_s=1, mode='buffered', sha256='0'*64)
            with patch.object(module, 'read_file', return_value=fake):
                report = self.run_small(force_buffered=True)
            self.assertFalse(report['integrity'])
            self.assertEqual(report['status'], 'error')
            self.assertEqual(list(self.path.iterdir()), [])

        def test_sync_failure(self):
            with patch.object(os, 'fsync', side_effect=OSError(errno.EIO, 'sync failed')):
                report = self.run_small(force_buffered=True)
            self.assertEqual(report['status'], 'error')
            self.assertIsNone(report['read'])
            self.assertEqual(list(self.path.iterdir()), [])

        def test_never_overwrite_existing(self):
            ident = '0'*32
            target = self.path / ('.mahal-benchmark-' + ident + '.tmp')
            target.write_bytes(b'keep')
            with patch.object(uuid, 'uuid4', return_value=Mock(hex=ident)):
                report = self.run_small(force_buffered=True)
            self.assertEqual(report['cleanup'], 'not-created')
            self.assertEqual(target.read_bytes(), b'keep')

        def test_never_delete_replaced_file(self):
            p = self.path/'test'
            p.write_bytes(b'original')
            fd = os.open(p, os.O_RDONLY)
            try:
                p.rename(self.path/'saved')
                p.write_bytes(b'replacement')
                with self.assertRaises(RuntimeError):
                    remove_own(self.fd, p.name, fd)
                with self.assertRaises(RuntimeError):
                    open_same(self.fd, p.name, fd, os.O_RDONLY)
                self.assertEqual(p.read_bytes(), b'replacement')
            finally:
                os.close(fd)

        def test_report_private(self):
            report = self.run_small(force_buffered=True)
            path = save_report(report, self.path/'history')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertTrue(json.loads(path.read_text())['integrity'])

        def test_refuse_root(self):
            with patch.object(os, 'getuid', return_value=0):
                with self.assertRaises(RuntimeError):
                    require_user()

        def test_periodic_sync_bounds_dirty_cache(self):
            with patch.object(module, 'SYNC_WINDOW', 4096):
                report = self.run_small(force_buffered=True)
            self.assertEqual(report['status'], 'success', report)
            self.assertEqual(report['write']['sync_count'], 2)
            self.assertEqual(report['write']['sync_window_bytes'], 4096)
            self.assertEqual(sum(event[0] == 'sync' for event in self.events), 2)

        def test_buffered_rate_and_cleanup_status(self):
            report = self.run_small(force_buffered=True)
            text = summary(report)
            self.assertIn('cache non garanti', text)
            self.assertIn('Fichier temporaire supprimé', text)

        def small_files(self, cancelled=lambda: False, **kwargs):
            kwargs.setdefault('force_buffered', True)
            return run_small_files(self.fd,self.guard,cancelled,lambda *e: self.events.append(e),repeat=1,**kwargs)

        def test_profiles_allowlist(self):
            self.assertEqual(profile('f3'),('f3-free-space',None))
            self.assertEqual(profile('f3-keep'),('f3-free-space',None))
            self.assertEqual(profile('f3-cold'),('f3-free-space',None))
            self.assertEqual(profile('f3-clean'),('f3-clean',None))
            self.assertEqual(profile('raw-read'),('raw-read',None))
            self.assertEqual(profile('f3-read'),('f3-read',None))
            self.assertEqual(profile('small'),('small-files',174080000))
            self.assertEqual(profile('3072'),('prolonged',3*2**30))
            self.assertEqual(profile('256'),('sequential',256*MIB))
            for bad in (None,64,True,'0','4096','+64',' 64','../../small','small-files'):
                with self.assertRaises(ValueError): profile(bad)

        def test_small_files_integrity_and_cleanup(self):
            report=self.small_files()
            self.assertEqual(report['status'],'success',report)
            self.assertTrue(report['integrity'])
            self.assertEqual(report['files_written'],4)
            self.assertEqual(report['files_verified'],4)
            self.assertEqual(report['write']['sync_count'],4)
            self.assertEqual(report['buffered_files'],4)
            self.assertEqual(report['verified_bytes'],sum(SMALL_SIZES))
            self.assertEqual(report['latencies']['write_file']['count'],4)
            self.assertEqual(report['latencies']['read_verify_file']['count'],4)
            self.assertEqual(list(self.path.iterdir()),[])
            self.assertIn('P95',summary(report))

        def test_small_files_direct_or_fallback(self):
            r=self.small_files(force_buffered=False)
            self.assertEqual(r['status'],'success',r)
            self.assertEqual(r['direct_files']+r['buffered_files'],4)
            self.assertTrue(r['integrity'])

        def test_small_files_direct_unsupported(self):
            real=read_small_file
            def fake(dfd,name,original,size,direct):
                if direct: raise OSError(errno.EINVAL,'unsupported')
                return real(dfd,name,original,size,direct)
            with patch.object(module,'read_small_file',side_effect=fake):
                r=self.small_files(force_buffered=False)
            self.assertEqual(r['status'],'success',r)
            self.assertEqual(r['buffered_files'],4)
            if hasattr(os,'O_DIRECT'): self.assertIn('direct_fallback',r)

        def test_small_files_io_error_no_fallback(self):
            with patch.object(module,'read_small_file',side_effect=OSError(errno.EIO,'read error')) as reader:
                r=self.small_files(force_buffered=False)
            self.assertEqual(r['status'],'error')
            self.assertEqual(reader.call_count,1)
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_cancelled_before_create(self):
            r=self.small_files(cancelled=lambda: True)
            self.assertEqual(r['status'],'cancelled')
            self.assertEqual(r['cleanup'],'not-created')
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_cancelled_after_first_write(self):
            r=self.small_files(cancelled=lambda: any(e[0]=='write' and e[1]>0 for e in self.events))
            self.assertEqual(r['status'],'cancelled',r)
            self.assertEqual(r['files_written'],1)
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_cancelled_after_first_read(self):
            r=self.small_files(cancelled=lambda: any(e[0]=='read' and e[1]>0 for e in self.events))
            self.assertEqual(r['status'],'cancelled',r)
            self.assertEqual(r['files_verified'],1)
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_low_space(self):
            with patch.object(module,'space_check',side_effect=RuntimeError('insufficient')):
                r=self.small_files()
            self.assertEqual(r['status'],'error')
            self.assertEqual(r['cleanup'],'not-created')
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_sync_failure(self):
            real=os.fsync
            def fake(fd):
                if stat.S_ISREG(os.fstat(fd).st_mode): raise OSError(errno.EIO,'sync error')
                return real(fd)
            with patch.object(os,'fsync',side_effect=fake): r=self.small_files()
            self.assertEqual(r['status'],'error')
            self.assertEqual(r['files_written'],0)
            self.assertIsNone(r['read'])
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_directory_sync_unsupported(self):
            real=os.fsync
            def fake(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode): raise OSError(errno.EINVAL,'unsupported')
                return real(fd)
            with patch.object(os,'fsync',side_effect=fake): r=self.small_files()
            self.assertEqual(r['status'],'success',r)
            self.assertFalse(r['directory_sync'])
            self.assertEqual(r['cleanup'],'deleted-directory-sync-unavailable')

        def test_small_files_integrity_failure(self):
            with patch.object(module,'read_small_file',return_value='0'*64): r=self.small_files()
            self.assertEqual(r['status'],'error')
            self.assertFalse(r['integrity'])
            self.assertEqual(list(self.path.iterdir()),[])

        def test_small_files_collision_preserves_directory(self):
            ident='0'*32
            target=self.path/('.mahal-benchmark-'+ident+'.dir'); target.mkdir()
            (target/'keep').write_bytes(b'keep')
            with patch.object(uuid,'uuid4',return_value=Mock(hex=ident)): r=self.small_files()
            self.assertEqual(r['cleanup'],'not-created')
            self.assertEqual((target/'keep').read_bytes(),b'keep')

        def test_small_files_replacement_not_deleted(self):
            def replace(*e):
                if e[0]=='write' and e[1]==SMALL_SIZES[0]:
                    target=next(self.path.iterdir())/'00000.dat'
                    target.rename(target.with_name('original'))
                    target.write_bytes(b'new')
            r=run_small_files(self.fd,self.guard,lambda:False,replace,repeat=1,force_buffered=True)
            self.assertEqual(r['status'],'error',r)
            self.assertEqual(r['cleanup'],'failed')
            self.assertEqual((next(self.path.iterdir())/'00000.dat').read_bytes(),b'new')

        def test_small_files_extra_file_not_deleted(self):
            def add(*e):
                if e[0]=='write' and e[1]==0: (next(self.path.iterdir())/'keep').write_bytes(b'keep')
            r=run_small_files(self.fd,self.guard,lambda:False,add,repeat=1,force_buffered=True)
            self.assertEqual(r['status'],'error')
            self.assertEqual(r['cleanup'],'failed')
            self.assertEqual((next(self.path.iterdir())/'keep').read_bytes(),b'keep')

        def test_small_files_guard_failure_preserves_created_files(self):
            def check(force=False):
                if any(e[0]=='write' and e[1]>0 for e in self.events): raise RuntimeError('changed')
            self.guard.check.side_effect=check
            r=self.small_files()
            self.assertEqual(r['status'],'error')
            self.assertEqual(r['cleanup'],'failed')
            self.assertTrue((next(self.path.iterdir())/'00000.dat').exists())

        def test_latency_percentiles(self):
            self.assertIsNone(latency_stats([]))
            r=latency_stats([.001,.002,.003,.004,.100])
            self.assertEqual(r['count'],5)
            self.assertEqual(r['p50_ms'],3)
            self.assertEqual(r['p95_ms'],100)
            self.assertEqual(r['p99_ms'],100)
            self.assertEqual(r['max_ms'],100)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1

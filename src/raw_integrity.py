"""Mahal whole-device integrity test (GPL-3.0-only).

Destructive, exhaustive, exclusive block-descriptor test. No f3probe, no
reopening, no reset, no automatic repair. Only a fixed privileged supervisor
may open the disk; the actual I/O worker runs without elevated privileges.
"""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import mmap
import os
import re
import select
import signal
import stat
import struct
import time

MIB = 2**20
CHUNK = 4*MIB
SYNC_WINDOW = 64*MIB
# Linux UAPI (64-bit result for the two _IOR ioctls). Refuse unsupported ABIs.
BLKGETSIZE64 = 0x80081272
BLKGETDISKSEQ = 0x80081280
BLKSSZGET = 0x1268
BLKROGET = 0x125e


class Stop(RuntimeError):
    pass


def ioctl_number(fd, request, fmt):
    buf = bytearray(struct.calcsize(fmt))
    fcntl.ioctl(fd, request, buf, True)
    return struct.unpack(fmt, buf)[0]


def geometry(fd, expected):
    st = os.fstat(fd)
    if not stat.S_ISBLK(st.st_mode) or f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}' != expected['major_minor']:
        raise RuntimeError('Le descripteur ne correspond pas au disque USB sélectionné.')
    if ioctl_number(fd, BLKGETDISKSEQ, '=Q') != int(expected['diskseq']):
        raise RuntimeError('Instance du disque modifiée (BLKGETDISKSEQ).')
    size = ioctl_number(fd, BLKGETSIZE64, '=Q')
    sector = ioctl_number(fd, BLKSSZGET, '=I')
    if (size != expected['size'] or size <= 0 or sector not in (512,4096) or
            size % sector or ioctl_number(fd, BLKROGET, '=I')):
        raise RuntimeError('Géométrie ou état lecture seule du disque non compatible.')
    return size, sector


def check_target(engine, expected, user):
    if not isinstance(expected,dict) or not re.fullmatch(r'/dev/sd[a-z]+',str(expected.get('path',''))) or not str(expected.get('diskseq') or '').isdigit():
        raise RuntimeError('Disque USB entier et identité noyau obligatoire.')
    disk = engine.destructive_boundary(expected,user)
    engine.usb_single_storage(disk)
    return disk


def open_target(engine, expected, user):
    if struct.calcsize('P') != 8 or not hasattr(os,'O_DIRECT'):
        raise RuntimeError('Test bloc : Linux 64 bits avec O_DIRECT requis.')
    check_target(engine, expected, user)
    fd = os.open(expected['path'], os.O_RDWR | os.O_EXCL | os.O_DIRECT | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        geometry(fd, expected)
        check_target(engine, expected, user)
        geometry(fd, expected)
        return fd
    except BaseException:
        os.close(fd)
        raise


def pattern(seed, offset, size):
    # Offset-specific nonrepeating data detects aliasing/wraparound. Only a
    # constant amount of RAM is needed, even for multi-terabyte devices.
    return hashlib.shake_256(seed + offset.to_bytes(8,'little')).digest(size)


def run(fd, total, sector, check, emit, *, chunk=CHUNK, sync_window=SYNC_WINDOW):
    """Test every advertised byte. check() validates power, cancel, identity.

    This function is tested on regular temporary files; the public entry point
    accepts ONLY an exclusive, verified block descriptor opened by supervisor.
    """
    if total <= 0 or sector <= 0 or total % sector or chunk <= 0 or chunk % sector or sync_window <= 0:
        raise ValueError('Géométrie de test invalide.')
    report = dict(profile='raw-full', status='error', verdict='inconclusive', integrity=None,
                  bytes=total, written_bytes=0, verified_bytes=0, ok_bytes=0, lost_bytes=0,
                  mismatched_sectors=0, first_mismatch_offset=None, cleanup='no-files',
                  sector_bytes=sector, method='Écriture et relecture intégrales O_DIRECT, données SHAKE-256 par offset, fsync',
                  error=None, sync_ok=None, limitations=[
                      'Test destructif : partitions et contenu peuvent être effacés ; aucune restauration ni f3fix.',
                      'Les compteurs conformes ne constituent pas une estimation de capacité utilisable contiguë.',
                      'Aucun cycle de déconnexion/reconnexion : les caches internes et la rétention à long terme ne sont pas certifiés.'])
    seed = os.urandom(32)
    # Keep the public test pattern parameters for a future read-only check after
    # reconnection. These are not trusted as privileged disk instructions.
    report.update(pattern_version='shake256-offset-v1',pattern_seed=seed.hex(),pattern_chunk_bytes=chunk)
    started=time.monotonic()
    attempted_write=False
    def sync():
        report['sync_ok']=False
        os.fsync(fd)
        report['sync_ok']=True
    try:
        with mmap.mmap(-1,chunk) as buf, memoryview(buf) as view:
            last_sync=0
            write_start=time.monotonic()
            for offset in range(0,total,chunk):
                check()
                n=min(chunk,total-offset)
                view[:n]=pattern(seed,offset,n)
                attempted_write=True
                got=os.pwritev(fd,[view[:n]],offset)
                report['written_bytes']+=max(0,got)
                if got!=n:
                    raise OSError('Écriture bloc incomplète à l’octet '+str(offset))
                emit('write',offset+n,total,(offset+n)/MIB/max(.001,time.monotonic()-write_start),'Écriture destructive du disque entier')
                if offset+n-last_sync>=sync_window or offset+n==total:
                    emit('sync',offset+n,total,None,'Synchronisation du disque (fsync)')
                    sync()
                    last_sync=offset+n
            report['write_seconds']=time.monotonic()-write_start
            check()
            read_start=time.monotonic()
            for offset in range(0,total,chunk):
                check()
                n=min(chunk,total-offset)
                got=os.preadv(fd,[view[:n]],offset)
                if got!=n:
                    raise OSError('Lecture bloc incomplète à l’octet '+str(offset))
                expected=pattern(seed,offset,n)
                bad=0
                if view[:n]!=expected:
                    for pos in range(0,n,sector):
                        if view[pos:pos+sector]!=expected[pos:pos+sector]:
                            if report['first_mismatch_offset'] is None:
                                report['first_mismatch_offset']=offset+pos
                            bad+=1
                report['mismatched_sectors']+=bad
                report['lost_bytes']+=bad*sector
                report['ok_bytes']+=n-bad*sector
                report['verified_bytes']+=n
                emit('read',offset+n,total,(offset+n)/MIB/max(.001,time.monotonic()-read_start),'Relecture directe et contrôle des données')
            report['read_seconds']=time.monotonic()-read_start
            check()
            report['integrity']=report['lost_bytes']==0
            report['verdict']='no_anomaly' if report['integrity'] else 'corruption_detected'
            report['status']='success' if report['integrity'] else 'error'
            if not report['integrity']:
                report['error']='Données divergentes : support potentiellement contrefait ou défectueux.'
    except Stop as exc:
        report.update(status='cancelled',verdict='interrupted',integrity=None,error=str(exc))
    except Exception as exc:
        report.update(status='error',verdict='inconclusive',integrity=None,error=str(exc))
    finally:
        if attempted_write:
            try:
                sync()
            except OSError as exc:
                report.update(status='error',verdict='inconclusive',integrity=None,sync_ok=False,
                              error=(report['error'] or '')+' Synchronisation finale échouée : '+str(exc))
        report['elapsed_seconds']=time.monotonic()-started
        report['destructive_write_attempted']=attempted_write
    return report


result_sink=None


def emit_json(event):
    if result_sink is not None: result_sink(event)
    print(json.dumps(event,ensure_ascii=False),flush=True)


def worker(engine, expected, fd):
    if os.getuid()==0 or os.geteuid()==0:
        raise RuntimeError('Le worker bloc doit fonctionner sans droits root.')
    if not fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_DIRECT:
        raise RuntimeError('Descripteur O_DIRECT obligatoire.')
    total,sector=geometry(fd,expected)
    user=engine.pwd.getpwuid(os.getuid()).pw_name
    disk=check_target(engine,expected,user)
    usb=engine.load_diagnostics().usb_details(engine.load_diagnostics().block_sysfs(disk['kname']))
    monitor=engine.BatteryMonitor(on_event=lambda e: emit_json(dict(event='power',power=e)))
    stopped=False
    power_stop=None
    last_check=0.0
    last_emit=-1.0
    last_phase=None
    def stop(*_):
        nonlocal stopped
        stopped=True
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)
    def check():
        nonlocal stopped,power_stop,last_check
        power_stop=monitor.poll()
        if power_stop is not None:
            raise Stop('Batterie critique : arrêt du test bloc ; relancer intégralement sur secteur.')
        if not stopped and not os.isatty(0) and select.select([0],[],[],0)[0]:
            os.read(0,128)
            stopped=True
        if stopped:
            raise Stop('Annulation demandée ; le contenu du disque peut être détruit.')
        # The FD pins the original disk; no path is ever reopened for I/O.
        # Periodically check the kernel instance and visible use as well.
        now=time.monotonic()
        if now-last_check>=1:
            geometry(fd,expected)
            check_target(engine,expected,user)
            last_check=now
    def emit(phase,n,total,speed,message):
        nonlocal last_emit,last_phase
        now=time.monotonic()
        if phase!=last_phase or n==total or now-last_emit>=.5:
            emit_json(dict(event='progress',phase=phase,bytes=n,total=total,mib_s=speed,message=message))
            last_emit=now
            last_phase=phase
    report=run(fd,total,sector,check,emit)
    report.update(monitor.audit())
    if power_stop is not None:
        report['battery_stop']=power_stop
        if report['status']=='cancelled':
            report['status']='interrupted'
    report.update(schema=2,mahal_version=engine.VERSION,boot_id=engine.boot_id(),timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),
                  disk=expected,usb=usb,environment=dict(kernel=os.uname().release,machine=engine.history_machine()),
                  volume=dict(filesystem=None,capacity_bytes=total))
    emit_json(dict(event='result',report=report))
    return 0 if report['status']=='success' else 1


def summary(report):
    def num(value):
        return f'{value:,} octets'.replace(',',' ') if type(value) is int else 'indisponible'
    return '\n'.join([
        'Contrôle destructif du disque entier — '+{'no_anomaly':'aucune anomalie détectée','corruption_detected':'données divergentes','inconclusive':'non concluant','interrupted':'interrompu'}.get(report.get('verdict'),'non concluant'),
        'Capacité annoncée : '+num(report.get('bytes')),
        'Écrits : '+num(report.get('written_bytes'))+' ; relus : '+num(report.get('verified_bytes')),
        'Conformes : '+num(report.get('ok_bytes'))+' ; divergents : '+num(report.get('lost_bytes')),
        'Synchronisation finale : '+{True:'confirmée',False:'échouée'}.get(report.get('sync_ok'),'non effectuée'),
        report.get('error') or ('Aucune anomalie sur les données testées.' if report.get('status')=='success' else 'Intégrité non démontrée.'),
        'Les données initiales ne sont pas restaurées. Aucun reformatage automatique.',
        'Aucune preuve de rétention après reconnexion ni de capacité utilisable contiguë.'
    ])


def self_test():
    import tempfile
    import unittest
    from unittest.mock import Mock,patch
    import sys
    module=sys.modules[__name__]
    class Tests(unittest.TestCase):
        def setUp(self):
            self.file=tempfile.TemporaryFile()
            self.addCleanup(self.file.close)
            self.fd=self.file.fileno()
            self.events=[]
        def test_pattern_offset(self):
            self.assertNotEqual(pattern(b'x'*32,0,512),pattern(b'x'*32,512,512))
            self.assertEqual(pattern(b'x'*32,0,512),pattern(b'x'*32,0,512))
        def execute(self,check=lambda:None,emit=None,total=2560):
            return run(self.fd,total,512,check,emit or (lambda *a:self.events.append(a)),chunk=1024,sync_window=2048)
        def test_all_bytes_and_tail(self):
            r=self.execute()
            self.assertEqual((r['status'],r['written_bytes'],r['verified_bytes'],r['ok_bytes']),('success',2560,2560,2560))
            self.assertTrue(r['sync_ok'])
            self.assertEqual(os.fstat(self.fd).st_size,2560)
            self.assertEqual(os.pread(self.fd,1024,0),pattern(bytes.fromhex(r['pattern_seed']),0,1024))
        def test_aliasing_detected(self):
            def emit(phase,n,*args):
                if phase=='sync' and n==2560:
                    os.pwrite(self.fd,os.pread(self.fd,512,2048),0)
            r=self.execute(emit=emit)
            self.assertEqual((r['verdict'],r['lost_bytes'],r['first_mismatch_offset']),('corruption_detected',512,0))
        def test_short_write(self):
            with patch.object(os,'pwritev',return_value=512):
                r=self.execute()
            self.assertEqual((r['status'],r['written_bytes'],r['integrity']),('error',512,None))
        def test_short_read(self):
            with patch.object(os,'preadv',return_value=0):
                r=self.execute()
            self.assertEqual((r['status'],r['verified_bytes']),('error',0))
        def test_cancel_before_write(self):
            r=self.execute(check=Mock(side_effect=Stop('cancel')))
            self.assertEqual((r['status'],r['written_bytes'],r['destructive_write_attempted']),('cancelled',0,False))
        def test_cancel_syncs_partial(self):
            with patch.object(os,'fsync',wraps=os.fsync) as sync:
                r=self.execute(check=Mock(side_effect=[None,Stop('cancel')]))
            self.assertEqual((r['status'],r['written_bytes'],r['sync_ok']),('cancelled',1024,True))
            sync.assert_called_once()
        def test_sync_failure(self):
            with patch.object(os,'fsync',side_effect=OSError('failure')):
                r=self.execute()
            self.assertEqual((r['status'],r['sync_ok'],r['integrity']),('error',False,None))
        def test_wrong_device_refuses_geometry(self):
            with self.assertRaises(RuntimeError):
                geometry(self.fd,dict(major_minor='8:0',diskseq='1',size=1024))
        def test_diskseq_mismatch(self):
            with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,0))),patch.object(module,'ioctl_number',return_value=2):
                with self.assertRaisesRegex(RuntimeError,'Instance'):
                    geometry(1,dict(major_minor='8:0',diskseq='1',size=1024))
        def test_geometry_size_and_sector(self):
            with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,0))),patch.object(module,'ioctl_number',side_effect=[1,2048,512,0]):
                with self.assertRaisesRegex(RuntimeError,'Géométrie'):
                    geometry(1,dict(major_minor='8:0',diskseq='1',size=1024))
        def test_partition_and_non_disk_path_refused(self):
            for path in ('/dev/sda1','/dev/nvme0n1','/tmp/sda'):
                e=Mock()
                with self.assertRaises(RuntimeError):
                    check_target(e,dict(path=path,diskseq='1'),'user')
                e.destructive_boundary.assert_not_called()
        def test_open_exclusive_and_revalidate(self):
            with patch.object(module,'check_target') as check,patch.object(os,'open',return_value=99) as opened,patch.object(module,'geometry') as geom:
                self.assertEqual(open_target(Mock(),dict(path='/dev/sda'),'user'),99)
                self.assertEqual(check.call_count,2)
                self.assertEqual(geom.call_count,2)
                flags=opened.call_args.args[1]
                self.assertTrue(flags&os.O_EXCL and flags&os.O_DIRECT and flags&os.O_NOFOLLOW)
        def test_close_on_replacement(self):
            with patch.object(module,'check_target'),patch.object(os,'open',return_value=99),patch.object(module,'geometry',side_effect=RuntimeError('changed')),patch.object(os,'close') as close:
                with self.assertRaises(RuntimeError):
                    open_target(Mock(),dict(path='/dev/sda'),'user')
                close.assert_called_once_with(99)
        def test_mounted_refused_before_open(self):
            with patch.object(module,'check_target',side_effect=RuntimeError('mounted')),patch.object(os,'open') as opened:
                with self.assertRaises(RuntimeError):
                    open_target(Mock(),dict(path='/dev/sda'),'user')
                opened.assert_not_called()
        def test_readonly_and_sector(self):
            for vals in ([1,1024,512,1],[1,1024,1024,0]):
                with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,0))),patch.object(module,'ioctl_number',side_effect=vals):
                    with self.assertRaises(RuntimeError):
                        geometry(1,dict(major_minor='8:0',diskseq='1',size=1024))
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

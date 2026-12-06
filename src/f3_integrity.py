"""File-based F3 integration for Mahal (GPL-3.0-only).

Never runs f3probe/f3fix or opens a raw block device. Only an empty, mounted
single-volume USB disk and a newly created directory are eligible. The caller
holds the system lock and drops all privileges before entering this module.
"""
import contextlib
import os
import re
import select
import stat
import subprocess
import time
import uuid
from pathlib import Path

GIB = 2**30
MIB = 2**20
F3_WRITE = '/usr/bin/f3write'
F3_READ = '/usr/bin/f3read'
MAX_FILES = 65536
TAIL_LIMIT = 128 * 1024
H2W = re.compile(r'([1-9][0-9]*)\.h2w\Z')
COUNTERS = ('Data OK', 'Data LOST', 'Corrupted', 'Slightly changed', 'Overwritten')


class Stop(RuntimeError):
    pass


def same_inode(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def free_bytes(fd):
    v = os.fstatvfs(fd)
    return v.f_bavail * v.f_frsize


def eligible(engine, disk, node, path):
    """Use kernel inventory, not user-supplied capacity, before starting."""
    nodes = list(engine.walk(disk))
    if len(nodes) > 2 or (len(nodes) == 2 and node is not nodes[1]):
        raise RuntimeError('F3 : un disque USB à volume unique est obligatoire.')
    if [(n['maj:min'], p) for n in nodes for p in engine.mounts(n)] != [(node['maj:min'], path)]:
        raise RuntimeError('F3 : un seul montage de la clé est autorisé.')
    if node.get('ro') or not engine.identity(disk).get('diskseq'):
        raise RuntimeError('F3 : identité disque non vérifiable ou lecture seule.')
    engine.no_active_swap(disk)
    engine.usb_single_storage(disk)


def inventory(fd, *, complete=True):
    """Only regular F3 files with consecutive positive indices; no symlinks."""
    names = os.listdir(fd)
    if len(names) > MAX_FILES:
        raise RuntimeError('Trop de fichiers F3 ; inventaire non vérifiable.')
    result = []
    for name in names:
        m = H2W.fullmatch(name)
        if not m or len(m[1]) > 6:
            raise RuntimeError('Fichier inattendu dans le dossier F3 : ' + name)
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or
                st.st_dev != os.fstat(fd).st_dev or st.st_size > GIB or
                (complete and (st.st_size <= 0 or st.st_size % 512))):
            raise RuntimeError('Fichier F3 non vérifiable : ' + name)
        result.append((int(m[1]), name, st))
    result.sort(key=lambda item:item[0])
    if complete and (not result or [n for n,_,_ in result] != list(range(1, len(result)+1)) or
                     any(st.st_size != GIB for _,_,st in result[:-1])):
        raise RuntimeError('Série de fichiers F3 incomplète.')
    return result


def signature(items):
    return [(n, name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) for n,name,st in items]


def open_known(fd, name, expected):
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    st = os.fstat(f)
    if (not same_inode(st, expected) or not stat.S_ISREG(st.st_mode) or
            st.st_size != expected.st_size or st.st_nlink != 1 or st.st_mtime_ns != expected.st_mtime_ns):
        os.close(f)
        raise RuntimeError('Fichier F3 remplacé ou modifié : ' + name)
    return f


def synchronize(dfd, tfd, items, check):
    """File-local fsync and cache advice, no global Linux cache drop."""
    advised = True
    for _, name, st in items:
        check()
        f = open_known(tfd, name, st)
        try:
            os.fsync(f)
            if hasattr(os, 'posix_fadvise'):
                try:
                    os.posix_fadvise(f, 0, 0, os.POSIX_FADV_DONTNEED)
                except OSError:
                    advised = False
            else:
                advised = False
        finally:
            os.close(f)
    os.fsync(tfd)
    os.fsync(dfd)
    return advised


def parse_summary(output, expected_bytes):
    """Do not trust F3's exit code alone. Exact sector counters are mandatory."""
    if type(expected_bytes) is not int or expected_bytes <= 0 or expected_bytes % 512:
        raise RuntimeError('Volume F3 attendu invalide.')
    values = {}
    for key in COUNTERS:
        matches = re.findall(r'^\s*' + re.escape(key) + r':[^\r\n]*?\(([0-9]{1,20})\s+sectors?\)\s*$', output, re.M)
        if len(matches) != 1:
            raise RuntimeError('Bilan F3 absent, ambigu ou non reconnu : ' + key)
        values[key] = int(matches[0])
    if values['Data LOST'] != sum(values[key] for key in COUNTERS[2:]):
        raise RuntimeError('Compteurs de pertes F3 incohérents.')
    if (values['Data OK'] + values['Data LOST']) * 512 != expected_bytes:
        raise RuntimeError('Le volume vérifié par F3 ne correspond pas aux fichiers écrits.')
    return dict(ok_bytes=values['Data OK']*512, lost_bytes=values['Data LOST']*512,
                corrupted_bytes=values['Corrupted']*512, changed_bytes=values['Slightly changed']*512,
                overwritten_bytes=values['Overwritten']*512)


def tool_available():
    return all(os.path.isfile(p) and os.access(p, os.X_OK) for p in (F3_WRITE,F3_READ))


def run_tool(tool, tfd, count, check, emit, phase, total, lock_fd=None, *, capture=None):
    """Run fixed distro binaries inside the descriptor-pinned test directory.

    Forward a read-only system lock fd so an orphaned tool still holds the
    reservation. Drain output without blocking on carriage-return progress.
    On cancellation terminate only this child, then wait before any cleanup.
    """
    if tool not in (F3_WRITE,F3_READ) or type(count) is not int or not 1 <= count <= MAX_FILES:
        raise RuntimeError('Commande F3 non autorisée.')
    check()
    fds = (tfd,) if lock_fd is None else (tfd,lock_fd)
    env = {**os.environ,'LC_ALL':'C','LANG':'C','PATH':'/usr/bin:/bin'}
    proc = subprocess.Popen([tool,'--start-at=1',f'--end-at={count}','.'],
                            cwd=f'/proc/self/fd/{tfd}',pass_fds=fds,env=env,
                            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    tail = bytearray()
    last = -1.0
    try:
        while True:
            check()
            ready = select.select([proc.stdout],[],[],.25)[0]
            if ready:
                data = os.read(proc.stdout.fileno(),65536)
                if not data:
                    if capture is not None: capture.eof=True
                    break
                if capture is not None: capture.feed(data)
                tail.extend(data)
                if len(tail) > TAIL_LIMIT:
                    del tail[:-TAIL_LIMIT]
            if capture is not None: capture.sync_if_due()
            now = time.monotonic()
            if now - last >= 1:
                text = tail.decode('utf-8','replace')
                lines = [line.strip() for line in re.split(r'[\r\n]',text) if line.strip()]
                message = re.sub(r'[\x00-\x1f\x7f]', '',lines[-1])[:220] if lines else ''
                n = max(0, min(total,total-free_bytes(tfd))) if phase == 'write' else 0
                # The read phase may provide file-local percentages. Never
                # interpret them as percentages of the whole volume.
                emit(phase,n,total,None,('F3 : écriture' if phase=='write' else 'F3 : validation') + (' — '+message if message else '…'))
                last = now
        # EOF can precede exit; keep checking while the child finishes.
        while proc.poll() is None:
            check()
            if capture is not None: capture.sync_if_due()
            time.sleep(.1)
        check()
        return proc.returncode,tail.decode('utf-8','replace')
    finally:
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                proc.wait()
        # After a cooperative stop, retain any remaining pipe bytes. Never
        # wait indefinitely for a descriptor inherited by an unrelated child.
        if capture is not None:
            capture.code=proc.returncode
            try:
                deadline=time.monotonic()+2
                while not capture.eof and time.monotonic()<deadline:
                    if not select.select([proc.stdout],[],[],.1)[0]: continue
                    data=os.read(proc.stdout.fileno(),65536)
                    if not data:
                        capture.eof=True; break
                    capture.feed(data)
            except OSError:
                # Missing EOF is reflected in the archive; the original tool
                # exception and its cancellation semantics remain unchanged.
                capture.eof=False
        proc.stdout.close()


def run_recorded(report, factory, tool, tfd, count, check, emit, phase, total, lock_fd):
    if factory is None:
        return run_tool(tool,tfd,count,check,emit,phase,total,lock_fd)
    capture=factory(Path(tool).name)
    error=None
    try:
        return run_tool(tool,tfd,count,check,emit,phase,total,lock_fd,capture=capture)
    except BaseException as exc:
        error=str(exc) or type(exc).__name__
        raise
    finally:
        report.setdefault('tool_outputs',{})[phase]=capture.finish(error=error)


def run(dfd, guard, cancelled, emit, *, fd_mount, lock_fd=None, retain=False, write_only=False, archive_factory=None):
    report = dict(profile='f3-free-space',status='error',integrity=None,
                  verdict='inconclusive',bytes=0,cleanup='not-created',sync_confirmed=False,
                  method='f3write + fsync ciblé + f3read ; sans reconnexion',
                  error=None,limitations=['Test de l’espace libre du volume, pas des secteurs hors système de fichiers.',
                      'Les caches internes du support ne sont pas invalidés par une reconnexion.',
                      'Un résultat conforme ne certifie pas la durée de vie ou la capacité matérielle totale.'])
    tfd = None
    name = '.mahal-f3-' + uuid.uuid4().hex
    def check_identity():
        guard.check(force=True)
        if tfd is not None:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (not stat.S_ISDIR(st.st_mode) or not same_inode(st,os.fstat(tfd)) or
                    fd_mount(tfd)['id'] != fd_mount(dfd)['id'] or os.listdir(dfd) != [name]):
                raise RuntimeError('Dossier F3 remplacé, déplacé ou remonté.')
    def check():
        if cancelled():
            raise Stop('Arrêt demandé ; fichiers F3 conservés pour diagnostic.')
        check_identity()
    started=time.monotonic()
    try:
        if os.getuid()==0 or os.geteuid()==0:
            raise RuntimeError('F3 doit fonctionner sans droits root.')
        check()
        if not tool_available():
            raise RuntimeError('F3 non installé (paquet Ubuntu f3 requis).')
        if os.listdir(dfd):
            raise RuntimeError('F3 : volume non vide. Utilisez un support vide et sauvegardé ; aucun fichier ne sera effacé.')
        free = free_bytes(dfd)
        if free < 64*MIB or free > (MAX_FILES-2)*GIB:
            raise RuntimeError('Espace libre hors limites de cette version F3.')
        os.mkdir(name,0o700,dir_fd=dfd)
        report.update(cleanup='retained',temporary_file=name)
        tfd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dfd)
        check()
        if os.listdir(tfd) or os.listdir(dfd)!=[name]:
            raise RuntimeError('Le volume a changé avant le test F3.')
        free=free_bytes(tfd)
        report['free_before_bytes']=free
        report['bytes']=free
        count=min(MAX_FILES,(free+GIB-1)//GIB+1)
        emit('write',0,free,None,'F3 : remplissage de l’espace libre ; ne retirez pas la clé.')
        start=time.monotonic()
        rc,output=run_recorded(report,archive_factory,F3_WRITE,tfd,count,check,emit,'write',free,lock_fd)
        report.update(f3write_exit=rc,f3write_output_tail=output,write_seconds=time.monotonic()-start)
        if rc!=0:
            raise RuntimeError('Échec f3write ; résultat non concluant.')
        check()
        items=inventory(tfd)
        total=sum(st.st_size for _,_,st in items)
        report.update(bytes=total,written_bytes=total,files=len(items),free_after_write_bytes=free_bytes(tfd))
        # Large untested space is not a successful full free-space test.
        # Allow a small metadata/allocation margin, and report it explicitly.
        tolerance=max(2*os.fstatvfs(tfd).f_frsize,min(16*MIB,free//100))
        report['coverage_tolerance_bytes']=tolerance
        report['coverage_fraction']=total/free if free else None
        if total>free or free-total>tolerance or report['free_after_write_bytes']>tolerance or total*100<free*99:
            raise RuntimeError('F3 n’a pas couvert suffisamment l’espace libre ; résultat non concluant.')
        emit('sync',total,total,None,'F3 : synchronisation et demande de libération des caches.')
        sync_start=time.monotonic()
        report['cache_drop_requested']=synchronize(dfd,tfd,items,check)
        report['sync_confirmed']=True
        report['sync_seconds']=time.monotonic()-sync_start
        check()
        before=signature(items)
        if retain or write_only:
            report['reconnect_manifest']=dict(directory=name,count=len(items),last_bytes=items[-1][2].st_size,sync_confirmed=True)
        if write_only:
            report.update(write_ready=True,status='interrupted',integrity=None,verdict='inconclusive',error='Écriture synchronisée ; lecture RO non encore réalisée.')
            return report
        emit('read',0,total,None,'F3 : relecture et contrôle des secteurs écrits.')
        start=time.monotonic()
        rc,output=run_recorded(report,archive_factory,F3_READ,tfd,len(items),check,emit,'read',total,lock_fd)
        report.update(f3read_exit=rc,f3read_output_tail=output,read_seconds=time.monotonic()-start)
        check()
        if signature(inventory(tfd))!=before:
            raise RuntimeError('Les fichiers F3 ont changé pendant la relecture.')
        counts=parse_summary(output,total)
        report.update(counts)
        report['verified_bytes']=counts['ok_bytes']+counts['lost_bytes']
        if counts['lost_bytes']:
            report.update(integrity=False,verdict='corruption_detected')
            raise RuntimeError('F3 : pertes de données détectées. Support suspect ou défectueux.')
        if rc!=0:
            raise RuntimeError('Échec f3read malgré les compteurs ; résultat non concluant.')
        report['integrity']=True
        report['verdict']='no_anomaly_in_tested_space'
        emit('read',total,total,None,'F3 : aucune anomalie détectée sur les octets testés.')
        if retain:
            report.update(cleanup='retained',status='success')
            return report
        # No recursive cleanup and no deletion on failure/partial/unknown.
        if signature(inventory(tfd))!=before or os.listdir(dfd)!=[name]:
            raise RuntimeError('Inventaire changé : nettoyage refusé.')
        for _,filename,st in items:
            check()
            f=open_known(tfd,filename,st)
            try:
                if not same_inode(os.stat(filename,dir_fd=tfd,follow_symlinks=False),os.fstat(f)):
                    raise RuntimeError('Fichier remplacé : nettoyage refusé.')
                os.unlink(filename,dir_fd=tfd)
            finally:
                os.close(f)
        check()
        os.fsync(tfd)
        if os.listdir(tfd):
            raise RuntimeError('Dossier F3 non vide ; nettoyage refusé.')
        os.rmdir(name,dir_fd=dfd)
        os.fsync(dfd)
        report.update(cleanup='deleted',status='success')
    except Stop as exc:
        report.update(status='cancelled',error=str(exc))
        if tfd is not None:
            try:
                emit('sync',0,max(report['bytes'],1),None,'F3 : synchronisation avant arrêt ; fichiers conservés.')
                check_identity()
                synchronize(dfd,tfd,inventory(tfd,complete=False),check_identity)
                report['stop_sync']='confirmed'
            except Exception as sync_error:
                report.update(status='error',stop_sync='failed',stop_sync_error=str(sync_error))
    except Exception as exc:
        report['error']=str(exc)
    finally:
        if tfd is not None:
            os.close(tfd)
        report['elapsed_seconds']=time.monotonic()-started
    return report


def summary(r):
    lines=['Contrôle F3 — espace libre', 'Résultat : '+{'no_anomaly_in_tested_space':'aucune anomalie détectée sur l’espace testé',
            'corruption_detected':'PERTES DE DONNÉES — support suspect ou défectueux',
            'inconclusive':'non concluant'}.get(r.get('verdict'),'non concluant'),
           f"État : {r['status']}"]
    disk=r.get('disk') or {}
    volume=r.get('volume') or {}
    if type(disk.get('size')) is int:
        lines.append(f"Capacité annoncée du disque : {disk['size']/GIB:.2f} Gio")
    if type(volume.get('capacity_bytes')) is int:
        lines.append(f"Capacité annoncée du volume : {volume['capacity_bytes']/GIB:.2f} Gio")
    if isinstance(r.get('coverage_fraction'),(int,float)):
        lines.append(f"Couverture de l’espace libre initial : {100*r['coverage_fraction']:.2f} %")
    for key,label in [('free_before_bytes','Espace libre initial'),('written_bytes','Écrit'),('verified_bytes','Vérifié'),('ok_bytes','Données conformes'),('lost_bytes','Données perdues'),('corrupted_bytes','Corrompu'),('changed_bytes','Modifié'),('overwritten_bytes','Écrasé')]:
        if type(r.get(key)) is int:
            lines.append(f'{label} : {r[key]/MIB:.2f} Mio ({r[key]} octets)')
        elif key in r:
            lines.append(label+' : non mesuré')
    if r.get('error'):
        lines.append(r['error'])
    if r.get('cleanup')=='retained':
        lines.append('Fichiers de test conservés : '+r.get('temporary_file','')+' (éjecter proprement avant retrait).')
    elif r.get('cleanup')=='deleted':
        lines.append('Fichiers de test supprimés et nettoyage synchronisé.')
    if r.get('battery_stop'):
        lines.append('Arrêt lié à la batterie ; relancer le test sur secteur.')
    if r.get('protocol')=='f3-cold-v1':
        t=r.get('cold_transition') or {}
        lines.append('Cycle à froid : démontage '+str(t.get('unmounted'))+' ; FSCK -n '+str(t.get('fsck_exit'))+' ; purge '+str(t.get('flush_confirmed'))+' ; montage RO '+str(t.get('mounted_ro'))+'.')
        if t.get('seconds') is not None: lines.append(f"Transition : {t['seconds']:.2f} s")
        a=t.get('fsck_archive') or {}
        if a:
            lines.append('Sortie FSCK : '+str(a.get('user_file') or a.get('file') or 'indisponible')+' — '+
                         ('intégrale' if a.get('complete') else 'partielle / non confirmée')+
                         (' ; export utilisateur non confirmé' if a.get('exported') is False else ''))
    lines.append('Test de volume, pas de certification de toute la mémoire. Pas de reconnexion entre écriture et lecture.')
    for label, archive in (r.get('tool_outputs') or {}).items():
        lines.append('Sortie '+str(label)+' : '+str(archive.get('file') or 'indisponible')+' — '+
                     ('intégrale' if archive.get('complete') else 'partielle / non confirmée'))
    return '\n'.join(lines)


def self_test():
    import sys
    import tempfile
    import unittest
    from unittest.mock import Mock, patch
    module = sys.modules[__name__]
    SIZE = 64*MIB

    def example(ok, corrupt=0, changed=0, overwritten=0):
        values=(ok,corrupt+changed+overwritten,corrupt,changed,overwritten)
        return '\n'.join(f'{key}: displayed size ({n} sectors)' for key,n in zip(COUNTERS,values))+'\n'

    class Tests(unittest.TestCase):
        def setUp(self):
            self.temp=tempfile.TemporaryDirectory()
            self.addCleanup(self.temp.cleanup)
            self.path=Path(self.temp.name)
            self.fd=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY)
            self.addCleanup(os.close,self.fd)
            self.guard=Mock()
            self.events=[]
            self.calls=[]
            self.mount=lambda fd:{'id':1}
        def fake_tool(self,tool,fd,count,check,emit,phase,total,lock_fd):
            self.calls.append(tool)
            check()
            if tool==F3_WRITE:
                f=os.open('1.h2w',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=fd)
                try:
                    os.ftruncate(f,SIZE)
                finally:
                    os.close(f)
                return 0,'F3 write complete'
            return 0,example(SIZE//512)
        def fake_free(self,fd):
            return 0 if '1.h2w' in os.listdir(fd) else SIZE
        def run_fixture(self,tool=None,cancelled=lambda:False,**kwargs):
            with patch.object(os,'getuid',return_value=1000),patch.object(os,'geteuid',return_value=1000), \
                    patch.object(module,'tool_available',return_value=True),patch.object(module,'free_bytes',side_effect=self.fake_free), \
                    patch.object(module,'run_tool',side_effect=tool or self.fake_tool):
                return run(self.fd,self.guard,cancelled,lambda *e:self.events.append(e),fd_mount=self.mount,**kwargs)
        def test_summary_exact_counters(self):
            r=parse_summary(example(100,3,2,1),106*512)
            self.assertEqual(r,dict(ok_bytes=51200,lost_bytes=3072,corrupted_bytes=1536,changed_bytes=1024,overwritten_bytes=512))
        def test_summary_missing_duplicate_and_inconsistent(self):
            valid=example(100,3)
            for output,expected in [(valid,100*512),(valid+'Data OK: 1 (1 sectors)\n',103*512),
                                    (valid.replace('Data LOST: displayed size (3 sectors)','Data LOST: x (2 sectors)'),103*512),
                                    (valid.replace('Corrupted:','unknown:'),103*512),('',103*512)]:
                with self.assertRaises(RuntimeError):
                    parse_summary(output,expected)
        def test_summary_large_exact_integer(self):
            n=9876543210
            self.assertEqual(parse_summary(example(n),n*512)['ok_bytes'],n*512)
        def test_success_cleanup_and_report(self):
            r=self.run_fixture(lock_fd=77)
            self.assertEqual(r['status'],'success',r)
            self.assertTrue(r['integrity'])
            self.assertEqual(r['verified_bytes'],SIZE)
            self.assertEqual(r['coverage_fraction'],1)
            self.assertEqual(r['cleanup'],'deleted')
            self.assertTrue(r['sync_confirmed'])
            self.assertEqual(self.calls,[F3_WRITE,F3_READ])
            self.assertEqual(os.listdir(self.fd),[])
        def test_retained_success_manifest(self):
            r=self.run_fixture(retain=True)
            self.assertEqual(r['status'],'success',r)
            self.assertEqual(r['cleanup'],'retained')
            self.assertEqual(r['reconnect_manifest'],dict(directory=r['temporary_file'],count=1,last_bytes=SIZE,sync_confirmed=True))
            self.assertEqual((self.path/r['temporary_file']/'1.h2w').stat().st_size,SIZE)
            self.assertEqual(self.calls,[F3_WRITE,F3_READ])

        def test_retained_failure_before_sync_no_manifest(self):
            with patch.object(os,'fsync',side_effect=OSError('I/O error')):
                r=self.run_fixture(retain=True)
            self.assertNotIn('reconnect_manifest',r)
            self.assertEqual(r['status'],'error')

        def test_cold_write_only_preserves_synced_manifest_without_read(self):
            r=self.run_fixture(write_only=True,retain=True)
            self.assertEqual(self.calls,[F3_WRITE])
            self.assertTrue(r['write_ready'])
            self.assertEqual(r['status'],'interrupted')
            self.assertIsNone(r['integrity'])
            self.assertTrue(r['reconnect_manifest']['sync_confirmed'])
            self.assertEqual(r['cleanup'],'retained')

        def test_cold_write_only_sync_failure_no_ready(self):
            with patch.object(os,'fsync',side_effect=OSError('I/O error')):
                r=self.run_fixture(write_only=True,retain=True)
            self.assertNotIn('write_ready',r)
            self.assertNotIn('reconnect_manifest',r)
            self.assertEqual(r['status'],'error')

        def test_nonempty_volume_untouched(self):
            p=self.path/'precious.txt';p.write_text('keep')
            r=self.run_fixture()
            self.assertEqual(r['status'],'error')
            self.assertIn('non vide',r['error'])
            self.assertEqual(p.read_text(),'keep')
            self.assertEqual(self.calls,[])
        def test_root_refused(self):
            with patch.object(os,'geteuid',return_value=0):
                r=run(self.fd,self.guard,lambda:False,lambda *e:None,fd_mount=self.mount)
            self.assertIn('sans droits root',r['error'])
            self.assertEqual(os.listdir(self.fd),[])
        def test_corruption_even_with_zero_exit(self):
            def tool(*args):
                if args[0]==F3_READ:
                    return 0,example(SIZE//512-1,overwritten=1)
                return self.fake_tool(*args)
            r=self.run_fixture(tool)
            self.assertEqual(r['status'],'error',r)
            self.assertEqual(r['verdict'],'corruption_detected')
            self.assertEqual(r['lost_bytes'],512)
            self.assertFalse(r['integrity'])
            self.assertEqual(r['cleanup'],'retained')
            self.assertTrue((self.path/r['temporary_file']/'1.h2w').exists())
        def test_read_nonzero_no_false_success(self):
            def tool(*args):
                return (2,example(SIZE//512)) if args[0]==F3_READ else self.fake_tool(*args)
            r=self.run_fixture(tool)
            self.assertEqual(r['verdict'],'inconclusive')
            self.assertEqual(r['status'],'error')
            self.assertEqual(r['cleanup'],'retained')
        def test_incomplete_coverage_not_success(self):
            def tool(*args):
                res=self.fake_tool(*args)
                os.truncate(self.path/next(iter(os.listdir(self.fd)))/'1.h2w',MIB)
                return res
            r=self.run_fixture(tool)
            self.assertIn('couvert',r['error'])
            self.assertEqual(self.calls,[F3_WRITE])
            self.assertEqual(r['cleanup'],'retained')
        def test_cancel_before_write(self):
            r=self.run_fixture(cancelled=lambda:True)
            self.assertEqual(r['status'],'cancelled')
            self.assertEqual(os.listdir(self.fd),[])
        def test_cancel_during_write_sync_preserves_evidence(self):
            def tool(*args):
                self.fake_tool(*args)
                raise Stop('test stop')
            r=self.run_fixture(tool)
            self.assertEqual(r['status'],'cancelled',r)
            self.assertEqual(r['stop_sync'],'confirmed')
            self.assertTrue((self.path/r['temporary_file']/'1.h2w').exists())
        def test_sync_failure_prevents_read(self):
            with patch.object(os,'fsync',side_effect=OSError('I/O error')):
                r=self.run_fixture()
            self.assertEqual(r['status'],'error')
            self.assertEqual(self.calls,[F3_WRITE])
            self.assertEqual(r['cleanup'],'retained')
            self.assertFalse(r['sync_confirmed'])
        def test_unexpected_files_and_symlinks_refused(self):
            p=self.path/'1.h2w';p.symlink_to('/dev/null')
            with self.assertRaises(RuntimeError):inventory(self.fd)
            p.unlink();(self.path/'other.txt').touch()
            with self.assertRaises(RuntimeError):inventory(self.fd)
        def test_manifest_replaced_during_read_not_deleted(self):
            def tool(*args):
                if args[0]==F3_READ:
                    # Preserve the old inode so the kernel cannot reuse it.
                    os.rename('1.h2w','replaced.h2w',src_dir_fd=args[1],dst_dir_fd=args[1]);f=os.open('1.h2w',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=args[1]);os.ftruncate(f,SIZE);os.close(f)
                    return 0,example(SIZE//512)
                return self.fake_tool(*args)
            r=self.run_fixture(tool)
            self.assertEqual(r['status'],'error',r)
            self.assertRegex(r['error'],'changé|inattendu')
            self.assertTrue((self.path/r['temporary_file']/'1.h2w').exists())
        def test_mount_changed_before_cleanup(self):
            changed=False
            def tool(*args):
                nonlocal changed
                res=self.fake_tool(*args)
                if args[0]==F3_READ: changed=True
                return res
            self.mount=lambda fd:{'id':2 if changed and fd!=self.fd else 1}
            r=self.run_fixture(tool)
            self.assertEqual(r['status'],'error')
            self.assertIn('remonté',r['error'])
            self.assertEqual(r['cleanup'],'retained')
        def test_missing_tool_no_write(self):
            with patch.object(os,'getuid',return_value=1000),patch.object(os,'geteuid',return_value=1000),patch.object(module,'tool_available',return_value=False):
                r=run(self.fd,self.guard,lambda:False,lambda *e:None,fd_mount=self.mount)
            self.assertIn('non installé',r['error'])
            self.assertEqual(os.listdir(self.fd),[])
        def test_original_output_capture(self):
            import importlib.util
            spec=importlib.util.spec_from_file_location('mahal_archive_test',Path(__file__).with_name('tool_output.py'))
            archive=importlib.util.module_from_spec(spec);spec.loader.exec_module(archive)
            with tempfile.TemporaryDirectory() as external:
                folder=Path(external);script=folder/'f3write'
                data=b'begin\r'+b'x'*(TAIL_LIMIT+4096)+b'\xff\x00end\n'
                script.write_text('#!/usr/bin/python3\nimport os\nos.write(1,b"begin\\r"+b"x"*'+str(TAIL_LIMIT+4096)+'+b"\\xff\\x00end\\n")\n')
                script.chmod(0o700); report={}
                with patch.object(module,'F3_WRITE',str(script)):
                    rc,out=run_recorded(report,lambda tool:archive.Capture(folder,'a'*32,tool),str(script),self.fd,1,lambda:None,lambda *e:None,'write',SIZE,None)
                a=report['tool_outputs']['write']
                self.assertEqual(rc,0);self.assertTrue(a['complete'],a)
                self.assertEqual((folder/a['file']).read_bytes(),data)
                self.assertNotIn('begin',out);self.assertTrue(out.endswith('end\n'))
        def test_partial_output_capture_after_cancellation(self):
            import importlib.util
            spec=importlib.util.spec_from_file_location('mahal_archive_test',Path(__file__).with_name('tool_output.py'))
            archive=importlib.util.module_from_spec(spec);spec.loader.exec_module(archive)
            with tempfile.TemporaryDirectory() as external:
                folder=Path(external);script=folder/'f3write'
                script.write_text('#!/usr/bin/python3\nimport os,time\nos.write(1,b"prefix\\r")\ntime.sleep(10)\n');script.chmod(0o700)
                a=archive.Capture(folder,'a'*32,'f3write');report={}
                def check():
                    if a.observed: raise Stop('cancelled')
                with patch.object(module,'F3_WRITE',str(script)):
                    with self.assertRaises(Stop):
                        run_recorded(report,lambda tool:a,str(script),self.fd,1,check,lambda *e:None,'write',SIZE,None)
                saved=report['tool_outputs']['write'];self.assertNotEqual(saved['returncode'],0)
                self.assertEqual((folder/saved['file']).read_bytes(),b'prefix\r');self.assertEqual(saved['tool_error'],'cancelled')
        def test_subprocess_cwd_and_lock_fd(self):
            with tempfile.TemporaryDirectory() as external:
                script=Path(external)/'f3-fake'
                # This is an actual subprocess test, with no USB and no F3 binary.
                lock_path=Path(external)/'lock';lock_path.touch()
                lock=os.open(lock_path,os.O_RDONLY)
                try:
                    script.write_text('#!/usr/bin/python3\nimport os,sys\nassert sys.argv[1:]==["--start-at=1","--end-at=1","."]\nassert os.fstat('+str(lock)+').st_ino==os.stat('+repr(str(lock_path))+').st_ino\nopen("probe.txt","w").write("cwd pinned")\nprint("test tool finished")\n')
                    script.chmod(0o700)
                    with patch.object(module,'F3_WRITE',str(script)):
                        rc,out=run_tool(str(script),self.fd,1,lambda:None,lambda *e:None,'write',SIZE,lock)
                    self.assertEqual(rc,0,out)
                    self.assertIn('test tool finished',out)
                    self.assertEqual((self.path/'probe.txt').read_text(),'cwd pinned')
                finally:
                    os.close(lock)
        def test_single_volume_guard(self):
            engine=Mock()
            part={'maj:min':'8:17','ro':False,'mountpoints':['/media/test/USB']}
            disk={'maj:min':'8:16','mountpoints':[]}
            engine.walk.return_value=iter([disk,part])
            engine.mounts.side_effect=lambda n:n['mountpoints']
            engine.identity.return_value={'diskseq':'3'}
            eligible(engine,disk,part,'/media/test/USB')
            engine.no_active_swap.assert_called_once_with(disk)
            engine.usb_single_storage.assert_called_once_with(disk)
            engine.walk.return_value=iter([disk,part,{'maj:min':'8:18','mountpoints':[]}])
            with self.assertRaises(RuntimeError):eligible(engine,disk,part,'/media/test/USB')
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1

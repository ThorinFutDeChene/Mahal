"""Bounded byte-for-byte tool output archives (GPL-3.0-only).

An archive is evidence of observed stdout/stderr, not a qualification result.
Root writes only protected paths; the user process exports validated copies.
A raw prefix survives cooperative interruption and a missing final manifest is
never treated as proof of completeness. No USB writes are requested here.
"""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

F3_LIMIT = 16 * 2**20
FSCK_LIMIT = 2 * 2**20
PROBE_LIMIT = 65536
PROTECTED = 'tool-outputs'
LIMITS = {'f3write': F3_LIMIT, 'f3read': F3_LIMIT,
          'fsck.fat': FSCK_LIMIT, 'fsck.exfat': FSCK_LIMIT,
          'f3probe': PROBE_LIMIT}
ID = re.compile(r'[0-9a-f]{32}\Z')
NAME = re.compile(r'([0-9a-f]{32})_(f3write|f3read|f3probe|fsck\.fat|fsck\.exfat)_([0-9a-f]{32})\.log\Z')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ident(value):
    require(isinstance(value, str) and ID.fullmatch(value), 'Identifiant d’archive invalide.')
    return value


def write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if not n:
            raise OSError('Écriture de journal incomplète.')
        view = view[n:]


def open_dir(path, owner):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        require(st.st_uid == owner and not st.st_mode & 0o022, 'Dossier de journaux non sûr.')
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_new(dfd, name, gid=None):
    require(Path(name).name == name and name not in ('.','..'), 'Nom de journal invalide.')
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=dfd)
    try:
        if gid is not None:
            require(os.geteuid() == 0, 'Groupe privilégié interdit.')
            os.fchown(fd, 0, gid)
            os.fchmod(fd, 0o640)
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_new(dfd, name, data, gid=None):
    fd = open_new(dfd, name, gid)
    try:
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(dfd)


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True)+'\n').encode('ascii')


class Capture:
    def __init__(self, folder, operation, tool, *, gid=None, target_fd=None, limit=None):
        self.operation = ident(operation)
        require(tool in LIMITS, 'Outil non autorisé dans les journaux.')
        self.tool = tool
        self.limit = LIMITS[tool] if limit is None else limit
        require(type(self.limit) is int and 0 < self.limit <= LIMITS[tool], 'Limite de journal invalide.')
        self.gid = gid
        self.dfd = self.fd = None
        self.name = f'{operation}_{tool}_{uuid.uuid4().hex}.log'
        self.record = dict(schema=1, operation_id=operation, tool=tool, file=self.name,
                           location='protected' if gid is not None else 'Journaux',
                           limit_bytes=self.limit, started_at=time.time(),
                           stream='stdout+stderr (octets originaux)', complete=False, status='running')
        self.observed = self.stored = self.synced = 0
        self.last = time.monotonic()
        self.digest = hashlib.sha256()
        self.eof = False
        self.code = None
        self.problem = None
        self.done = False
        try:
            self.dfd = open_dir(folder, os.geteuid())
            if target_fd is not None:
                target = os.fstat(target_fd)
                device = target.st_rdev if stat.S_ISBLK(target.st_mode) else target.st_dev
                require(os.fstat(self.dfd).st_dev != device, 'Journal situé sur le support testé.')
            self.fd = open_new(self.dfd, self.name, gid)
            os.fsync(self.fd)
            write_new(self.dfd, self.name+'.started.json', json_bytes(self.record), gid)
        except BaseException:
            self.close()
            raise

    def close(self):
        for field in ('fd','dfd'):
            fd = getattr(self, field)
            if fd is not None:
                with contextlib.suppress(OSError): os.close(fd)
                setattr(self, field, None)

    def feed(self, data):
        if self.done:
            raise RuntimeError('Collecte déjà terminée.')
        self.observed += len(data)
        if self.problem or self.stored >= self.limit:
            return
        view = memoryview(data)[:self.limit-self.stored]
        try:
            while view:
                n = os.write(self.fd, view)
                if not n:
                    raise OSError('Écriture de journal incomplète.')
                self.digest.update(view[:n]); self.stored += n; view = view[n:]
            now = time.monotonic()
            if self.stored-self.synced >= 2**20 or now-self.last >= 5:
                os.fsync(self.fd); self.synced = self.stored; self.last = now
        except OSError as exc:
            self.problem = str(exc)[:1000]

    def from_file(self, stream, *, code=None, complete=False, error=None):
        """Preserve a bounded prefix of an already collected tool stream."""
        try:
            stream.flush()
            size = os.fstat(stream.fileno()).st_size
            stream.seek(0)
            while self.observed < min(size, self.limit):
                data = stream.read(min(65536, min(size,self.limit)-self.observed))
                if not data:
                    raise OSError('Sortie source incomplète.')
                self.feed(data)
            require(os.fstat(stream.fileno()).st_size == size, 'Sortie source modifiée.')
            self.observed = size
            self.eof = bool(complete)
        except (OSError,ValueError) as exc:
            self.problem = str(exc)[:1000]
        self.code = code
        return self.finish(error=error)

    def finish(self, *, error=None):
        if self.done:
            return dict(self.record)
        self.done = True
        try:
            try:
                os.fsync(self.fd)
            except OSError as exc:
                self.problem = self.problem or str(exc)[:1000]
            complete = bool(self.eof and self.stored == self.observed and not self.problem)
            self.record.update(status='complete' if complete else 'partial', complete=complete,
                               eof=bool(self.eof), returncode=self.code, observed_bytes=self.observed,
                               stored_bytes=self.stored, sha256=self.digest.hexdigest(),
                               truncated=self.observed > self.stored, finished_at=time.time(),
                               archive_error=self.problem, tool_error=str(error)[:1000] if error else None)
            try:
                write_new(self.dfd, self.name+'.json', json_bytes(self.record), self.gid)
            except (OSError,ValueError) as exc:
                self.record.update(status='partial', complete=False,
                                   archive_error='Manifeste final non confirmé : '+str(exc)[:1000])
            return dict(self.record)
        finally:
            self.close()


class Unavailable:
    """An archive failure never hides the original command's result."""
    def __init__(self, operation, tool, error):
        self.record = dict(schema=1, operation_id=operation, tool=tool, status='unavailable',
                           complete=False, archive_error=str(error)[:1000], observed_bytes=0,
                           stored_bytes=0, file=None)
        self.eof=False; self.code=None
    def feed(self,data): self.record['observed_bytes'] += len(data)
    def from_file(self,stream,*,code=None,complete=False,error=None):
        self.code=code
        try: self.record['observed_bytes']=os.fstat(stream.fileno()).st_size
        except OSError: pass
        return self.finish(error=error)
    def finish(self,*,error=None):
        self.record.update(eof=self.eof, returncode=self.code,
                           tool_error=str(error)[:1000] if error else None)
        return dict(self.record)


def user_factory(engine, operation=None, target_fd=None):
    operation = uuid.uuid4().hex if operation is None else ident(operation)
    def make(tool):
        try:
            reports=engine.load_reports(); reports.require_user(); reports.require_storage()
            root=reports.documents_root()
            # Never create directories on an unverified external volume.
            existing=root/'Journaux'
            while not existing.exists() and existing != existing.parent:
                existing=existing.parent
            engine.local_block_path(existing)
            folder=root/'Journaux'
            folder.mkdir(mode=0o700,parents=True,exist_ok=True)
            engine.local_block_path(folder)
            return Capture(folder,operation,tool,target_fd=target_fd)
        except (OSError,RuntimeError,ValueError) as exc:
            return Unavailable(operation,tool,exc)
    return make


def protected_factory(engine, uid, gid, operation):
    ident(operation)
    def make(tool):
        try:
            engine.local_block_path(engine.BASE)
            parent=engine.protected_dir(engine.BASE/PROTECTED,0o755)
            folder=engine.protected_dir(parent/str(uid),0o750,gid)
            return Capture(folder,operation,tool,gid=gid)
        except (OSError,RuntimeError,ValueError) as exc:
            return Unavailable(operation,tool,exc)
    return make


def read_regular(folder, name, owner, limit):
    require(Path(name).name==name and name not in ('.','..'), 'Chemin de journal invalide.')
    dfd=open_dir(folder,owner)
    try:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_uid==owner and st.st_nlink==1 and not st.st_mode&0o022,
                    'Journal source non sûr.')
            data=f.read(limit+1)
            after=os.fstat(f.fileno())
            require(st.st_size==after.st_size and st.st_mtime_ns==after.st_mtime_ns,
                    'Journal source modifié pendant la lecture.')
            return data[:limit],st.st_size
    finally: os.close(dfd)


def export_bytes(folder, name, data):
    """Exclusive publication; identical repeat allowed, conflicts preserved."""
    dfd=open_dir(folder,os.geteuid())
    try:
        try: write_new(dfd,name,data)
        except FileExistsError:
            current,size=read_regular(folder,name,os.geteuid(),len(data))
            require(size==len(data) and current==data,'Archive existante différente ; conservée sans modification.')
    finally: os.close(dfd)
    return name


def export_protected(engine, record, operation):
    r=dict(record)
    try:
        engine.load_reports().require_user()
        name=r.get('file'); match=NAME.fullmatch(name or '')
        require(match and match.group(1)==ident(operation) and match.group(2)==r.get('tool') and
                r.get('operation_id')==operation and r.get('location')=='protected','Référence protégée invalide.')
        limit=LIMITS[r['tool']]
        source=engine.BASE/PROTECTED/str(os.getuid())
        manifest,manifest_size=read_regular(source,name+'.json',0,16384)
        require(len(manifest)==manifest_size and json.loads(manifest)==r,
                'Manifeste protégé absent ou différent.')
        data,size=read_regular(source,name,0,limit)
        require(size==r.get('stored_bytes')==len(data) and hashlib.sha256(data).hexdigest()==r.get('sha256'),
                'Taille ou empreinte du journal protégé différente.')
        reports=engine.load_reports(); reports.require_storage(); folder=reports.documents_root()/'Journaux'
        engine.local_block_path(folder)
        export_bytes(folder,name,data)
        export_bytes(folder,name+'.json',json_bytes(r))
        r.update(exported=True, user_file=name)
    except (OSError,RuntimeError,ValueError,TypeError,KeyError) as exc:
        r.update(exported=False,export_error=str(exc)[:1000])
    return r


def export_engine_fsck(job, op, fat, status):
    """Existing protected creation FSCK log; no authority granted to exports."""
    filename=op.name+'_fsck-fat.log'
    data,size=read_regular(job,'fsck-fat.log',0,FSCK_LIMIT)
    finished=fat.get('status') in ('clean','anomaly','unavailable','interrupted')
    complete=bool(finished and type(fat.get('returncode')) is int and len(data)==size)
    r=dict(schema=1,tool='fsck.fat',file=filename,location='Journaux',limit_bytes=FSCK_LIMIT,
           stored_bytes=len(data),observed_bytes=size,sha256=hashlib.sha256(data).hexdigest(),
           complete=complete,status='complete' if complete else 'partial',truncated=size>len(data),
           returncode=fat.get('returncode'),operation_status=status)
    op.check_storage()
    folder=op.root/'Journaux'
    dev=folder.stat().st_dev
    require(f'{os.major(dev)}:{os.minor(dev)}' != (fat.get('partition') or {}).get('maj:min'),
            'Le dossier des journaux se trouve sur la partition contrôlée.')
    export_bytes(folder,filename,data)
    return r


def inline_bytes(data, *, truncated=False, returncode=None):
    """F3probe is already bounded to 64 KiB; retain exact bytes incl. bridge marker."""
    require(isinstance(data,bytes) and len(data)<=PROBE_LIMIT,'Sortie F3probe excessive.')
    return dict(schema=1,tool='f3probe',encoding='base64',data_b64=base64.b64encode(data).decode('ascii'),
                stored_bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),truncated=bool(truncated),
                complete=not truncated,returncode=returncode)


def self_test():
    import io
    import tempfile
    import unittest
    from unittest.mock import patch, Mock
    class Tests(unittest.TestCase):
        def setUp(self):
            tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
            self.root=Path(tmp.name); self.op='a'*32
        def capture(self,**kw): return Capture(self.root,self.op,'f3write',**kw)
        def test_exact_binary_and_hash(self):
            data=b'abc\r\n\xff\x00'; a=self.capture(); a.feed(data[:2]); a.feed(data[2:]); a.eof=True;a.code=0
            r=a.finish(); self.assertTrue(r['complete']); self.assertEqual((self.root/r['file']).read_bytes(),data)
            self.assertEqual(r['sha256'],hashlib.sha256(data).hexdigest());self.assertEqual(json.loads((self.root/(r['file']+'.json')).read_text()),r)
        def test_bound(self):
            a=self.capture(limit=4);a.feed(b'abc');a.feed(b'def');a.eof=True;r=a.finish()
            self.assertEqual(r['observed_bytes'],6);self.assertEqual(r['stored_bytes'],4);self.assertTrue(r['truncated']);self.assertFalse(r['complete'])
        def test_interruption_without_eof(self):
            a=self.capture();a.feed(b'partial');a.code=-15;r=a.finish(error='stop');self.assertFalse(r['complete']);self.assertFalse(r['truncated']);self.assertEqual(r['tool_error'],'stop')
        def test_nonzero_complete_not_success(self):
            a=self.capture();a.feed(b'error');a.eof=True;a.code=1;r=a.finish();self.assertTrue(r['complete']);self.assertEqual(r['returncode'],1)
        def test_abrupt_missing_final_manifest(self):
            a=self.capture();a.feed(b'prefix');name=a.name;a.close();self.assertTrue((self.root/(name+'.started.json')).exists());self.assertFalse((self.root/(name+'.json')).exists());self.assertEqual((self.root/name).read_bytes(),b'prefix')
        def test_error_writing_not_complete(self):
            a=self.capture();
            with patch.object(os,'write',side_effect=OSError('disk full')): a.feed(b'abc')
            a.eof=True;r=a.finish();self.assertFalse(r['complete']);self.assertEqual(r['stored_bytes'],0);self.assertIn('disk full',r['archive_error'])
        def test_final_manifest_collision(self):
            a=self.capture();a.feed(b'abc');a.eof=True;(self.root/(a.name+'.json')).write_text('keep');r=a.finish();self.assertFalse(r['complete']);self.assertEqual((self.root/(a.name+'.json')).read_text(),'keep')
        def test_unique_attempts(self):
            a=self.capture();b=self.capture();self.assertNotEqual(a.name,b.name);a.finish();b.finish()
        def test_reject_target_directory(self):
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with self.assertRaises(ValueError): self.capture(target_fd=fd)
            finally: os.close(fd)
        def test_reject_bad_id_and_tool(self):
            with self.assertRaises(ValueError): Capture(self.root,'../bad','f3write')
            with self.assertRaises(ValueError): Capture(self.root,self.op,'mkfs')
        def test_file_prefix_and_code(self):
            with tempfile.TemporaryFile() as f:
                f.write(b'0123456789');a=self.capture(limit=3);r=a.from_file(f,code=2,complete=True)
            self.assertEqual(r['observed_bytes'],10);self.assertEqual((self.root/r['file']).read_bytes(),b'012');self.assertFalse(r['complete']);self.assertEqual(r['returncode'],2)
        def test_file_complete_binary(self):
            with tempfile.TemporaryFile() as f:
                f.write(b'\xff\r\x00');a=self.capture();r=a.from_file(f,code=0,complete=True)
            self.assertTrue(r['complete']);self.assertEqual((self.root/r['file']).read_bytes(),b'\xff\r\x00')
        def test_export_idempotent_conflict(self):
            export_bytes(self.root,'one.log',b'abc');export_bytes(self.root,'one.log',b'abc')
            with self.assertRaises(ValueError): export_bytes(self.root,'one.log',b'abd')
            self.assertEqual((self.root/'one.log').read_bytes(),b'abc')
        def test_export_symlink_refused(self):
            sentinel=self.root/'sentinel';sentinel.write_bytes(b'keep');(self.root/'link').symlink_to(sentinel)
            with self.assertRaises(OSError): export_bytes(self.root,'link',b'overwrite')
            self.assertEqual(sentinel.read_bytes(),b'keep')
        def test_read_fifo_refused_without_blocking(self):
            os.mkfifo(self.root/'pipe')
            with self.assertRaises(ValueError): read_regular(self.root,'pipe',os.geteuid(),10)
        def test_read_hardlink_refused(self):
            p=self.root/'orig';p.write_bytes(b'a');os.link(p,self.root/'link')
            with self.assertRaises(ValueError): read_regular(self.root,'orig',os.geteuid(),10)
        def test_unavailable_keeps_counter(self):
            a=Unavailable(self.op,'f3read','storage');a.feed(b'abc');a.code=0;r=a.finish();self.assertFalse(r['complete']);self.assertEqual(r['observed_bytes'],3)
        def test_protected_export_checks_manifest_and_hash(self):
            # Use a fake protected store; never depend on root permissions in build.sh.
            engine=Mock(); engine.BASE=self.root; engine.load_reports.return_value.documents_root.return_value=self.root/'documents'
            folder=self.root/'documents'/'Journaux';folder.mkdir(parents=True)
            name=f'{self.op}_fsck.fat_{"b"*32}.log';data=b'raw\r\xff'
            record=dict(operation_id=self.op,tool='fsck.fat',file=name,location='protected',stored_bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),complete=True)
            with patch.dict(globals(),read_regular=Mock(side_effect=[(json_bytes(record),len(json_bytes(record))),(data,len(data))])):
                r=export_protected(engine,record,self.op)
            self.assertTrue(r['exported'],r);self.assertEqual((folder/name).read_bytes(),data)
            with patch.dict(globals(),read_regular=Mock(side_effect=[(json_bytes(record),len(json_bytes(record))),(b'bad',3)])):
                r=export_protected(engine,record,self.op)
            self.assertFalse(r['exported']);self.assertEqual((folder/name).read_bytes(),data)
        def test_protected_wrong_operation_refused_before_read(self):
            engine=Mock();r=dict(operation_id=self.op,tool='fsck.fat',file=f'{"b"*32}_fsck.fat_{"c"*32}.log',location='protected')
            with patch.dict(globals(),read_regular=Mock()) as _:
                result=export_protected(engine,r,self.op);read_regular.assert_not_called()
            self.assertFalse(result['exported'])
        def test_engine_fsck_complete_and_oversize(self):
            folder=self.root/'Journaux';folder.mkdir();op=Mock(root=self.root,name='operation')
            # Complete only with an exit code, stable source and no omitted bytes.
            for i,(fat,size,complete) in enumerate([(dict(status='clean',returncode=0),3,True),(dict(status='interrupted',returncode=None),3,False),(dict(status='anomaly',returncode=1),10,False)]):
                op.name='operation'+str(i)
                with patch.dict(globals(),read_regular=Mock(return_value=(b'abc',size))):
                    r=export_engine_fsck(self.root,op,fat,'error')
                self.assertEqual(r['complete'],complete);self.assertEqual(r['stored_bytes'],3);self.assertEqual(r['observed_bytes'],size)
        def test_probe_exact_marker(self):
            b=b'bridge\x00\xff\r';r=inline_bytes(b,returncode=0);self.assertEqual(base64.b64decode(r['data_b64']),b);self.assertTrue(r['complete']);self.assertFalse(inline_bytes(b,truncated=True)['complete'])
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

"""Bounded byte-for-byte tool output archives (GPL-3.0-only).

An archive is evidence of observed stdout/stderr, not a qualification result.
Root writes only protected paths; the user process exports validated copies.
A raw prefix survives cooperative interruption and a missing final manifest is
never treated as proof of completeness. No USB writes are requested here.
"""
import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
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
    """Publish a durable complete file without replacing an existing name."""
    require(Path(name).name==name and name not in ('.','..'),'Nom d’archive invalide.')
    tmp='.mahal-archive-'+uuid.uuid4().hex
    fd=open_new(dfd,tmp,gid)
    try:
        try:
            write_all(fd,data); os.fsync(fd)
        finally: os.close(fd)
        os.link(tmp,name,src_dir_fd=dfd,dst_dir_fd=dfd,follow_symlinks=False)
    finally:
        os.unlink(tmp,dir_fd=dfd)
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
                           stream='stdout+stderr (octets originaux)', complete=False, status='running', recovery_lock=True)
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
            fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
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
            self.sync_if_due()
            return
        view = memoryview(data)[:self.limit-self.stored]
        try:
            while view:
                n = os.write(self.fd, view)
                if not n:
                    raise OSError('Écriture de journal incomplète.')
                self.digest.update(view[:n]); self.stored += n; view = view[n:]
            self.sync_if_due()
        except OSError as exc:
            self.problem = str(exc)[:1000]

    def sync_if_due(self):
        if self.done or self.problem or self.stored==self.synced: return
        now=time.monotonic()
        if self.stored-self.synced>=2**20 or now-self.last>=5:
            try:
                os.fsync(self.fd); self.synced=self.stored; self.last=now
            except OSError as exc: self.problem=str(exc)[:1000]

    def collect_fsck(self,argv,fds,env,**kw):
        return stream_fsck(self,argv,fds,env,**kw)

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
    def sync_if_due(self): pass
    def collect_fsck(self,argv,fds,env,**kw): return stream_fsck(self,argv,fds,env,**kw)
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
            guard=engine.load_storage_guard().Guard()
            guard.directory(engine.BASE/PROTECTED/str(uid))
            parent=engine.protected_dir(engine.BASE/PROTECTED,0o755)
            folder=engine.protected_dir(parent/str(uid),0o750,gid)
            guard.directory(folder)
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
            require(len(data)==min(st.st_size,limit+1) and
                    (st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns),
                    'Journal source modifié pendant la lecture.')
            return data[:limit],st.st_size
    finally: os.close(dfd)


def export_bytes(folder, name, data, *, guard=None):
    """Exclusive atomic publication; identical repeat allowed, conflicts preserved."""
    dfd=open_dir(folder,os.geteuid())
    try:
        if guard is not None: guard.fd(dfd)
        try: write_new(dfd,name,data)
        except FileExistsError:
            current=read_at(dfd,name,os.geteuid(),len(data),lambda n:None)
            require(current==data,'Archive existante différente ; conservée sans modification.')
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


def stream_fsck(capture, argv, fds, env, *, check=lambda:None, limit=FSCK_LIMIT, timeout=1800):
    """Drain a read-only fsck's merged pipe into the durable bounded capture.

    This is not used for partitioning or formatting. No shell, no additional
    descriptors, no verdict inferred from archive completeness.
    """
    require(isinstance(argv,(list,tuple)) and len(argv)>=3 and
            Path(argv[0]).name in ('fsck.fat','fsck.exfat') and argv[1]=='-n',
            'Collecte réservée au contrôle FSCK sans réparation.')
    proc=None; seen=0; tail=bytearray(); eof=False; error=None; completed=False
    def take(data):
        nonlocal seen
        seen+=len(data); capture.feed(data)
        tail.extend(data)
        if len(tail)>16384: del tail[:-16384]
    try:
        check(); deadline=time.monotonic()+timeout
        proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                              pass_fds=tuple(fds),env=env)
        os.set_blocking(proc.stdout.fileno(),False)
        while not eof or proc.poll() is None:
            check()
            if time.monotonic()>=deadline:
                raise RuntimeError('Contrôle FSCK trop long ; résultat non confirmé.')
            if not eof and select.select([proc.stdout],[],[],.25)[0]:
                try: data=os.read(proc.stdout.fileno(),65536)
                except BlockingIOError: data=None
                if data==b'': eof=True
                elif data:
                    take(data)
                    if seen>limit: raise RuntimeError('Sortie FSCK excessive ; résultat non confirmé.')
            elif eof: time.sleep(.1)
            capture.sync_if_due()
        check(); completed=True
        return proc.returncode,tail.decode('utf-8','replace'),seen
    except BaseException as exc:
        error=str(exc) or type(exc).__name__
        raise
    finally:
        try:
            if proc is not None:
                try:
                    if proc.poll() is None:
                        with contextlib.suppress(ProcessLookupError): proc.terminate()
                        try: proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            with contextlib.suppress(ProcessLookupError): proc.kill()
                            proc.wait()
                    # At most one bounded final drain, no wait for a foreign
                    # process retaining a pipe. Never call it a normal EOF.
                    if not completed and not eof:
                        for _ in range(32):
                            if seen>=limit: break
                            try: data=os.read(proc.stdout.fileno(),65536)
                            except (OSError,ValueError): break
                            if not data: break
                            take(data)
                finally:
                    capture.code=proc.returncode
                    proc.stdout.close()
        finally:
            capture.eof=bool(completed and eof)
            capture.finish(error=error)


# Recovery is a read-only projection of an archive, never a result of a USB
# operation. Separate, deterministic files; the source is never altered.
RECOVERY_FOLDER='Archives recuperees'
RECOVERY_ENTRIES=50000
RECOVERY_ATTEMPTS=2000
RECOVERY_BYTES=128*2**20
MANIFEST_LIMIT=16384


class RecoveryLimit(RuntimeError):
    pass


def recovery_budget(limit):
    used=0
    def reserve(size):
        nonlocal used
        if size>limit-used: raise RecoveryLimit('Budget de lecture des archives atteint ; récupération partielle.')
        used+=size
    return reserve


def unique_fields(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'Champ de manifeste dupliqué.')
        result[key]=value
    return result


def no_constant(value):
    raise ValueError('Constante JSON non valide.')


def manifest_record(raw,name,location):
    m=NAME.fullmatch(name)
    r=json.loads(raw,object_pairs_hook=unique_fields,parse_constant=no_constant)
    require(isinstance(r,dict) and type(r.get('schema')) is int and r['schema']==1 and
            r.get('operation_id')==m.group(1) and r.get('tool')==m.group(2) and
            r.get('file')==name and (r.get('location')==location or (location=='Journaux' and r.get('location')=='protected')) and
            type(r.get('limit_bytes')) is int and 0<r['limit_bytes']<=LIMITS[m.group(2)],
            'Manifeste non concordant.')
    return r


def regular_stat(fd,owner):
    st=os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and st.st_uid==owner and st.st_nlink==1 and not st.st_mode&0o022,
            'Archive source non protégée ou non ordinaire.')
    return st


def read_bound(fd,owner,limit,reserve):
    st=regular_stat(fd,owner)
    require(st.st_size<=limit,'Archive supérieure à la limite du protocole.')
    reserve(st.st_size+1)
    data=bytearray()
    while len(data)<=st.st_size:
        chunk=os.read(fd,min(65536,st.st_size+1-len(data)))
        if not chunk: break
        data.extend(chunk)
    after=regular_stat(fd,owner)
    require(len(data)==st.st_size and (st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
            (after.st_size,after.st_mtime_ns,after.st_ctime_ns),'Archive modifiée pendant la lecture.')
    return bytes(data)


def read_at(dfd,name,owner,limit,reserve):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
    try: return read_bound(fd,owner,limit,reserve)
    finally: os.close(fd)


def validated_final(raw,name,location,data):
    r=manifest_record(raw,name,location)
    stored,observed=r.get('stored_bytes'),r.get('observed_bytes')
    require(type(stored) is int and type(observed) is int and 0<=stored==len(data)<=r['limit_bytes'] and stored<=observed and
            r.get('sha256')==hashlib.sha256(data).hexdigest() and type(r.get('complete')) is bool and
            type(r.get('truncated')) is bool and r['truncated']==(observed>stored) and
            type(r.get('eof')) is bool and r.get('status')==('complete' if r['complete'] else 'partial') and
            (r.get('returncode') is None or type(r['returncode']) is int),
            'Taille, empreinte ou état du manifeste final non concordant.')
    if r['complete']:
        require(r['eof'] and stored==observed and not r.get('archive_error'), 'Complétude contradictoire.')
    return r


def recovery_record(name,location,data,final,raw,reason):
    m=NAME.fullmatch(name)
    return dict(schema=1,kind='mahal-recovered-tool-output',operation_id=m.group(1),tool=m.group(2),
                source_file=name,source_location=location,stored_bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
                complete=bool(final and final['complete']),status='complete' if final and final['complete'] else 'partial',
                observed_bytes=final['observed_bytes'] if final else None,returncode=final.get('returncode') if final else None,
                source_manifest_sha256=hashlib.sha256(raw).hexdigest() if raw is not None else None,
                final_manifest_verified=final is not None,reason=reason,
                qualification=None,limitations='Octets retrouvés uniquement ; aucun résultat de qualification ni reprise automatique.')


def recover_folder(source,owner,location,journals,guard,reserve,result,operation=None):
    try: dfd=open_dir(source,owner)
    except FileNotFoundError: return
    try:
        guard.fd(dfd)
        names=set()
        with os.scandir(dfd) as entries:
            for entry in entries:
                result['entries']+=1
                if result['entries']>RECOVERY_ENTRIES: raise RecoveryLimit('Limite d’inventaire atteinte.')
                name=entry.name
                for suffix in ('.started.json','.json'):
                    if name.endswith(suffix): name=name[:-len(suffix)]; break
                match=NAME.fullmatch(name)
                if match and (operation is None or match.group(1)==operation): names.add(name)
        for name in sorted(names):
            result['attempts']+=1
            if result['attempts']>RECOVERY_ATTEMPTS: raise RecoveryLimit('Limite des tentatives de récupération atteinte.')
            fd=None
            try:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
                regular_stat(fd,owner); guard.fd(fd,regular=True)
                try: fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
                except BlockingIOError:
                    result['active']+=1; continue
                raw=None; final=None; reason=None
                try:
                    raw=read_at(dfd,name+'.json',owner,MANIFEST_LIMIT,reserve)
                    manifest_record(raw,name,location)
                except FileNotFoundError: reason='Manifeste final absent ; fin non confirmée.'
                except (OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
                    reason='Manifeste final non vérifiable : '+str(exc)[:300]
                # Local successful exports already have their original pair.
                # Still validate the bytes; never claim an unverified copy.
                data=read_bound(fd,owner,LIMITS[NAME.fullmatch(name).group(2)],reserve)
                if reason is None:
                    try: final=validated_final(raw,name,location,data)
                    except (ValueError,TypeError,KeyError,RecursionError) as exc:
                        reason='Manifeste final non vérifiable : '+str(exc)[:300]
                if final is None:
                    try:
                        started=read_at(dfd,name+'.started.json',owner,MANIFEST_LIMIT,reserve)
                        manifest_record(started,name,location)
                    except (OSError,ValueError,TypeError,KeyError,RecursionError):
                        reason=(reason or '')+' Manifeste initial absent ou non vérifiable.'
                    # Pre-DEV27 captures have no advisory lock. Stable bytes
                    # can be copied, but completion is never asserted.
                    result['partial_archives']+=1
                elif location=='Journaux':
                    # The complete or explicitly partial local pair is intact.
                    result['already_present']+=1; continue
                else:
                    try:
                        local=open_dir(journals,os.geteuid())
                        try:
                            same_manifest=read_at(local,name+'.json',os.geteuid(),MANIFEST_LIMIT,reserve)
                            same_data=read_at(local,name,os.geteuid(),LIMITS[NAME.fullmatch(name).group(2)],reserve)
                            same=json.loads(same_manifest,object_pairs_hook=unique_fields,parse_constant=no_constant)==final
                            if same and same_data==data:
                                result['already_present']+=1; continue
                        finally: os.close(local)
                    except (OSError,ValueError,TypeError,RecursionError): pass
                    if not final['complete']: result['partial_archives']+=1
                r=recovery_record(name,location,data,final,raw,reason or 'Manifeste final vérifié ; export original absent ou différent.')
                digest=hashlib.sha256(json_bytes(r)).hexdigest()
                stem=name[:-4]+'_recovery_'+digest[:20]
                r['file']=stem+'.log'
                destination=journals/RECOVERY_FOLDER
                guard.tree(destination); destination.mkdir(mode=0o700,exist_ok=True)
                # Exclusive publication using a pinned, validated destination.
                export_bytes(destination,r['file'],data,guard=guard)
                export_bytes(destination,stem+'.json',json_bytes(r),guard=guard)
                result['recovered']+=1
            except RecoveryLimit: raise
            except (OSError,ValueError,RuntimeError,TypeError,KeyError,RecursionError) as exc:
                result['errors'].append(name+': '+str(exc)[:400])
            finally:
                if fd is not None: os.close(fd)
    finally: os.close(dfd)


def reconcile(engine, *, operation=None):
    """User-only startup/manual recovery. No privileged action, no USB I/O."""
    reports=engine.load_reports(); reports.require_user()
    if operation is not None: ident(operation)
    root=reports.ensure_folders(); guard=reports.require_storage(root); journals=root/'Journaux'
    result=dict(schema=1,entries=0,attempts=0,active=0,already_present=0,recovered=0,partial_archives=0,errors=[])
    reserve=recovery_budget(RECOVERY_BYTES)
    try:
        # Read only this UID's protected store. Validate both fixed parents.
        try:
            for parent in (engine.BASE,engine.BASE/PROTECTED):
                pfd=open_dir(parent,0)
                try: guard.fd(pfd)
                finally: os.close(pfd)
            recover_folder(engine.BASE/PROTECTED/str(os.getuid()),0,'protected',journals,guard,reserve,result,operation)
        except FileNotFoundError: pass
        except (OSError,ValueError,RuntimeError) as exc:
            if isinstance(exc,RecoveryLimit): raise
            result['errors'].append('Archives protégées : '+str(exc)[:400])
        recover_folder(journals,os.geteuid(),'Journaux',journals,guard,reserve,result,operation)
    except (OSError,ValueError,RuntimeError) as exc:
        result['errors'].append(str(exc)[:400])
    result['partial_scan']=bool(result['errors'] or result['active'])
    return result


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
            folder=self.root/'documents'/'Journaux';folder.mkdir(mode=0o700,parents=True)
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
            folder=self.root/'Journaux';folder.mkdir(mode=0o700);op=Mock(root=self.root,name='operation')
            # Complete only with an exit code, stable source and no omitted bytes.
            for i,(fat,size,complete) in enumerate([(dict(status='clean',returncode=0),3,True),(dict(status='interrupted',returncode=None),3,False),(dict(status='anomaly',returncode=1),10,False)]):
                op.name='operation'+str(i)
                with patch.dict(globals(),read_regular=Mock(return_value=(b'abc',size))):
                    r=export_engine_fsck(self.root,op,fat,'error')
                self.assertEqual(r['complete'],complete);self.assertEqual(r['stored_bytes'],3);self.assertEqual(r['observed_bytes'],size)
        def test_probe_exact_marker(self):
            b=b'bridge\x00\xff\r';r=inline_bytes(b,returncode=0);self.assertEqual(base64.b64decode(r['data_b64']),b);self.assertTrue(r['complete']);self.assertFalse(inline_bytes(b,truncated=True)['complete'])
        def recovery(self,source=None,location='Journaux',budget=RECOVERY_BYTES,operation=None):
            source=source or self.root
            result=dict(entries=0,attempts=0,active=0,already_present=0,recovered=0,partial_archives=0,errors=[])
            guard=Mock()
            recover_folder(source,os.geteuid(),location,self.root,guard,recovery_budget(budget),result,operation)
            return result
        def recovered(self):
            return [json.loads(p.read_bytes()) for p in (self.root/RECOVERY_FOLDER).glob('*.json')]
        def fake_fsck(self,code,script,**kw):
            import sys
            a=Capture(self.root,self.op,'fsck.fat',limit=kw.pop('capture_limit',None))
            real=subprocess.Popen
            def start(argv,**opts): return real([sys.executable,'-c',script],**opts)
            with patch.object(subprocess,'Popen',side_effect=start):
                result=a.collect_fsck(['/usr/sbin/fsck.fat','-n','/proc/self/fd/12'],(),dict(os.environ),**kw)
            self.assertEqual(result[0],code)
            return a,result
        def test_stream_real_pipe_exact_binary_nonzero(self):
            a,r=self.fake_fsck(7,"import os; os.write(1,b'raw\\r\\xff');os.write(2,b'err\\x00');raise SystemExit(7)")
            self.assertEqual((self.root/a.name).read_bytes(),b'raw\r\xfferr\x00')
            self.assertEqual(r[2],9);self.assertTrue(a.record['complete']);self.assertEqual(a.record['returncode'],7)
        def test_stream_overflow_is_partial(self):
            with self.assertRaisesRegex(RuntimeError,'excessive'):
                self.fake_fsck(0,"import os; os.write(1,b'0123456789')",limit=4,capture_limit=4)
            p=next(self.root.glob('*.log.json'));r=json.loads(p.read_bytes())
            self.assertFalse(r['complete']);self.assertEqual(r['stored_bytes'],4);self.assertGreater(r['observed_bytes'],4)
        def test_stream_boundary_stop_keeps_prefix(self):
            def check():
                logs=list(self.root.glob('*.log'))
                if logs and logs[0].stat().st_size: raise InterruptedError('stop')
            with self.assertRaisesRegex(InterruptedError,'stop'):
                self.fake_fsck(0,"import os,time;os.write(1,b'prefix');time.sleep(3)",check=check)
            p=next(self.root.glob('*.log.json'));r=json.loads(p.read_bytes())
            self.assertFalse(r['complete']);self.assertEqual((self.root/r['file']).read_bytes(),b'prefix')
        def test_stream_non_fsck_refused(self):
            a=self.capture()
            try:
                with self.assertRaises(ValueError): a.collect_fsck(['/usr/bin/mkfs.fat','-n','x'],(),dict(os.environ))
            finally: a.close()
        def test_sync_idle_prefix(self):
            a=self.capture();a.feed(b'abc');self.assertEqual(a.synced,0)
            with patch.object(time,'monotonic',return_value=a.last+6): a.sync_if_due()
            self.assertEqual(a.synced,3);a.close()
        def test_recover_active_skipped_and_abrupt_prefix(self):
            a=self.capture();a.feed(b'abc');self.assertEqual(self.recovery()['active'],1);self.assertEqual(self.recovered(),[])
            a.close();r=self.recovery();self.assertEqual(r['recovered'],1);self.assertEqual(r['errors'],[])
            record=self.recovered()[0];self.assertFalse(record['complete']);self.assertIsNone(record['returncode']);self.assertIsNone(record['observed_bytes']);self.assertIsNone(record['qualification'])
            self.assertEqual((self.root/RECOVERY_FOLDER/record['file']).read_bytes(),b'abc')
            self.assertEqual(self.recovery()['recovered'],1);self.assertEqual(len(self.recovered()),1)
            self.assertFalse((self.root/(a.name+'.json')).exists());self.assertEqual((self.root/a.name).read_bytes(),b'abc')
        def test_recover_real_killed_collector(self):
            import sys
            code="import runpy,sys,time;from pathlib import Path;m=runpy.run_path(sys.argv[1]);a=m['Capture'](Path(sys.argv[2]),'a'*32,'fsck.fat');a.feed(b'prefix');a.last-=6;a.sync_if_due();print('ready',flush=True);time.sleep(60)"
            proc=subprocess.Popen([sys.executable,'-c',code,str(Path(__file__).resolve()),str(self.root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                self.assertTrue(select.select([proc.stdout],[],[],5)[0]);self.assertEqual(proc.stdout.readline(),b'ready\n')
                self.assertEqual(self.recovery()['active'],1)
            finally:
                proc.kill();proc.communicate(timeout=5)
            self.assertEqual(self.recovery()['recovered'],1);r=self.recovered()[0]
            self.assertFalse(r['complete']);self.assertEqual((self.root/RECOVERY_FOLDER/r['file']).read_bytes(),b'prefix')
        def test_recover_valid_local_does_not_duplicate(self):
            a=self.capture();a.feed(b'abc');a.code=0;a.eof=True;a.finish()
            self.assertEqual(self.recovery()['already_present'],1);self.assertEqual(self.recovered(),[])
        def test_recover_protected_complete_and_matching_local(self):
            source=self.root/'source';source.mkdir(mode=0o700);a=Capture(source,self.op,'fsck.fat');a.record['location']='protected';a.feed(b'raw');a.code=1;a.eof=True;final=a.finish()
            result=self.recovery(source,'protected');self.assertEqual(result['recovered'],1,result)
            r=self.recovered()[0];self.assertTrue(r['complete']);self.assertEqual(r['returncode'],1);self.assertIsNone(r['qualification'])
            export_bytes(self.root,a.name,b'raw');export_bytes(self.root,a.name+'.json',json_bytes(final))
            self.assertEqual(self.recovery(source,'protected')['already_present'],1)
            self.assertEqual(self.recovery()['already_present'],1)
        def test_recover_conflicting_export_preserves_original(self):
            source=self.root/'source';source.mkdir(mode=0o700);a=Capture(source,self.op,'fsck.fat');a.record['location']='protected';a.feed(b'raw');a.code=0;a.eof=True;final=a.finish()
            export_bytes(self.root,a.name,b'wrong');export_bytes(self.root,a.name+'.json',json_bytes(final))
            self.assertEqual(self.recovery(source,'protected')['recovered'],1)
            self.assertEqual((self.root/a.name).read_bytes(),b'wrong');self.assertEqual((source/a.name).read_bytes(),b'raw')
        def test_recover_tampered_final_is_partial(self):
            a=self.capture();a.feed(b'abc');a.eof=True;a.code=0;a.finish();(self.root/a.name).write_bytes(b'bad')
            result=self.recovery();self.assertEqual(result['recovered'],1,result);r=self.recovered()[0]
            self.assertFalse(r['complete']);self.assertFalse(r['final_manifest_verified']);self.assertIsNone(r['returncode'])
        def test_recover_duplicate_fields_no_authority(self):
            a=self.capture();a.feed(b'abc');a.close();(self.root/(a.name+'.json')).write_text('{"schema":1,"schema":1}')
            self.assertEqual(self.recovery()['recovered'],1);self.assertFalse(self.recovered()[0]['complete'])
        def test_recover_symlink_and_fifo_rejected(self):
            name=f'{self.op}_f3read_{"b"*32}.log';(self.root/name).symlink_to('/dev/null')
            os.mkfifo(self.root/f'{self.op}_f3read_{"c"*32}.log')
            r=self.recovery();self.assertEqual(len(r['errors']),2);self.assertEqual(self.recovered(),[])
        def test_recover_budget_and_exact_id(self):
            a=self.capture();a.feed(b'abc');a.close()
            b=Capture(self.root,'b'*32,'f3read');b.feed(b'other');b.close()
            self.assertEqual(self.recovery(operation=self.op)['attempts'],1)
            with self.assertRaises(RecoveryLimit): self.recovery(budget=1)
        def test_atomic_export_failed_write_leaves_no_final(self):
            with patch.object(os,'write',side_effect=OSError('disk full')):
                with self.assertRaises(OSError): export_bytes(self.root,'new.log',b'abc')
            self.assertFalse((self.root/'new.log').exists());self.assertEqual(list(self.root.glob('.mahal-archive-*')),[])
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

"""Mahal DEV32: protected whole-disk RO observations, never write authorization.

Only an installed, pkexec-authorized supervisor can record a reading. The
worker reads the pinned block descriptor directly and hashes bytes; no raw
payload, user-supplied path, positive user declaration or imported report is
trusted as a measurement. A matched pair does not qualify future writes.
GPL-3.0-only.
"""
import contextlib
import errno
import fcntl
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import re
import signal
import stat
import struct
import sys
import time
import uuid

FOLDER = 'requalification-reads'
TYPE = 'mahal-requalification-read-v1'
CHUNK = 4 * 2**20
MAX_RECORD = 16384
ID = re.compile(r'[0-9a-f]{32}\Z')
HEX = re.compile(r'[0-9a-f]{64}\Z')
BOOT = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')
PORT = re.compile(r'[0-9]+-[0-9]+(?:\.[0-9]+)*\Z')
DISK = re.compile(r'/dev/sd[a-z]+\Z')
SEQ = re.compile(r'[0-9]{1,20}\Z')
SEVERE = {'instance_lost':'usb_instance_lost', 'instance_changed':'usb_instance_changed',
          'read_io':'target_raw_read_error', 'short_read':'target_raw_read_error'}
OTHER = {'unavailable','cancelled','power'}
IO_ERRNOS = frozenset((errno.EIO,errno.ENODEV,errno.ENXIO,errno.ESTALE,errno.ETIMEDOUT))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def valid(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def timestamp(v):
    return type(v) in (int,float) and math.isfinite(v) and 0 < v <= 253402300799


def canonical(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode('ascii')


def selection(engine, h, device, user):
    """Current explicit whole-disk selection; token binds it, not just /dev/sdX."""
    require(valid(DISK,device),'Sélectionner un disque USB entier /dev/sdX.')
    disks = [d for d in engine.disks() if d.get('path') == device]
    require(len(disks)==1,'Disque USB absent ou ambigu.')
    disk = disks[0]
    engine.check_disk(disk,user)
    expected = engine.identity(disk)
    support = engine.support_metadata(disk)
    identity = h.identity_fields(support)
    machine, boot, port = engine.history_machine(),engine.boot_id(),support.get('usb_port')
    require(h.identity_key(identity) is not None and type(identity.get('capacity_bytes')) is int and
            identity['capacity_bytes']>0 and identity['capacity_bytes']==expected.get('size'),
            'Identité matérielle complète et capacité concordante requises.')
    require(valid(HEX,machine) and valid(BOOT,boot) and valid(PORT,port) and valid(SEQ,expected.get('diskseq')),
            'Machine, démarrage, chemin USB ou instance non vérifiable.')
    require(engine.identity(disk)==expected,'Instance modifiée pendant la sélection.')
    return dict(schema=1,disk=expected,identity=identity,machine=machine,boot_id=boot,port=port)


def token(selected):
    return hashlib.sha256(canonical(selected)).hexdigest()


def check_selection(engine,h,selected,user):
    # Full existing safety boundary: no holders, mount, swap, or ambiguous LUN.
    raw=engine.load_raw_integrity()
    raw.check_target(engine,selected['disk'],user)
    require(selection(engine,h,selected['disk']['path'],user)==selected,
            'Identité du support, port ou instance modifiés.')


def open_ro(engine,h,selected,user):
    require(struct.calcsize('P')==8 and hasattr(os,'O_DIRECT') and hasattr(os,'preadv'),
            'Linux 64 bits, O_DIRECT et preadv requis.')
    check_selection(engine,h,selected,user)
    fd=os.open(selected['disk']['path'],os.O_RDONLY|os.O_EXCL|os.O_DIRECT|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        raw=engine.load_raw_integrity()
        size,sector=raw.geometry(fd,selected['disk'])
        check_selection(engine,h,selected,user)
        require(raw.geometry(fd,selected['disk'])==(size,sector),'Géométrie modifiée.')
        return fd,size,sector
    except BaseException:
        os.close(fd)
        raise


class Stop(RuntimeError):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)


def read_all(fd,size,sector,check,progress,*,chunk=CHUNK,read=os.preadv):
    """Only a complete, aligned, checked O_DIRECT read produces a digest."""
    flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    require(flags&os.O_ACCMODE==os.O_RDONLY and flags&os.O_DIRECT,'Descripteur RO O_DIRECT requis.')
    require(type(size) is int and type(sector) is int and sector in (512,4096) and size>0 and
            size%sector==0 and type(chunk) is int and chunk>0 and chunk<=CHUNK and chunk%sector==0,
            'Géométrie de lecture invalide.')
    digest=hashlib.sha256()
    done=0
    try:
        with mmap.mmap(-1,chunk) as buf, memoryview(buf) as view:
            for offset in range(0,size,chunk):
                check()
                n=min(chunk,size-offset)
                with view[:n] as block:
                    try:
                        actual=read(fd,[block],offset)
                    except OSError as exc:
                        raise Stop('read_io' if exc.errno in IO_ERRNOS else 'unavailable',
                                   'Lecture bloc à '+str(offset)+' : '+str(exc)) from exc
                    if actual!=n:
                        raise Stop('short_read','Lecture bloc courte à '+str(offset)+'.')
                    digest.update(block)
                done+=n
                progress(done)
        check(final=True)
    except (Stop, OSError, ValueError, RuntimeError) as exc:
        return dict(status='interrupted' if isinstance(exc,Stop) and exc.code in ('cancelled','power') else 'error',
                    read_bytes=done,sha256=None,code=exc.code if isinstance(exc,Stop) else 'unavailable',
                    message=(str(exc) or type(exc).__name__)[:1024])
    return dict(status='complete',read_bytes=done,sha256=digest.hexdigest(),code=None,
                message='Lecture intégrale terminée ; empreinte des octets observés, pas de qualification en écriture.')


def initial_record(engine,uid,selected,size,sector):
    return dict(schema=1,type=TYPE,id=uuid.uuid4().hex,uid=uid,identity=selected['identity'],
                machine=selected['machine'],boot_id=selected['boot_id'],port=selected['port'],
                diskseq=selected['disk']['diskseq'],kernel=os.uname().release,version=engine.VERSION,
                capacity_bytes=size,sector_bytes=sector,started=time.time(),finished=None,
                status='started',read_bytes=0,sha256=None,code=None,message='Lecture protégée commencée.')


def validate_record(h,r,name,uid):
    keys={'schema','type','id','uid','identity','machine','boot_id','port','diskseq','kernel','version',
          'capacity_bytes','sector_bytes','started','finished','status','read_bytes','sha256','code','message'}
    require(isinstance(r,dict) and set(r)==keys and type(r['schema']) is int and r['schema']==1 and r['type']==TYPE and
            valid(ID,r['id']) and r['id']+'.json'==name and type(uid) is int and uid>0 and type(r['uid']) is int and r['uid']==uid,
            'Schéma ou identifiant de lecture protégée invalide.')
    i=h.identity_fields(r['identity'])
    require(i==r['identity'] and h.identity_key(i) is not None,'Identité de lecture protégée incomplète.')
    n,s,done=r['capacity_bytes'],r['sector_bytes'],r['read_bytes']
    require(type(n) is int and 0<n<2**63 and n==i['capacity_bytes'] and type(s) is int and s in (512,4096) and n%s==0 and
            type(done) is int and 0<=done<=n and done%s==0,'Compteurs de lecture protégée incohérents.')
    require(valid(HEX,r['machine']) and valid(BOOT,r['boot_id']) and valid(PORT,r['port']) and valid(SEQ,r['diskseq']),
            'Instance ou environnement de lecture non vérifiable.')
    require(all(isinstance(r[k],str) and 0<len(r[k])<=lim for k,lim in [('kernel',256),('version',128),('message',1024)]),
            'Métadonnées de lecture invalides.')
    require(timestamp(r['started']),'Date initiale invalide.')
    status=r['status']
    require(status in ('started','complete','interrupted','error'),'État de lecture inconnu.')
    if status=='started':
        require(r['finished'] is None and r['sha256'] is None and r['code'] is None and done==0,'Reçu initial contradictoire.')
    else:
        require(timestamp(r['finished']) and r['finished']>=r['started'],'Date finale incohérente.')
        if status=='complete':
            require(done==n and valid(HEX,r['sha256']) and r['code'] is None,'Lecture complète non démontrée.')
        else:
            require(r['sha256'] is None and r['code'] in SEVERE.keys()|OTHER and
                    (status=='interrupted')==(r['code'] in ('cancelled','power')),
                    'Lecture incomplète contradictoire.')
    return r


def row(h,r,name,uid):
    validate_record(h,r,name,uid)
    status=r['status']; code=r['code']; i=r['identity']
    if code in SEVERE:
        observations=[dict(axis='stability',outcome='negative',text='Lecture bloc protégée interrompue par une erreur d’accès ou d’instance ; cause non isolée.')]
        alerts=[SEVERE[code]]
    elif status=='complete':
        # Even two matching full reads are not a qualification of flash writes.
        observations=[dict(axis='stability',outcome='positive',text='Lecture bloc intégrale RO achevée ; empreinte observée, sans référence de contenu ni qualification en écriture.')]
        alerts=[]
    else:
        observations=[dict(axis='stability',outcome='warning',text='Lecture bloc protégée non aboutie ; aucune conclusion de conformité.')]
        alerts=[]
    return dict(id=r['id'],kind='requalification-lecture',status={'started':'interrupted','complete':'success','error':'error','interrupted':'interrupted'}[status],
                date=r['started'],updated=r['finished'],identity=i,group=h.identity_key(i),
                observations=observations,alert_codes=alerts,operation_warning=status!='complete',
                provenance='lecture directe système protégée',sources=['lecture protégée '+r['id']],
                model_label=i['model'],machine=r['machine'],kernel=r['kernel'],version=r['version'],port=r['port'],link_mbps=None,
                scope='disque entier, lecture seule O_DIRECT',expected_bytes=r['capacity_bytes'],tested_bytes=r['read_bytes'],
                message=r['message'],requalification_read=dict(r))


def read_rows(h,root_fd,owner,uid,reserve,max_records,*,folder=FOLDER,row_factory=None):
    if row_factory is None: row_factory=row
    rows,errors,n=[],[],0
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    try:
        dfd=os.open(folder,flags,dir_fd=root_fd)
    except FileNotFoundError:
        return rows,errors,n
    except OSError as exc:
        return rows,[str(exc)],n
    try:
        st=os.fstat(dfd)
        require(st.st_uid==owner and not st.st_mode&0o022,'Dossier de lectures non protégé.')
        for name in h.bounded_protected_names(dfd):
            if not name.endswith('.json') or not valid(ID,name[:-5]):
                continue
            n+=1
            if n>max_records:
                errors.append('Limite des lectures protégées atteinte.');break
            try:
                # Reuse the same aggregate history budget. No user paths, links,
                # FIFOs, mutable records, nonfinite JSON or duplicate keys.
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
                with os.fdopen(fd,'rb') as f:
                    before=os.fstat(f.fileno())
                    require(stat.S_ISREG(before.st_mode) and before.st_uid==owner and not before.st_mode&0o022 and
                            before.st_nlink==1 and 0<before.st_size<=MAX_RECORD,'Lecture protégée non sûre ou trop volumineuse.')
                    reserve(before.st_size+1);data=f.read(before.st_size+1);after=os.fstat(f.fileno())
                    current=os.stat(name,dir_fd=dfd,follow_symlinks=False)
                def signature(s):
                    return s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns
                require(signature(before)==signature(after)==signature(current) and len(data)==before.st_size,'Lecture protégée modifiée pendant la consultation.')
                def reject(_): raise ValueError('Constante JSON non autorisée.')
                value=json.loads(data.decode('utf-8'),object_pairs_hook=h.unique_archive_fields,parse_constant=reject)
                rows.append(row_factory(h,value,name,uid))
            except h.ArchiveScanLimit:
                errors.append('Budget des lectures protégées atteint.');break
            except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as exc:
                errors.append(name+': '+str(exc)[:300])
    except (OSError,ValueError,h.ArchiveScanLimit) as exc:
        errors.append(str(exc))
    finally:
        os.close(dfd)
    return rows,errors,n


def assessment(h,history,identity):
    """Compare only two latest protected reads, never cherry-pick a good pair."""
    gate=h.selection_assessment(history,identity,'resume')
    key=h.identity_key(identity)
    exact=next((g for g in history.get('groups',[]) if g.get('id')==key and g.get('identity')==identity),None)
    rows=(exact or {}).get('records') or []
    negatives=[r for r in rows if any(o['outcome']=='negative' and o['axis'] in h.SEVERE_AXES for o in r['observations'])]
    dated=[max(v for v in (r.get('date'),r.get('updated')) if timestamp(v))
           for r in negatives if any(timestamp(v) for v in (r.get('date'),r.get('updated')))]
    last_negative=max(dated,default=None)
    reads=[r['requalification_read'] for r in rows if r.get('provenance')=='lecture directe système protégée' and
           isinstance(r.get('requalification_read'),dict)]
    # A running/incomplete record is sorted by start; never replace it with an older good pair.
    reads.sort(key=lambda r:(r['started'],r['id']),reverse=True)
    status='measurements_needed'; pair=[]
    if gate['protected_partial'] or gate['partial']:
        status='history_partial'
    elif gate['ambiguous'] or gate['related_unassigned'] or key is None:
        status='identity_ambiguous'
    elif len(dated)!=len(negatives):
        status='incident_date_unknown'
    elif reads and reads[0]['status']!='complete':
        status='latest_incomplete'
    elif len(reads)>=2:
        a,b=reads[:2];pair=[a['id'],b['id']]
        if b['status']!='complete': status='latest_incomplete'
        elif last_negative is not None and min(a['started'],b['started'])<=last_negative: status='new_reads_needed'
        elif b['finished']>a['started']: status='chronology_unconfirmed'
        elif a['machine']!=b['machine'] or a['boot_id']!=b['boot_id']: status='same_boot_required'
        elif a['diskseq']==b['diskseq'] or a['port']==b['port']: status='distinct_instance_and_path_required'
        elif (a['capacity_bytes'],a['sector_bytes'])!=(b['capacity_bytes'],b['sector_bytes']): status='geometry_changed'
        elif a['sha256']!=b['sha256']: status='different_observed_bytes'
        else: status='matching_two_reads'
    return dict(schema=1,status=status,identity=identity,protected_gate=gate,write_authorization=False,
                severe_records=len(negatives),last_dated_negative=last_negative,read_count=len(reads),
                recent_reads=reads[:12],comparison_ids=pair,
                limits=['Aucune levée de blocage de déploiement, même si deux empreintes concordent.',
                        'Deux lectures intégrales concordantes ne prouvent ni le contenu attendu, ni l’intégrité après écriture, ni la capacité réelle.',
                        'Comparer sans modifier le contenu entre les lectures ; une différence ne prouve pas une corruption.',
                        'Même démarrage et machine, diskseq distincts, chemins USB distincts ; les chemins noyau ne prouvent pas deux connecteurs physiques.',
                        'Les imports et autres postes ne fournissent pas de preuve positive authentifiée par ce superviseur.'])


def plan(engine,device):
    require(os.geteuid()!=0,'Consulter sans sudo.')
    uid=os.getuid();h=engine.load_qualification_history()
    selected=selection(engine,h,device,engine.pwd.getpwuid(uid).pw_name)
    history=h.protected_history(engine.user_dir(uid))
    result=assessment(h,history,selected['identity'])
    result.update(selection=selected,confirmation_token=token(selected))
    return result


def supervise(engine,device,confirmation):
    uid=engine.auth_uid()
    require(engine.installed_location() and os.geteuid()==0,'Lecture réservée au superviseur installé autorisé par pkexec.')
    require(valid(DISK,device) and valid(HEX,confirmation),'Disque entier et jeton de sélection requis.')
    gid=engine.prepare_launch(uid);user=engine.pwd.getpwuid(uid).pw_name;h=engine.load_qualification_history()
    lock=os.open(engine.BASE/'launch.lock',os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(lock)
        require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o022 and st.st_nlink==1,'Verrou système non sûr.')
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Une opération ou mise à jour Mahal est déjà en cours.')
        engine.ensure_idle()
        selected=selection(engine,h,device,user)
        require(token(selected)==confirmation,'Sélection modifiée ; recalculer le jeton sans sudo.')
        def ac():
            p=engine.power_snapshot()
            if p.get('source')!='ac' or p.get('source_quality')!='confirmed':
                raise Stop('power','Lecture arrêtée/refusée : secteur confirmé requis.')
        ac();engine.require_system_storage(uid)
        folder=engine.user_dir(uid)/FOLDER
        engine.load_storage_guard().Guard().directory(folder)
        engine.protected_dir(folder,0o750,gid)
        engine.fsync_dir(folder.parent)
        fd,size,sector=open_ro(engine,h,selected,user)
        try:
            r=initial_record(engine,uid,selected,size,sector);path=folder/(r['id']+'.json')
            require(not os.path.lexists(path),'Identifiant de lecture déjà utilisé.')
            def save():
                validate_record(h,r,path.name,uid)
                require(len(canonical(r))<=MAX_RECORD,'Reçu de lecture trop volumineux.')
                engine.require_system_storage(uid);engine.load_storage_guard().Guard().directory(folder)
                engine.atomic_json(path,r,0o640,gid)
            save() # durable before any full scan; never a false successful result after a crash
            stopped=False
            def stop(*_):
                nonlocal stopped
                stopped=True
            previous={}
            try:
                for sig in (signal.SIGINT,signal.SIGTERM): previous[sig]=signal.signal(sig,stop)
                last=[-math.inf];last_print=[-math.inf];start=time.monotonic()
                raw=engine.load_raw_integrity()
                def check(final=False):
                    if stopped: raise Stop('cancelled','Annulation coopérative demandée.')
                    require(raw.geometry(fd,selected['disk'])==(size,sector),'Géométrie bloc modifiée.')
                    now=time.monotonic()
                    if final or now-last[0]>=2:
                        ac();check_selection(engine,h,selected,user)
                        last[0]=now
                def progress(n):
                    now=time.monotonic()
                    if n==size or now-last_print[0]>=2:
                        print(f'Lecture RO : {n}/{size} octets ({100*n/size:.1f} %) ; {n/max(.001,now-start)/2**20:.1f} Mio/s',file=sys.stderr,flush=True)
                        last_print[0]=now
                result=read_all(fd,size,sector,check,progress)
                # Observe the actual selected instance before releasing the fd;
                # a normal cancellation/power stop is not itself a USB incident.
                if result['status']=='error':
                    observation=engine.observe_usb_instance(selected['disk'])
                    code={'absent':'instance_lost','changed':'instance_changed'}.get(observation['state'])
                    if code:
                        result.update(code=code,message=(result['message']+' | '+observation['reason'])[:1024])
                if stopped and result['status']=='complete':
                    result.update(status='interrupted',sha256=None,code='cancelled',message='Annulation avant validation finale.')
                r.update(result,finished=time.time());save()
            finally:
                for sig,handler in previous.items(): signal.signal(sig,handler)
        finally:
            os.close(fd)
        print(json.dumps(r,ensure_ascii=True,indent=2,allow_nan=False))
        return 0 if r['status']=='complete' else 1
    finally:
        os.close(lock)


def self_test(h):
    import tempfile
    import unittest
    from unittest.mock import Mock, patch
    class Tests(unittest.TestCase):
        def setUp(self):
            self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
            self.uid=1000
            self.identity=h.identity_fields(dict(model='Test',capacity_bytes=4096,serial='SERIAL-A',usb_serial='USB-A',vid='1234',pid='5678'))
            self.base=dict(schema=1,type=TYPE,id='a'*32,uid=self.uid,identity=self.identity,machine='b'*64,
                           boot_id='12345678-1234-1234-1234-123456789abc',port='2-1',diskseq='7',kernel='test',version='test',
                           capacity_bytes=4096,sector_bytes=512,started=10.,finished=11.,status='complete',
                           read_bytes=4096,sha256='c'*64,code=None,message='test')
        def r(self,**kw): return dict(self.base,**kw)
        def rows(self,*records): return [row(h,r,r['id']+'.json',self.uid) for r in records]
        def history(self,rows,**kw):
            groups,unassigned=h.group_rows(rows)
            return dict(groups=groups,unassigned=unassigned,**kw)
        def pair(self,**kw):
            b=self.r(id='d'*32,port='2-2',diskseq='8',started=20.,finished=21.)
            b.update(kw);return self.rows(self.base,b)
        def test_pair_never_authorizes(self):
            r=assessment(h,self.history(self.pair()),self.identity)
            self.assertEqual(r['status'],'matching_two_reads');self.assertFalse(r['write_authorization'])
        def test_same_port_or_instance_refused(self):
            for kw in [dict(port='2-1'),dict(diskseq='7')]:
                self.assertEqual(assessment(h,self.history(self.pair(**kw)),self.identity)['status'],'distinct_instance_and_path_required')
        def test_other_boot_or_machine_not_proof(self):
            for kw in [dict(boot_id='22345678-1234-1234-1234-123456789abc'),dict(machine='e'*64)]:
                self.assertEqual(assessment(h,self.history(self.pair(**kw)),self.identity)['status'],'same_boot_required')
        def test_difference_not_automatically_corruption(self):
            r=assessment(h,self.history(self.pair(sha256='f'*64)),self.identity)
            self.assertEqual(r['status'],'different_observed_bytes');self.assertFalse(r['protected_gate']['blocked'])
        def test_newest_incomplete_not_hidden(self):
            a=self.r(id='f'*32,status='started',started=30.,finished=None,read_bytes=0,sha256=None)
            r=assessment(h,self.history(self.pair()+self.rows(a)),self.identity)
            self.assertEqual(r['status'],'latest_incomplete')
        def test_no_lift_after_prior_incident(self):
            a=self.r(id='f'*32,status='error',code='read_io',read_bytes=512,sha256=None,started=1.,finished=2.)
            r=assessment(h,self.history(self.pair()+self.rows(a)),self.identity)
            self.assertEqual(r['status'],'matching_two_reads');self.assertTrue(r['protected_gate']['blocked']);self.assertFalse(r['write_authorization'])
        def test_partial_blocks(self):
            r=assessment(h,self.history(self.pair(),protected_partial=True),self.identity)
            self.assertEqual(r['status'],'history_partial');self.assertTrue(r['protected_gate']['blocked'])
        def test_new_incident_invalidates_old_reads(self):
            a=self.r(id='f'*32,status='error',code='instance_lost',read_bytes=0,sha256=None,started=15.,finished=16.)
            self.assertEqual(assessment(h,self.history(self.pair()+self.rows(a)),self.identity)['status'],'latest_incomplete')
            event=self.rows(a)[0];event.pop('requalification_read')
            self.assertEqual(assessment(h,self.history(self.pair()+[event]),self.identity)['status'],'new_reads_needed')
        def test_bad_record(self):
            for kw in [dict(read_bytes=512),dict(sha256=None),dict(capacity_bytes=8192),dict(uid=1001),dict(code='read_io'),dict(started=float('nan')),dict(finished=9.)]:
                with self.assertRaises(ValueError): self.rows(self.r(**kw))
        def test_start_no_positive_and_error_severe(self):
            a=self.r(status='started',finished=None,read_bytes=0,sha256=None)
            self.assertEqual(self.rows(a)[0]['observations'][0]['outcome'],'warning')
            for code in SEVERE:
                r=self.rows(self.r(status='error',read_bytes=512,sha256=None,code=code))[0]
                self.assertEqual(r['observations'][0]['outcome'],'negative')
                self.assertTrue(h.selection_assessment(self.history([r]),self.identity,'resume')['blocked'])
        def test_read_only_and_exact_bytes(self):
            data=b'Q'*4096; calls=[]
            def read(fd,views,offset):
                views[0][:]=data[offset:offset+len(views[0])];return len(views[0])
            with patch.object(fcntl,'fcntl',return_value=os.O_RDONLY|os.O_DIRECT):
                r=read_all(7,4096,512,lambda final=False:None,calls.append,chunk=1024,read=read)
            self.assertEqual(r['sha256'],hashlib.sha256(data).hexdigest());self.assertEqual(calls[-1],4096)
            with patch.object(fcntl,'fcntl',return_value=os.O_RDWR|os.O_DIRECT):
                with self.assertRaises(ValueError): read_all(7,4096,512,Mock(),Mock(),read=read)
        def test_short_and_io_never_digest(self):
            for reader,code in [(Mock(return_value=1),'short_read'),(Mock(side_effect=OSError(errno.EIO,'EIO')),'read_io'),(Mock(side_effect=OSError(errno.EINVAL,'EINVAL')),'unavailable')]:
                with patch.object(fcntl,'fcntl',return_value=os.O_DIRECT):
                    r=read_all(7,4096,512,Mock(),Mock(),read=reader)
                self.assertEqual(r['code'],code);self.assertIsNone(r['sha256']);self.assertEqual(r['read_bytes'],0)
        def test_cancel_before_read(self):
            reader=Mock()
            with patch.object(fcntl,'fcntl',return_value=os.O_DIRECT):
                r=read_all(7,4096,512,Mock(side_effect=Stop('cancelled','stop')),Mock(),read=reader)
            self.assertEqual(r['status'],'interrupted');reader.assert_not_called()
        def test_final_check_required(self):
            def check(final=False):
                if final: raise Stop('power','no AC')
            with patch.object(fcntl,'fcntl',return_value=os.O_DIRECT):
                r=read_all(7,4096,512,check,Mock(),read=Mock(return_value=4096))
            self.assertEqual(r['status'],'interrupted');self.assertEqual(r['read_bytes'],4096);self.assertIsNone(r['sha256'])
        def test_open_never_rw_and_closes_on_failure(self):
            engine=Mock();h1=Mock();s={'disk':{'path':'/dev/sdz'}}
            engine.load_raw_integrity.return_value.geometry.return_value=(4096,512)
            with patch(__name__+'.check_selection'),patch.object(os,'open',return_value=9) as op,patch.object(os,'close') as close:
                self.assertEqual(open_ro(engine,h1,s,'test'),(9,4096,512))
                flags=op.call_args.args[1];self.assertEqual(flags&os.O_ACCMODE,os.O_RDONLY)
                self.assertTrue(flags&os.O_DIRECT and flags&os.O_EXCL and flags&os.O_NOFOLLOW)
                engine.load_raw_integrity.return_value.geometry.side_effect=OSError('bad')
                with self.assertRaises(OSError): open_ro(engine,h1,s,'test')
                close.assert_called_once_with(9)
        def test_read_rows_budget_and_protection(self):
            folder=self.root/FOLDER;folder.mkdir(mode=0o700);p=folder/(self.base['id']+'.json');p.write_bytes(canonical(self.base));p.chmod(0o600)
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,fd)
            rows,err,n=read_rows(h,fd,os.getuid(),self.uid,h.reserve_reader(MAX_RECORD),10)
            self.assertEqual((len(rows),err,n),(1,[],1))
            self.assertTrue(read_rows(h,fd,os.getuid(),self.uid,h.reserve_reader(1),10)[1])
            p.chmod(0o666);self.assertTrue(read_rows(h,fd,os.getuid(),self.uid,h.reserve_reader(MAX_RECORD),10)[1])
        def test_symlink_duplicate_and_bad_nonfinite(self):
            folder=self.root/FOLDER;folder.mkdir(mode=0o700);p=folder/(self.base['id']+'.json');outside=self.root/'outside';outside.write_bytes(canonical(self.base));p.symlink_to(outside)
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,fd)
            self.assertTrue(read_rows(h,fd,os.getuid(),self.uid,h.reserve_reader(MAX_RECORD),10)[1]);p.unlink()
            for payload in [b'{"schema":1,"schema":1}',b'{"started":NaN}']:
                p.write_bytes(payload);p.chmod(0o600)
                self.assertTrue(read_rows(h,fd,os.getuid(),self.uid,h.reserve_reader(MAX_RECORD),10)[1])
        def supervisor_fixture(self):
            engine=Mock();engine.auth_uid.return_value=self.uid;engine.installed_location.return_value=True
            engine.prepare_launch.return_value=1000;engine.BASE=self.root;engine.VERSION='test'
            root=self.root/'1000';root.mkdir(mode=0o700,exist_ok=True)
            engine.user_dir.return_value=root;engine.load_qualification_history.return_value=h
            engine.pwd.getpwuid.return_value.pw_name='test'
            engine.power_snapshot.return_value=dict(source='ac',source_quality='confirmed')
            engine.protected_dir.side_effect=lambda p,*args:p.mkdir(mode=0o700,exist_ok=True)
            selected=dict(schema=1,disk=dict(path='/dev/sdz',size=4096,diskseq='7'),identity=self.identity,
                          machine=self.base['machine'],boot_id=self.base['boot_id'],port=self.base['port'])
            return engine,selected
        def test_supervisor_token_and_power_refusals(self):
            e,s=self.supervisor_fixture()
            with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)), \
                    patch(__name__+'.selection',return_value=s),patch(__name__+'.open_ro') as opened:
                with self.assertRaisesRegex(ValueError,'Sélection modifiée'): supervise(e,'/dev/sdz','f'*64)
                e.power_snapshot.return_value=dict(source='battery',source_quality='confirmed')
                with self.assertRaisesRegex(Stop,'secteur confirmé'): supervise(e,'/dev/sdz',token(s))
                opened.assert_not_called();e.atomic_json.assert_not_called()
        def test_supervisor_active_lock_refuses_before_read(self):
            e,s=self.supervisor_fixture()
            fd=os.open(self.root/'launch.lock',os.O_CREAT|os.O_RDONLY,0o600);self.addCleanup(os.close,fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)), \
                    patch(__name__+'.open_ro') as opened:
                with self.assertRaisesRegex(RuntimeError,'déjà en cours'): supervise(e,'/dev/sdz',token(s))
                opened.assert_not_called();e.ensure_idle.assert_not_called()
        def test_supervisor_receipt_before_read_and_negative_preserved(self):
            e,s=self.supervisor_fixture();saved=[]
            def save(path,value,*args): saved.append((path,dict(value)))
            e.atomic_json.side_effect=save
            e.observe_usb_instance.return_value=dict(state='absent',reason='instance absente')
            def read(*args):
                self.assertEqual(len(saved),1);self.assertEqual(saved[0][1]['status'],'started')
                self.assertIsNone(saved[0][1]['sha256'])
                return dict(status='error',code='read_io',read_bytes=512,sha256=None,message='EIO')
            fd=os.open('/dev/null',os.O_RDONLY)
            with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)), \
                    patch(__name__+'.selection',return_value=s),patch(__name__+'.open_ro',return_value=(fd,4096,512)), \
                    patch(__name__+'.read_all',side_effect=read),patch('builtins.print'):
                self.assertEqual(supervise(e,'/dev/sdz',token(s)),1)
            self.assertEqual(len(saved),2);self.assertEqual(saved[0][0],saved[1][0])
            self.assertEqual(saved[1][1]['code'],'instance_lost');self.assertIsNone(saved[1][1]['sha256'])
            self.assertEqual(self.rows(saved[1][1])[0]['observations'][0]['outcome'],'negative')
            with self.assertRaises(OSError): os.fstat(fd)
        def test_token_binds_port_and_instance(self):
            selected=dict(disk=dict(path='/dev/sdz',diskseq='1'),port='2-1')
            self.assertNotEqual(token(selected),token(dict(selected,port='2-2')))
            self.assertNotEqual(token(selected),token(dict(selected,disk=dict(path='/dev/sdz',diskseq='2'))))
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

def load_write():
    import importlib.util
    name='mahal_requalification_write'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('requalification_write.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]

def load_persistence():
    import importlib.util
    name='mahal_requalification_persistence'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('requalification_persistence.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]

def load_decision():
    import importlib.util
    name='mahal_requalification_decision'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('requalification_decision.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]

def load_derogation():
    import importlib.util
    name='mahal_requalification_derogation'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('requalification_derogation.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]

def load_grant():
    import importlib.util
    name='mahal_requalification_grant'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('requalification_grant.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]

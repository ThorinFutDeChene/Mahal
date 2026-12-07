"""Mahal supervised USB incident receipts (GPL-3.0-only).

A receipt is not an authenticated measurement. The supervisor binds the
kernel-observed target to a bounded one-shot declaration of its unprivileged
worker. Only conservative incidents can inhibit deployment; no positive
qualification, user archive, imported reference or arbitrary path is trusted.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
import uuid

FOLDER = 'qualification-incidents'
TYPE = 'mahal-supervised-qualification-v1'
MAX_PACKET = 96 * 1024
MAX_RECORD = 32768
PROFILES = {'sequential','prolonged','small-files','f3-free-space','raw-full','f3probe'}
TERMINAL = {'success','error','cancelled','interrupted'}
CODES = {'hash_mismatch':'qualification','raw_loss':'qualification','f3_loss':'qualification',
         'capacity_deficit':'capacity','damaged':'capacity'}
MESSAGES = {'hash_mismatch':'Empreintes SHA-256 divergentes signalées pendant le benchmark.',
            'raw_loss':'Secteurs divergents signalés pendant le contrôle bloc intégral.',
            'f3_loss':'Pertes signalées dans les compteurs F3 relus par le superviseur.',
            'capacity_deficit':'Déficit de capacité estimée signalé par F3probe.',
            'damaged':'Support signalé endommagé par F3probe.'}
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
ID = re.compile(r'[0-9a-f]{32}\Z')


def require(ok,message):
    if not ok: raise ValueError(message)


def uint(v, upper=2**64-1):
    require(type(v) is int and 0<=v<=upper,'Compteur hors limites.')
    return v


def unique(pairs):
    out={}
    for key,v in pairs:
        require(key not in out,'Champ JSON dupliqué.');out[key]=v
    return out


def decode(data):
    def reject(_): raise ValueError('Constante JSON non autorisée.')
    return json.loads(data.decode('utf-8'),object_pairs_hook=unique,parse_constant=reject)


def encoded(data):
    return json.dumps(data,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode('ascii')


def project(report):
    """Only data necessary to evaluate an initial test, not its raw archive."""
    keys=('profile','status','disk','bytes','integrity','verdict','written_bytes','verified_bytes','ok_bytes','lost_bytes',
          'mismatched_sectors','sector_bytes','first_mismatch_offset','sync_ok','sync_confirmed','f3write_exit','f3read_exit',
          'corrupted_bytes','changed_bytes','overwritten_bytes','protocol','files','files_written','files_verified',
          'announced_bytes','probe_started','descriptor_bound','output_complete','returncode','tool_version')
    out={k:report[k] for k in keys if k in report}
    if isinstance(report.get('volume'),dict):
        out['volume']={k:report['volume'].get(k) for k in ('uuid','partuuid','capacity_bytes','filesystem')}
    if out.get('profile') in ('sequential','prolonged'):
        for k in ('write','read'):
            if isinstance(report.get(k),dict): out[k+'_sha256']=report[k].get('sha256')
    if out.get('profile')=='small-files' and isinstance(report.get('mismatch'),dict):
        out['mismatch']={k:report['mismatch'].get(k) for k in ('expected_sha256','actual_sha256','file_index','bytes')}
    if out.get('profile')=='f3-free-space':
        tail=report.get('f3read_output_tail')
        if isinstance(tail,str) and len(tail)<=128*1024:
            names=('Data OK:','Data LOST:','Corrupted:','Slightly changed:','Overwritten:')
            # Keep all counter lines, including duplicates. Do not repair syntax.
            out['f3_counters']='\n'.join(line for line in tail.split('\n') if line.lstrip().startswith(names))
        if isinstance(report.get('cold_transition'),dict):
            out['cold_transition']={k:report['cold_transition'].get(k) for k in ('unmounted','flush_confirmed','mounted_ro','fsck_exit','ok')}
    if out.get('profile')=='f3probe':
        out['raw_output']=report.get('raw_output');out['error_present']=bool(report.get('error'))
    return out


def evaluate(h, profile, expected, identity, volume, total, cold, r):
    """Negative-only, structural validation of the worker's declaration."""
    require(isinstance(r,dict) and r.get('profile')==profile and r.get('disk')==expected and r.get('status') in TERMINAL,
            'Résultat terminal, profil ou cible non concordants.')
    cap=uint(identity['capacity_bytes']); require(cap>0,'Capacité de la cible absente.')
    if volume is not None:
        require(r.get('volume')==volume,'Volume du résultat non concordant.')
    if profile=='raw-full':
        require(r.get('bytes')==cap and type(r.get('bytes')) is int,'Capacité bloc différente.')
        lost=uint(r.get('lost_bytes')); verified=uint(r.get('verified_bytes'),cap)
        if lost:
            sector=r.get('sector_bytes'); require(type(sector) is int and sector in (512,4096),'Secteur invalide.')
            require(uint(r.get('written_bytes'),cap)==cap and uint(r.get('ok_bytes'),cap)+lost==verified and
                    uint(r.get('mismatched_sectors'))*sector==lost and verified%sector==0 and
                    uint(r.get('first_mismatch_offset'),verified-1)%sector==0,'Compteurs bloc contradictoires.')
            return dict(code='raw_loss',tested_bytes=verified,lost_bytes=lost)
    elif profile=='f3-free-space':
        if r.get('f3_counters'):
            n=uint(r.get('bytes'),volume['capacity_bytes']);require(n>0,'Périmètre F3 vide.')
            values=h.load_reconnect().parse_f3_counters(r['f3_counters'],n)
            if values['lost_bytes']:
                require(all(type(r.get(k)) is int and r[k]==v for k,v in values.items()),'Compteurs F3 contradictoires.')
                require(uint(r.get('written_bytes'),n)==n and uint(r.get('verified_bytes'),n)==n and
                        r.get('sync_confirmed') is True and type(r.get('f3write_exit')) is int and r['f3write_exit']==0,
                        'Écriture initiale F3 non confirmée.')
                if cold:
                    t=r.get('cold_transition') or {};require(r.get('protocol')=='f3-cold-v1' and
                        all(t.get(k) is True for k in ('unmounted','flush_confirmed','mounted_ro','ok')) and
                        type(t.get('fsck_exit')) is int and t['fsck_exit']==0,'Transition à froid non confirmée.')
                return dict(code='f3_loss',tested_bytes=n,lost_bytes=values['lost_bytes'])
        require(not (r.get('integrity') is False or (type(r.get('lost_bytes')) is int and r['lost_bytes']>0)),
                'Perte F3 annoncée sans compteurs exploitables.')
    elif profile=='f3probe':
        if r.get('verdict') in ('capacity_deficit','damaged'):
            require(r.get('status')=='error' and r.get('announced_bytes')==cap and
                    all(r.get(k) is True for k in ('probe_started','descriptor_bound','output_complete','sync_ok')) and
                    r.get('error_present') is False and type(r.get('returncode')) is int and
                    type(r.get('sector_bytes')) is int and r['sector_bytes'] in (512,4096), 'F3probe non concluant.')
            p=h.load_probe();v=p.parse_output(r.get('raw_output'),cap,sector=r['sector_bytes'],returncode=r['returncode'],
                expected_version=r.get('tool_version'),target=p.MAGIC)
            require(v['verdict']==r['verdict'],'Verdict F3probe contradictoire.')
            return dict(code=v['verdict'],announced_bytes=cap,usable_bytes=uint(v['usable_bytes'],cap))
    elif r.get('integrity') is False:
        require(r.get('status')=='error' and type(total) is int and total>0 and uint(r.get('bytes'))==total,
                'Périmètre de benchmark contradictoire.')
        if profile=='small-files':
            m=r.get('mismatch') or {}; a,b=m.get('expected_sha256'),m.get('actual_sha256')
            require(uint(r.get('written_bytes'),total)==total and uint(r.get('files_written'))==uint(r.get('files')) and
                    uint(m.get('file_index'))==uint(r.get('files_verified'))<r['files'] and
                    0<uint(m.get('bytes'),total)<=total,'Divergence de petit fichier non documentée.')
        else: a,b=r.get('write_sha256'),r.get('read_sha256')
        require(isinstance(a,str) and isinstance(b,str) and HEX64.fullmatch(a) and HEX64.fullmatch(b) and a!=b,
                'Empreintes divergentes non documentées.')
        return dict(code='hash_mismatch',tested_bytes=total if profile!='small-files' else m['bytes'])
    return None


def volume_selection(engine,uid,request):
    user=engine.pwd.getpwuid(uid).pw_name
    disk,node,path=engine.selected_disk(request['path'],user)
    expected=engine.identity(disk)
    require(expected==request['disk'] and node['maj:min']==request['major_minor'] and
            node.get('uuid')==request['uuid'] and node.get('partuuid')==request['partuuid'],
            'Identité du volume de qualification modifiée.')
    records=engine.load_benchmark().mount_records(Path('/proc/self/mountinfo').read_text())
    matches=[r for r in records if r['major_minor']==node['maj:min'] and r['path']==path and r['root']=='/']
    require(len(matches)==1,'Montage du volume de qualification non vérifiable.')
    return expected,dict(uuid=node.get('uuid'),partuuid=node.get('partuuid'),capacity_bytes=node['size'],filesystem=matches[0]['filesystem'])


class Sink:
    """Child only: one nonblocking datagram on the inherited private channel."""
    def __init__(self, fd):
        self.sock=socket.socket(fileno=int(fd))
        try:
            require(self.sock.family==socket.AF_UNIX and self.sock.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_DGRAM,
                    'Canal de qualification invalide.')
            os.set_inheritable(self.sock.fileno(),False);self.sock.setblocking(False)
        except BaseException: self.sock.close();raise
    def __call__(self,event):
        if event.get('event')!='result' or self.sock is None: return
        s,self.sock=self.sock,None
        try:
            data=encoded(project(event['report']))
            require(len(data)<=MAX_PACKET,'Résultat de qualification trop volumineux.')
            require(s.send(data)==len(data),'Transmission de qualification incomplète.')
        except Exception as exc:
            print('Conservation système du résultat non confirmée : '+str(exc)[:300],file=sys.stderr,flush=True)
        finally: s.close()
    def close(self):
        if self.sock is not None: self.sock.close();self.sock=None


class Session:
    """Root-created receipt. Never uses the GUI's operation identifier as path."""
    def __init__(self, engine, uid, gid, profile, expected, *, volume=None, total=None, cold=False):
        require(os.geteuid()==0 and type(uid) is int and uid>0 and profile in PROFILES,'Superviseur non autorisé.')
        self.engine,self.gid,self.profile,self.expected,self.volume,self.total,self.cold=engine,gid,profile,expected,volume,total,cold
        h=engine.load_qualification_history();self.h=h
        disk=engine.current_disk(expected,engine.pwd.getpwuid(uid).pw_name)
        identity=h.identity_fields(engine.support_metadata(disk))
        require(type(expected.get('diskseq')) is str and expected['diskseq'].isdigit(),'Instance noyau requise pour la conservation protégée.')
        self.uid=uid
        engine.require_system_storage(uid)
        base=engine.protected_dir(engine.user_dir(uid),0o750,gid)
        self.folder=base/FOLDER;engine.load_storage_guard().Guard().directory(self.folder)
        engine.protected_dir(self.folder,0o750,gid)
        ident=uuid.uuid4().hex; self.path=self.folder/(ident+'.json')
        require(not os.path.lexists(self.path),'Identifiant système déjà utilisé.')
        self.record=dict(schema=1,type=TYPE,id=ident,uid=uid,profile=profile,identity=identity,started=time.time(),
                         state='started',finished=None,worker_rc=None,result_status=None,receipt_sha256=None,evidence=None)
        self.save()
        self.parent,self.child=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
        self.parent.setblocking(False)
    def save(self):
        self.engine.require_system_storage(self.uid)
        self.engine.load_storage_guard().Guard().directory(self.folder)
        self.engine.atomic_json(self.path,self.record,0o640,self.gid)
    def args(self,argv,fds): return list(argv)+[str(self.child.fileno())],tuple(fds)+(self.child.fileno(),)
    def child_closed(self): self.child.close()
    def finish(self,rc):
        self.record.update(state='unavailable',finished=time.time(),worker_rc=rc)
        try:
            data,anc,flags,_=self.parent.recvmsg(MAX_PACKET,0)
            require(not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) and bool(data),'Résultat tronqué.')
            try: self.parent.recvmsg(1,0)
            except BlockingIOError: pass
            else: raise ValueError('Plusieurs résultats sur le canal de qualification.')
            r=decode(data)
            evidence=evaluate(self.h,self.profile,self.expected,self.record['identity'],self.volume,self.total,self.cold,r)
            if evidence: evidence_valid(evidence,self.profile,self.record['identity']['capacity_bytes'])
            self.record.update(state='incident' if evidence else 'no_incident_reported',evidence=evidence,
                               result_status=r['status'],receipt_sha256=hashlib.sha256(data).hexdigest())
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,OverflowError,RecursionError) as exc:
            print('Reçu système non concluant : '+(str(exc) or type(exc).__name__)[:300],file=sys.stderr,flush=True)
        try: self.save()
        except Exception as exc:
            print('Historique système de qualification non confirmé : '+str(exc)[:300],file=sys.stderr,flush=True)
            return False
        return True
    def __enter__(self): return self
    def __exit__(self,*_): self.child.close();self.parent.close()


def run(engine,uid,gid,profile,expected,argv,fds,*,volume=None,total=None,cold=False):
    with Session(engine,uid,gid,profile,expected,volume=volume,total=total,cold=cold) as session:
        args,passed=session.args(argv,fds)
        # stdin, stdout and stderr stay exactly as before. No data pipe relay.
        try: rc=subprocess.run(args,pass_fds=passed,check=False).returncode
        except BaseException: session.child_closed();session.finish(None);raise
        session.child_closed();session.finish(rc);return rc


def evidence_valid(e,profile,cap):
    require(isinstance(e,dict) and e.get('code') in CODES,'Code incident inconnu.')
    code=e['code']
    if code in ('capacity_deficit','damaged'):
        require(profile=='f3probe' and set(e)=={'code','announced_bytes','usable_bytes'} and uint(e['announced_bytes'])==cap and
                uint(e['usable_bytes'],cap)<=cap and (0<e['usable_bytes']<cap if code=='capacity_deficit' else e['usable_bytes']==0),'Capacité incohérente.')
    elif code=='hash_mismatch':
        require(profile in ('sequential','prolonged','small-files') and set(e)=={'code','tested_bytes'} and 0<uint(e['tested_bytes'],cap)<=cap,'Benchmark incohérent.')
    else:
        require(profile==('raw-full' if code=='raw_loss' else 'f3-free-space') and set(e)=={'code','tested_bytes','lost_bytes'} and
                0<uint(e['lost_bytes'],cap)<=uint(e['tested_bytes'],cap) and e['lost_bytes']%512==0 and e['tested_bytes']%512==0,'Pertes incohérentes.')
    return code


def row(h,r,name,uid):
    require(isinstance(r,dict) and set(r)=={'schema','type','id','uid','profile','identity','started','state','finished','worker_rc','result_status','receipt_sha256','evidence'},'Schéma de reçu inconnu.')
    require(type(r['schema']) is int and r['schema']==1 and r['type']==TYPE and r['id']==name[:-5] and r['uid']==uid and type(r['uid']) is int and r['profile'] in PROFILES,'Identité de reçu incohérente.')
    i=h.identity_fields(r['identity']);require(i==r['identity'],'Identité matérielle non normalisée.')
    date=h.timestamp(r['started']);require(date is not None,'Date de reçu invalide.')
    state=r['state'];require(state in ('started','unavailable','incident','no_incident_reported'),'État de reçu inconnu.')
    if state=='started': require(all(r[k] is None for k in ('finished','worker_rc','result_status','receipt_sha256','evidence')),'Reçu initial contradictoire.')
    else: require(h.timestamp(r['finished']) is not None and (r['worker_rc'] is None or type(r['worker_rc']) is int),'Fin du reçu invalide.')
    if state in ('incident','no_incident_reported'):
        require(r['result_status'] in TERMINAL and isinstance(r['receipt_sha256'],str) and HEX64.fullmatch(r['receipt_sha256']),'Déclaration non vérifiable.')
    else: require(r['result_status'] is None and r['receipt_sha256'] is None,'Résultat non reçu mais déclaré.')
    if state!='incident': require(r['evidence'] is None,'Incident hors état incident.')
    if state=='no_incident_reported' and r['result_status']=='success' and r['worker_rc']==0: return None
    if state=='incident':
        code=evidence_valid(r['evidence'],r['profile'],uint(i['capacity_bytes']))
        obs=dict(axis=CODES[code],outcome='negative',text=MESSAGES[code]+' Déclaration du worker non privilégié, conservée par le superviseur ; blocage de précaution.')
    else: obs=dict(axis='qualification',outcome='warning',text=('Qualification supervisée non aboutie, sans anomalie grave retenue ; aucune conclusion.' if state=='no_incident_reported' else 'Qualification supervisée sans résultat protégé exploitable ; aucune conclusion.'))
    return dict(id=r['id'],kind='qualification-supervisée',status='error' if state=='incident' else 'interrupted',date=date,
        identity=i,group=h.identity_key(i),observations=[obs],operation_warning=state!='incident',provenance='reçu système d’une déclaration non privilégiée',
        sources=['reçu système '+r['id']],profile=r['profile'],model_label=i['model'] or 'Support non identifié',
        evidence=r['evidence'],receipt_sha256=r['receipt_sha256'])


def read_rows(h,root_fd,owner,uid,reserve,max_records):
    rows,errors,n=[],[],0
    try: dfd=os.open(FOLDER,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd)
    except FileNotFoundError: return rows,errors,n
    except OSError as exc: return rows,[str(exc)],n
    try:
        s=os.fstat(dfd);require(s.st_uid==owner and not s.st_mode&0o022,'Dossier de reçus non protégé.')
        for name in h.bounded_protected_names(dfd):
            if not name.endswith('.json') or not ID.fullmatch(name[:-5]): continue
            n+=1
            if n>max_records: errors.append('Limite des reçus de qualification atteinte.');break
            try:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
                with os.fdopen(fd,'rb') as f:
                    st=os.fstat(f.fileno());require(stat.S_ISREG(st.st_mode) and st.st_uid==owner and not st.st_mode&0o022 and st.st_nlink==1 and st.st_size<=MAX_RECORD,'Reçu non protégé ou trop volumineux.')
                    reserve(st.st_size+1);raw=f.read(st.st_size+1);after=os.fstat(f.fileno())
                require(len(raw)==st.st_size and (st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns),'Reçu modifié pendant la lecture.')
                r=row(h,decode(raw),name,uid)
                if r: rows.append(r)
            except h.ArchiveScanLimit: errors.append('Budget des reçus de qualification atteint.');break
            except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as exc: errors.append(name+': '+str(exc)[:300])
    except (OSError,ValueError,h.ArchiveScanLimit) as exc: errors.append(str(exc))
    finally: os.close(dfd)
    return rows,errors,n


def self_test(h):
    import tempfile
    import unittest
    from unittest.mock import Mock,patch
    class Tests(unittest.TestCase):
        def setUp(self):
            t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)/'1000';self.root.mkdir(mode=0o750)
            self.expected=dict(path='/dev/sdz',size=4096,model='Test',serial='SERIAL-A',diskseq='18',major_minor='65:144',sysfs='/sys/test')
            self.support=dict(model='Test',capacity_bytes=4096,serial='SERIAL-A',usb_serial='USB-A',usb_vendor_id='1234',usb_product_id='abcd')
            self.i=h.identity_fields(self.support);self.volume=dict(uuid='ABCD',partuuid='abcd',capacity_bytes=4096,filesystem='vfat')
            self.e=Mock();self.e.pwd.getpwuid.return_value=Mock(pw_name='test');self.e.current_disk.return_value={'kname':'sdz'}
            self.e.support_metadata.return_value=self.support;self.e.load_qualification_history.return_value=h;self.e.user_dir.return_value=self.root
            def directory(path,mode=0o750,gid=0): path.mkdir(mode=mode,exist_ok=True);return path
            def save(path,value,mode,gid):
                tmp=path.with_suffix('.tmp');tmp.write_bytes(encoded(value));tmp.chmod(mode);os.replace(tmp,path)
            self.e.protected_dir.side_effect=directory;self.e.atomic_json.side_effect=save
        def raw(self,**kw):
            r=dict(profile='raw-full',status='error',disk=self.expected,bytes=4096,written_bytes=4096,verified_bytes=2048,
                   ok_bytes=1536,lost_bytes=512,mismatched_sectors=1,sector_bytes=512,first_mismatch_offset=0)
            r.update(kw);return r
        def evaluate(self,r,profile=None,volume=None,total=None,cold=False,identity=None):
            return evaluate(h,profile or r['profile'],self.expected,identity or self.i,volume,total,cold,project(r))
        def f3(self,**kw):
            counters='\n'.join(f'{k}: test ({v} sectors)' for k,v in zip(('Data OK','Data LOST','Corrupted','Slightly changed','Overwritten'),(7,1,1,0,0)))
            r=dict(profile='f3-free-space',status='error',disk=self.expected,volume=self.volume,bytes=4096,written_bytes=4096,verified_bytes=4096,
                   ok_bytes=3584,lost_bytes=512,corrupted_bytes=512,changed_bytes=0,overwritten_bytes=0,sync_confirmed=True,f3write_exit=0,
                   integrity=False,f3read_output_tail='progress\r\n'+counters+'\n')
            r.update(kw);return r
        def probe(self,verdict='limbo',**kw):
            p=h.load_probe(); u=0 if verdict=='damaged' else 4;rc=101 if verdict=='damaged' else 102
            r=dict(profile='f3probe',status='error',disk=self.expected,verdict='damaged' if verdict=='damaged' else 'capacity_deficit',
                   announced_bytes=4096,probe_started=True,descriptor_bound=True,output_complete=True,sync_ok=True,error=None,
                   returncode=rc,tool_version='9.0',sector_bytes=512,raw_output=p.fixture(blocks=8,usable=u,verdict=verdict))
            r.update(kw);return r
        def receipt(self,profile='raw-full',**kw):
            with patch.object(os,'geteuid',return_value=0): return Session(self.e,1000,os.getgid(),profile,self.expected,**kw)
        def send(self,s,r):
            sink=Sink(os.dup(s.child.fileno()));sink(dict(event='progress',bytes=0));sink(dict(event='result',report=r));sink.close()
            s.child_closed();s.finish(1)
        def history(self): return h.protected_history(self.root,owner=os.getuid())
        def test_raw_partial_loss_preserved(self): self.assertEqual(self.evaluate(self.raw()),dict(code='raw_loss',tested_bytes=2048,lost_bytes=512))
        def test_raw_inconsistent_counters(self):
            for kw in (dict(lost_bytes=1024),dict(written_bytes=2048),dict(first_mismatch_offset=4096),dict(sector_bytes=True),dict(verified_bytes=4097)):
                with self.assertRaises(ValueError): self.evaluate(self.raw(**kw))
        def test_no_positive_and_wrong_target(self):
            self.assertIsNone(self.evaluate(self.raw(status='success',lost_bytes=0,verified_bytes=4096)))
            with self.assertRaises(ValueError): self.evaluate(self.raw(disk=dict(self.expected,diskseq='19')))
            with self.assertRaises(ValueError): self.evaluate(self.raw(profile='raw-read'),profile='raw-full')
        def test_f3_native_counters(self): self.assertEqual(self.evaluate(self.f3(),volume=self.volume),dict(code='f3_loss',tested_bytes=4096,lost_bytes=512))
        def test_f3_duplicate_and_contradiction(self):
            r=self.f3();r['f3read_output_tail']+='Data LOST: test (1 sectors)\n'
            with self.assertRaises((ValueError,RuntimeError)): self.evaluate(r,volume=self.volume)
            for kw in (dict(lost_bytes=0),dict(sync_confirmed=False),dict(f3write_exit=True)):
                with self.assertRaises(ValueError): self.evaluate(self.f3(**kw),volume=self.volume)
        def test_f3_cold_requires_transition(self):
            r=self.f3(protocol='f3-cold-v1',cold_transition=dict(unmounted=True,flush_confirmed=True,mounted_ro=True,ok=True,fsck_exit=0))
            self.assertEqual(self.evaluate(r,volume=self.volume,cold=True)['code'],'f3_loss')
            r['cold_transition']['mounted_ro']=False
            with self.assertRaises(ValueError): self.evaluate(r,volume=self.volume,cold=True)
        def test_f3_wrong_volume(self):
            with self.assertRaises(ValueError): self.evaluate(self.f3(volume=dict(self.volume,uuid='other')),volume=self.volume)
        def test_f3probe_deficit_and_damaged(self):
            self.assertEqual(self.evaluate(self.probe()),dict(code='capacity_deficit',announced_bytes=4096,usable_bytes=2048))
            self.assertEqual(self.evaluate(self.probe('damaged'))['usable_bytes'],0)
        def test_probe_bare_verdict_and_wrong_rc_refused(self):
            for kw in (dict(raw_output='bad'),dict(returncode=0),dict(sync_ok=False),dict(descriptor_bound=False)):
                with self.assertRaises(ValueError): self.evaluate(self.probe(**kw))
        def test_sequential_hash_difference(self):
            r=dict(profile='sequential',status='error',disk=self.expected,bytes=4096,integrity=False,volume=self.volume,
                   write=dict(sha256='a'*64),read=dict(sha256='b'*64))
            self.assertEqual(self.evaluate(r,volume=self.volume,total=4096),dict(code='hash_mismatch',tested_bytes=4096))
            r['read']['sha256']='a'*64
            with self.assertRaises(ValueError): self.evaluate(r,volume=self.volume,total=4096)
        def test_small_files_difference(self):
            r=dict(profile='small-files',status='error',disk=self.expected,bytes=4096,integrity=False,volume=self.volume,
                   written_bytes=4096,files=8,files_written=8,files_verified=2,
                   mismatch=dict(expected_sha256='a'*64,actual_sha256='b'*64,file_index=2,bytes=512))
            self.assertEqual(self.evaluate(r,volume=self.volume,total=4096)['tested_bytes'],512)
            r['mismatch']['file_index']=3
            with self.assertRaises(ValueError): self.evaluate(r,volume=self.volume,total=4096)
        def test_private_projection_excludes_paths_and_patterns(self):
            r=self.raw(pattern_seed='private',error='private',reconnect_manifest={'directory':'private'},tool_outputs={'file':'private'})
            self.assertNotIn(b'private',encoded(project(r)))
        def test_session_requires_kernel_instance(self):
            self.expected['diskseq']=None
            with self.assertRaises(ValueError): self.receipt()
        def test_started_and_missing_result_are_warnings(self):
            with self.receipt() as s:
                rec=decode(s.path.read_bytes());self.assertEqual(rec['state'],'started');self.assertEqual(self.history()['groups'][0]['warning_records'],1)
                s.child_closed();s.finish(1);self.assertEqual(decode(s.path.read_bytes())['state'],'unavailable')
                self.assertFalse(h.selection_assessment(self.history(),self.support,'create')['blocked'])
        def test_receipt_persisted_after_worker_result(self):
            with self.receipt() as s:
                self.send(s,self.raw());rec=decode(s.path.read_bytes());self.assertEqual(rec['state'],'incident');self.assertEqual(rec['identity'],self.i)
                self.assertEqual(rec['evidence']['lost_bytes'],512);self.assertEqual(stat.S_IMODE(s.path.stat().st_mode),0o640)
                a=h.selection_assessment(self.history(),self.support,'create');self.assertTrue(a['blocked']);self.assertIn('worker non privilégié',a['evidence'][0]['text'])
        def test_later_success_never_clears_and_readonly_allowed(self):
            with self.receipt() as s: self.send(s,self.raw())
            with self.receipt() as s:
                sink=Sink(os.dup(s.child.fileno()));sink(dict(event='result',report=self.raw(status='success',lost_bytes=0,verified_bytes=4096)));s.child_closed();s.finish(0)
                self.assertEqual(decode(s.path.read_bytes())['state'],'no_incident_reported')
            hist=self.history();self.assertEqual(hist['groups'][0]['negative_records'],1);self.assertTrue(h.selection_assessment(hist,self.support,'resume')['blocked'])
            for action in ('verify','benchmark','raw'): self.assertFalse(h.selection_assessment(hist,self.support,action)['blocked'])
            self.assertFalse(h.selection_assessment(hist,dict(self.support,serial='OTHER',usb_serial='OTHER'),'create')['blocked'])
        def test_protected_launch_refusal_and_no_import_authority(self):
            # User-like archive beside the receipt directory is not a trusted job.
            (self.root/'import.json').write_bytes(encoded(self.raw()))
            self.assertFalse(h.protected_launch_guard(dict(mode='create'),self.support,self.root,owner=os.getuid())['blocked'])
            with self.receipt() as s: self.send(s,self.raw())
            with self.assertRaisesRegex(RuntimeError,'Déploiement refusé'): h.protected_launch_guard(dict(mode='create'),self.support,self.root,owner=os.getuid())
        def test_duplicate_datagram_refused(self):
            with self.receipt() as s:
                data=encoded(project(self.raw()));s.child.send(data);s.child.send(data);s.child_closed();s.finish(1)
                self.assertEqual(decode(s.path.read_bytes())['state'],'unavailable')
        def test_truncated_datagram_refused(self):
            with self.receipt() as s:
                s.child.send(b' '*1025);s.child_closed()
                with patch.dict(globals(),MAX_PACKET=1024): s.finish(1)
                self.assertEqual(decode(s.path.read_bytes())['state'],'unavailable')
        def test_bad_json_duplicate_field(self):
            with self.receipt() as s:
                s.child.send(b'{"profile":"raw-full","profile":"f3probe"}');s.child_closed();s.finish(1)
                self.assertEqual(decode(s.path.read_bytes())['state'],'unavailable')
        def test_protected_file_writeable_and_symlink_refused(self):
            with self.receipt() as s: self.send(s,self.raw());path=s.path
            path.chmod(0o666);self.assertTrue(self.history()['partial']);self.assertFalse(self.history()['groups'])
            path.chmod(0o640);outside=self.root/'outside';path.rename(outside);path.symlink_to(outside)
            self.assertTrue(self.history()['partial']);self.assertFalse(self.history()['groups'])
        def test_uid_mismatch_refused(self):
            with self.receipt() as s: self.send(s,self.raw());path=s.path
            rec=decode(path.read_bytes());rec['uid']=2000;path.write_bytes(encoded(rec))
            self.assertTrue(self.history()['partial']);self.assertFalse(self.history()['groups'])
        def test_incomplete_identity_not_grouped(self):
            self.support.update(serial=None,usb_serial=None)
            with self.receipt() as s: self.send(s,self.raw())
            hist=self.history();self.assertFalse(hist['groups']);self.assertEqual(len(hist['unassigned']),1)
        def test_read_budget_shared(self):
            with self.receipt() as s: self.send(s,self.raw())
            with patch.object(h,'MAX_TOTAL_BYTES',1): self.assertTrue(self.history()['partial'])
        def test_partial_receipt_store_blocks_writes_not_readonly(self):
            with self.receipt() as s: self.send(s,self.raw());path=s.path
            path.chmod(0o666);hist=self.history()
            self.assertTrue(hist['incident_partial'])
            self.assertTrue(h.selection_assessment(hist,dict(self.support,serial='OTHER',usb_serial='OTHER'),'create')['blocked'])
            self.assertFalse(h.selection_assessment(hist,self.support,'verify')['blocked'])
            with self.assertRaisesRegex(RuntimeError,'Déploiement refusé'): h.protected_launch_guard(dict(mode='resume'),self.support,self.root,owner=os.getuid())
        def test_subprocess_real_private_descriptor(self):
            # No device, no privileges: pass a real socket to a real Python child.
            code='import socket,sys;s=socket.socket(fileno=int(sys.argv[-1]));s.send(bytes.fromhex(sys.argv[1]));s.close();sys.exit(1)'
            argv=[sys.executable,'-I','-B','-c',code,encoded(project(self.raw())).hex()]
            with patch.object(os,'geteuid',return_value=0): rc=run(self.e,1000,os.getgid(),'raw-full',self.expected,argv,())
            self.assertEqual(rc,1);self.assertTrue(h.selection_assessment(self.history(),self.support,'create')['blocked'])
        def test_volume_selection_root_metadata(self):
            node=dict(size=4096,uuid='ABCD',partuuid='abcd',**{'maj:min':'65:145'})
            self.e.selected_disk.return_value=(dict(kname='sdz'),node,'/media/test/USB')
            self.e.identity.return_value=self.expected
            self.e.load_benchmark().mount_records.return_value=[dict(major_minor='65:145',path='/media/test/USB',root='/',filesystem='vfat')]
            request=dict(path='/media/test/USB',disk=self.expected,major_minor='65:145',uuid='ABCD',partuuid='abcd')
            self.assertEqual(volume_selection(self.e,1000,request),(self.expected,self.volume))
            with self.assertRaises(ValueError): volume_selection(self.e,1000,dict(request,uuid='other'))
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=='__main__':
    import importlib.util
    name='mahal_qualification_history'
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('qualification_history.py'))
    h=importlib.util.module_from_spec(spec);sys.modules[name]=h;spec.loader.exec_module(h)
    sys.modules['mahal_qualification_incidents']=sys.modules[__name__]
    raise SystemExit(self_test(h))

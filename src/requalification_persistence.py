"""Mahal DEV34: protected read-only persistence test against a DEV33 receipt.
GPL-3.0-only. No deployment authorization or write to the selected device.
"""
import fcntl
import hashlib
import json
import math
import mmap
import os
import signal
import stat
import sys
import time
import uuid

FOLDER = 'requalification-persistence'
TYPE = 'mahal-requalification-persistence-v1'
PROVENANCE = 'relecture de persistance systeme protegee'
OTHER = {'unavailable', 'cancelled', 'power', 'mismatch'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reference_digest(rq, ref):
    return hashlib.sha256(rq.canonical(ref)).hexdigest()


def reference(rq, h, ref, uid):
    rq.load_write().validate(rq, h, ref, ref['id']+'.json', uid)
    require(ref['status']=='complete', 'Essai en ecriture integral et synchronise requis.')
    return ref


def eligibility(rq, h, history, selected, uid):
    identity = selected['identity']
    gate = h.selection_assessment(history, identity, 'resume')
    reason = 'no_protected_write'
    ref = None
    recent = None
    if gate['partial'] or gate['protected_partial']:
        reason = 'history_partial'
    elif gate['ambiguous'] or gate['related_unassigned'] or h.identity_key(identity) is None:
        reason = 'identity_ambiguous'
    else:
        exact = next((g for g in history.get('groups', []) if g['id']==h.identity_key(identity) and g['identity']==identity), None)
        rows = (exact or {}).get('records', [])
        writes = [r['requalification_write'] for r in rows if r.get('provenance')=='essai direct syst\u00e8me prot\u00e9g\u00e9' and isinstance(r.get('requalification_write'),dict)]
        writes.sort(key=lambda r:(r['started'],r['id']),reverse=True)
        checks = [r['requalification_persistence'] for r in rows if r.get('provenance')==PROVENANCE and isinstance(r.get('requalification_persistence'),dict)]
        checks.sort(key=lambda r:(r['started'],r['id']),reverse=True)
        recent = checks[0] if checks else None
        if writes:
            ref = writes[0]
            if ref['status']!='complete':
                reason = 'latest_write_incomplete'
            else:
                reference(rq,h,ref,uid)
                if any(r['started']>=ref['started'] or (r['finished'] is not None and r['finished']>ref['started']) for r in writes[1:]):
                    reason = 'write_chronology_unconfirmed'
                elif (ref['machine'],ref['boot_id'])!=(selected['machine'],selected['boot_id']):
                    reason = 'same_machine_and_boot_required'
                elif ref['diskseq']==selected['disk']['diskseq'] or ref['port']==selected['port']:
                    reason = 'distinct_instance_and_path_required'
                elif ref['capacity_bytes']!=selected['disk']['size']:
                    reason = 'geometry_changed'
                elif ref['finished']>time.time():
                    reason = 'clock_chronology_unconfirmed'
                else:
                    reason = 'eligible_for_read_only_persistence_test'
    allowed = reason=='eligible_for_read_only_persistence_test'
    token = hashlib.sha256(rq.canonical(dict(purpose=TYPE,selection=selected,reference=reference_digest(rq,ref)))).hexdigest() if allowed else None
    result=dict(schema=1,status=reason,read_only_test_eligible=allowed,confirmation_token=token,selection=selected,
                reference_id=ref['id'] if ref else None,reference_sha256=reference_digest(rq,ref) if ref else None,
                latest_persistence=recent,protected_gate=gate,write_authorization=False,
                warning='Lecture seule. Ne pas modifier le contenu entre les essais. Aucun deploiement autorise par ce resultat.')
    return result, ref if allowed else None


def plan(engine,rq,device):
    require(os.getuid()!=0 and os.geteuid()!=0,'Consulter sans sudo.')
    uid=os.getuid();h=engine.load_qualification_history()
    selected=rq.selection(engine,h,device,engine.pwd.getpwuid(uid).pw_name)
    return eligibility(rq,h,h.protected_history(engine.user_dir(uid)),selected,uid)[0]


def initial(engine,rq,uid,selected,ref,size,sector):
    return dict(schema=1,type=TYPE,id=uuid.uuid4().hex,uid=uid,identity=selected['identity'],
                machine=selected['machine'],boot_id=selected['boot_id'],port=selected['port'],diskseq=selected['disk']['diskseq'],
                kernel=os.uname().release,version=engine.VERSION,capacity_bytes=size,sector_bytes=sector,
                reference_id=ref['id'],reference_sha256=reference_digest(rq,ref),
                started=time.time(),finished=None,status='started',read_bytes=0,mismatch_bytes=0,
                first_mismatch_offset=None,code=None,message='Relecture de persistance commencee.')


def validate(rq,h,r,name,uid,ref):
    keys={'schema','type','id','uid','identity','machine','boot_id','port','diskseq','kernel','version',
          'capacity_bytes','sector_bytes','reference_id','reference_sha256','started','finished','status',
          'read_bytes','mismatch_bytes','first_mismatch_offset','code','message'}
    require(isinstance(r,dict) and set(r)==keys and type(r['schema']) is int and r['schema']==1 and r['type']==TYPE and
            rq.valid(rq.ID,r['id']) and r['id']+'.json'==name and type(uid) is int and uid>0 and type(r['uid']) is int and r['uid']==uid,
            'Identifiant ou schema de persistance invalide.')
    reference(rq,h,ref,uid)
    require(r['reference_id']==ref['id'] and r['id']!=ref['id'] and r['reference_sha256']==reference_digest(rq,ref), 'Reference protegee non concordante.')
    i=h.identity_fields(r['identity'])
    require(i==r['identity']==ref['identity'] and h.identity_key(i) is not None,'Identite materielle non concordante.')
    n,s,v,m=r['capacity_bytes'],r['sector_bytes'],r['read_bytes'],r['mismatch_bytes']
    require(type(n) is int and type(s) is int and (n,s)==(ref['capacity_bytes'],ref['sector_bytes']) and
            type(v) is int and type(m) is int and 0<=m<=v<=n and v%s==0 and m%s==0,'Compteurs de persistance incoherents.')
    off=r['first_mismatch_offset']
    require((m==0 and off is None) or (m>0 and type(off) is int and off%s==0 and 0<=off<v),'Divergence incoherente.')
    require(r['machine']==ref['machine'] and r['boot_id']==ref['boot_id'] and rq.valid(rq.PORT,r['port']) and rq.valid(rq.SEQ,r['diskseq']) and
            r['port']!=ref['port'] and r['diskseq']!=ref['diskseq'],'Nouvelle instance et nouveau chemin USB requis.')
    require(all(isinstance(r[k],str) and 0<len(r[k])<=lim for k,lim in [('kernel',256),('version',128),('message',1024)]),'Metadonnees invalides.')
    require(rq.timestamp(r['started']) and r['started']>=ref['finished'],'Chronologie de la reference invalide.')
    st=r['status'];code=r['code']
    require(st in ('started','complete','interrupted','error'),'Etat inconnu.')
    if st=='started':
        require(r['finished'] is None and code is None and v==m==0,'Recu initial contradictoire.')
    else:
        require(rq.timestamp(r['finished']) and r['finished']>=r['started'],'Date finale incoherente.')
        if st=='complete':
            require(v==n and m==0 and code is None,'Persistance integrale non demontree.')
        else:
            require(code in rq.SEVERE.keys()|OTHER and (st=='interrupted')==(code in ('cancelled','power')) and
                    (code!='mismatch' or m>0) and (m==0 or code in ('mismatch','instance_lost','instance_changed')),'Resultat incomplet contradictoire.')
    return r


def row(rq,h,r,name,uid,ref):
    validate(rq,h,r,name,uid,ref)
    obs=[];alerts=[];code=r['code'];st=r['status'];i=r['identity']
    if code in rq.SEVERE:
        obs.append(dict(axis='stability',outcome='negative',text='Erreur E/S ou instance pendant la relecture protegee ; cause non isolee.'))
        alerts.append(rq.SEVERE[code])
    if r['mismatch_bytes']:
        obs.append(dict(axis='qualification',outcome='negative',text='Motif DEV33 divergent apres nouvelle instance USB ; cause non isolee.'))
    if st=='complete':
        obs.append(dict(axis='qualification',outcome='positive',text='Motif DEV33 integralement retrouve apres nouvelle instance et nouveau chemin USB ; portee limitee, aucune rehabilitation.'))
    elif not obs:
        obs.append(dict(axis='qualification',outcome='warning',text='Relecture de persistance non aboutie ; aucune conclusion positive.'))
    return dict(id=r['id'],kind='requalification-persistance',status='success' if st=='complete' else 'error' if st=='error' else 'interrupted',
                date=r['started'],updated=r['finished'],identity=i,group=h.identity_key(i),observations=obs,alert_codes=alerts,
                operation_warning=st!='complete',provenance=PROVENANCE,sources=['persistance '+r['id'],'essai protege '+ref['id']],
                model_label=i['model'],machine=r['machine'],kernel=r['kernel'],version=r['version'],port=r['port'],link_mbps=None,
                scope='disque entier, lecture seule O_DIRECT apres reconnexion',expected_bytes=r['capacity_bytes'],tested_bytes=r['read_bytes'],
                message=r['message'],requalification_persistence=dict(r))


def read_rows(rq,h,root_fd,owner,uid,reserve,max_records,write_rows):
    refs={r['id']:r['requalification_write'] for r in write_rows if r.get('provenance')=='essai direct syst\u00e8me prot\u00e9g\u00e9' and 'requalification_write' in r}
    def factory(h,r,name,uid):
        ref=refs.get(r.get('reference_id'))
        require(ref is not None,'Reference DEV33 protegee absente ; historique partiel.')
        return row(rq,h,r,name,uid,ref)
    return rq.read_rows(h,root_fd,owner,uid,reserve,max_records,folder=FOLDER,row_factory=factory)


def run(rq,raw,fd,r,ref,check,progress,*,read=os.preadv):
    flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    require(flags&os.O_ACCMODE==os.O_RDONLY and flags&os.O_DIRECT,'Descripteur RO O_DIRECT requis.')
    n,s,chunk=r['capacity_bytes'],r['sector_bytes'],ref['pattern_chunk_bytes']
    require(n>0 and s in (512,4096) and n%s==0 and chunk==rq.load_write().CHUNK and chunk%s==0,'Geometrie invalide.')
    seed=bytes.fromhex(ref['pattern_seed'])
    try:
        with mmap.mmap(-1,chunk) as buf, memoryview(buf) as view:
            for offset in range(0,n,chunk):
                check();count=min(chunk,n-offset)
                with view[:count] as block:
                    try: got=read(fd,[block],offset)
                    except OSError as exc:
                        raise rq.Stop('read_io' if exc.errno in rq.IO_ERRNOS else 'unavailable','Lecture bloc : '+str(exc)) from exc
                    if got!=count: raise rq.Stop('short_read','Lecture courte a '+str(offset))
                    expected=raw.pattern(seed,offset,count)
                    r['read_bytes']+=count
                    if block!=expected:
                        for pos in range(0,count,s):
                            if block[pos:pos+s]!=expected[pos:pos+s]:
                                if r['first_mismatch_offset'] is None: r['first_mismatch_offset']=offset+pos
                                r['mismatch_bytes']+=s
                        raise rq.Stop('mismatch','Motif divergent ; arret a la premiere fenetre concernee.')
                progress(r['read_bytes'],n)
        check(final=True)
        r.update(status='complete',code=None,message='Motif DEV33 integralement concordant ; aucune autorisation de deploiement.')
    except (rq.Stop,OSError,ValueError,RuntimeError) as exc:
        code=exc.code if isinstance(exc,rq.Stop) else 'unavailable'
        r.update(status='interrupted' if code in ('cancelled','power') else 'error',code=code,message=(str(exc) or type(exc).__name__)[:1024])
    return r


def supervise(engine,rq,device,confirmation):
    uid=engine.auth_uid()
    require(engine.installed_location() and os.geteuid()==0,'Relecture reservee au superviseur installe autorise par pkexec.')
    require(rq.valid(rq.DISK,device) and rq.valid(rq.HEX,confirmation),'Disque entier et jeton de selection requis.')
    gid=engine.prepare_launch(uid);user=engine.pwd.getpwuid(uid).pw_name;h=engine.load_qualification_history()
    lock=os.open(engine.BASE/'launch.lock',os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(lock)
        require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o022 and st.st_nlink==1,'Verrou systeme non sur.')
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Une operation ou mise a jour Mahal est deja en cours.')
        engine.ensure_idle()
        selected=rq.selection(engine,h,device,user)
        def current():
            result,ref=eligibility(rq,h,h.protected_history(engine.user_dir(uid)),selected,uid)
            require(result['read_only_test_eligible'] and result['confirmation_token']==confirmation,'Relecture refusee : '+result['status']+' ; recalculer le plan.')
            return ref
        ref=current()
        def ac():
            p=engine.power_snapshot()
            if p.get('source')!='ac' or p.get('source_quality')!='confirmed': raise rq.Stop('power','Secteur confirme requis.')
        ac();engine.require_system_storage(uid)
        folder=engine.user_dir(uid)/FOLDER
        engine.load_storage_guard().Guard().directory(folder);engine.protected_dir(folder,0o750,gid);engine.fsync_dir(folder.parent)
        fd,size,sector=rq.open_ro(engine,h,selected,user)
        try:
            require((size,sector)==(ref['capacity_bytes'],ref['sector_bytes']),'Geometrie differente de la reference.')
            require(current()==ref,'Reference modifiee apres ouverture.')
            r=initial(engine,rq,uid,selected,ref,size,sector);path=folder/(r['id']+'.json')
            require(not os.path.lexists(path),'Identifiant deja utilise.')
            def save():
                validate(rq,h,r,path.name,uid,ref)
                require(len(rq.canonical(r))<=rq.MAX_RECORD,'Recu trop volumineux.')
                engine.require_system_storage(uid);engine.load_storage_guard().Guard().directory(folder)
                engine.atomic_json(path,r,0o640,gid)
            stopped=False;previous={}
            def stop(*_):
                nonlocal stopped
                stopped=True
            try:
                for sig in (signal.SIGINT,signal.SIGTERM): previous[sig]=signal.signal(sig,stop)
                save()
                last=[-math.inf];last_print=[-math.inf];raw=engine.load_raw_integrity()
                def check(final=False):
                    if stopped: raise rq.Stop('cancelled','Annulation cooperative.')
                    require(raw.geometry(fd,selected['disk'])==(size,sector),'Geometrie modifiee.')
                    now=time.monotonic()
                    if final or now-last[0]>=2:
                        ac();rq.check_selection(engine,h,selected,user);engine.require_system_storage(uid);last[0]=now
                def progress(done,total):
                    now=time.monotonic()
                    if done==total or now-last_print[0]>=2:
                        print(f'Persistance RO : {done}/{total} octets ({100*done/total:.1f} %)',file=sys.stderr,flush=True);last_print[0]=now
                run(rq,raw,fd,r,ref,check,progress)
                if r['status']=='error':
                    observation=engine.observe_usb_instance(selected['disk'])
                    code={'absent':'instance_lost','changed':'instance_changed'}.get(observation['state'])
                    if code: r.update(code=code,message=(r['message']+' | '+observation['reason'])[:1024])
                if stopped and r['status']=='complete': r.update(status='interrupted',code='cancelled',message='Annulation avant validation finale.')
                r['finished']=time.time();save()
            finally:
                for sig,handler in previous.items(): signal.signal(sig,handler)
        finally: os.close(fd)
        print(json.dumps(r,ensure_ascii=True,indent=2,allow_nan=False))
        return 0 if r['status']=='complete' else 1
    finally: os.close(lock)


def self_test(rq,h,raw):
    import errno
    import tempfile
    import unittest
    from pathlib import Path
    from unittest.mock import Mock, patch
    class Tests(unittest.TestCase):
        def setUp(self):
            self.uid=1000
            self.identity=h.identity_fields(dict(model='Test',capacity_bytes=4096,serial='SERIAL-A',usb_serial='USB-A',vid='1234',pid='5678'))
            self.selected=dict(schema=1,disk=dict(path='/dev/sdz',size=4096,diskseq='9'),identity=self.identity,
                               machine='b'*64,boot_id='12345678-1234-1234-1234-123456789abc',port='2-3')
            self.source=dict(self.selected,disk=dict(self.selected['disk'],diskseq='8'),port='2-2')
            self.ref=rq.load_write().initial(Mock(VERSION='test'),rq,self.uid,self.source,4096,512,['d'*32,'a'*32])
            self.ref.update(started=30.,finished=40.,status='complete',written_bytes=4096,synced_bytes=4096,read_bytes=4096)
            self.r=initial(Mock(VERSION='test'),rq,self.uid,self.selected,self.ref,4096,512)
            self.r['started']=50.
            self.data=bytearray(raw.pattern(bytes.fromhex(self.ref['pattern_seed']),0,4096))
        def write_row(self,ref=None):
            r=self.ref if ref is None else ref
            return rq.load_write().row(rq,h,r,r['id']+'.json',self.uid)
        def result_row(self,**change):
            r=dict(self.r,**change);return row(rq,h,r,r['id']+'.json',self.uid,self.ref)
        def history(self,rows,**kw):
            groups,unassigned=h.group_rows(rows)
            return dict(groups=groups,unassigned=unassigned,**kw)
        def assess(self,rows=None,selected=None,**kw):
            return eligibility(rq,h,self.history([self.write_row()] if rows is None else rows,**kw),selected or self.selected,self.uid)[0]
        def read(self,fd,buffers,offset):
            b=buffers[0];b[:]=self.data[offset:offset+len(b)];return len(b)
        def execute(self,**kw):
            options=dict(read=self.read);options.update(kw);check=options.pop('check',lambda final=False:None)
            with patch.object(fcntl,'fcntl',return_value=os.O_RDONLY|os.O_DIRECT): run(rq,raw,7,self.r,self.ref,check,Mock(),**options)
            self.r['finished']=60.;return self.result_row()
        def test_new_instance_and_path(self):
            p=self.assess();self.assertTrue(p['read_only_test_eligible']);self.assertFalse(p['write_authorization'])
            self.assertEqual(p['reference_id'],self.ref['id']);self.assertNotEqual(p['confirmation_token'],rq.token(self.selected))
        def test_same_instance_or_port_refused(self):
            for k,v in [('port','2-2'),('disk',dict(self.selected['disk'],diskseq='8'))]:
                self.assertEqual(self.assess(selected=dict(self.selected,**{k:v}))['status'],'distinct_instance_and_path_required')
        def test_machine_and_boot_refused(self):
            for k,v in [('machine','e'*64),('boot_id','22345678-1234-1234-1234-123456789abc')]:
                self.assertEqual(self.assess(selected=dict(self.selected,**{k:v}))['status'],'same_machine_and_boot_required')
        def test_no_protected_reference(self):
            self.assertEqual(self.assess([])['status'],'no_protected_write')
            fake=self.write_row();fake['provenance']='import utilisateur'
            self.assertEqual(self.assess([fake])['status'],'no_protected_write')
        def test_latest_incomplete_not_hidden(self):
            newer=dict(self.ref,id='f'*32,status='started',started=45.,finished=None,written_bytes=0,synced_bytes=0,read_bytes=0)
            self.assertEqual(self.assess([self.write_row(),self.write_row(newer)])['status'],'latest_write_incomplete')
        def test_older_incomplete_can_be_superseded(self):
            older=dict(self.ref,id='f'*32,status='started',started=5.,finished=None,written_bytes=0,synced_bytes=0,read_bytes=0)
            self.assertTrue(self.assess([self.write_row(),self.write_row(older)])['read_only_test_eligible'])
        def test_partial_refused(self):
            self.assertFalse(self.assess(protected_partial=True)['read_only_test_eligible'])
        def test_ambiguous_refused(self):
            other=dict(self.write_row());other['archive_conflict']=True
            self.assertEqual(self.assess([other])['status'],'identity_ambiguous')
        def test_geometry_refused(self):
            self.assertEqual(self.assess(selected=dict(self.selected,disk=dict(self.selected['disk'],size=8192)))['status'],'geometry_changed')
        def test_token_binds_reference(self):
            newer=dict(self.ref,id='f'*32,pattern_seed='f'*64,started=45.,finished=46.)
            self.assertNotEqual(self.assess()['confirmation_token'],self.assess([self.write_row(),self.write_row(newer)])['confirmation_token'])
        def test_complete_match(self):
            r=self.execute();self.assertEqual(self.r['status'],'complete');self.assertEqual(r['tested_bytes'],4096)
            self.assertEqual(r['observations'][0]['outcome'],'positive')
        def test_offset_pattern_and_partial_final_chunk(self):
            chunk=rq.load_write().CHUNK;size=chunk+512
            ref=dict(self.ref,capacity_bytes=size);r=dict(self.r,capacity_bytes=size)
            seen=[]
            def reader(fd,buf,offset):
                seen.append(offset);buf[0][:]=raw.pattern(bytes.fromhex(ref['pattern_seed']),offset,len(buf[0]));return len(buf[0])
            with patch.object(fcntl,'fcntl',return_value=os.O_RDONLY|os.O_DIRECT):
                run(rq,raw,7,r,ref,lambda final=False:None,Mock(),read=reader)
            self.assertEqual(seen,[0,chunk]);self.assertEqual((r['status'],r['read_bytes']),('complete',size))
        def test_mismatch_and_gate(self):
            self.data[1024]^=1;self.data[1536]^=1;r=self.execute()
            self.assertEqual((self.r['code'],self.r['mismatch_bytes'],self.r['first_mismatch_offset']),('mismatch',1024,1024))
            self.assertTrue(h.selection_assessment(self.history([r]),self.identity,'resume')['blocked'])
        def test_short_and_io(self):
            for reader,code in [(Mock(return_value=1),'short_read'),(Mock(side_effect=OSError(errno.EIO,'EIO')),'read_io')]:
                self.r.update(status='started',read_bytes=0,mismatch_bytes=0,first_mismatch_offset=None,code=None,finished=None)
                r=self.execute(read=reader);self.assertEqual(self.r['code'],code);self.assertEqual(r['alert_codes'],['target_raw_read_error'])
        def test_cancel_before_read(self):
            reader=Mock();r=self.execute(read=reader,check=Mock(side_effect=rq.Stop('cancelled','stop')))
            reader.assert_not_called();self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_final_guard(self):
            def check(final=False):
                if final: raise rq.Stop('power','stop')
            r=self.execute(check=check);self.assertEqual(self.r['status'],'interrupted');self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_no_rw_descriptor(self):
            with patch.object(fcntl,'fcntl',return_value=os.O_RDWR|os.O_DIRECT):
                with self.assertRaises(ValueError): run(rq,raw,7,self.r,self.ref,Mock(),Mock())
        def test_invalid_reference_and_records(self):
            for kw in [dict(reference_sha256='e'*64),dict(reference_id='e'*32),dict(port='2-2'),dict(started=39.),dict(read_bytes=512),dict(status='complete',finished=60.)]:
                with self.assertRaises(ValueError): self.result_row(**kw)
        def test_prior_negative_retained_after_match(self):
            self.data[512]^=1;bad=self.execute();self.data[512]^=1
            self.r=initial(Mock(VERSION='test'),rq,self.uid,self.selected,self.ref,4096,512);self.r['started']=70.
            with patch.object(fcntl,'fcntl',return_value=os.O_RDONLY|os.O_DIRECT): run(rq,raw,7,self.r,self.ref,lambda final=False:None,Mock(),read=self.read)
            self.r['finished']=80.;good=self.result_row();hist=self.history([self.write_row(),bad,good])
            self.assertTrue(h.selection_assessment(hist,self.identity,'create')['blocked'])
            plan=eligibility(rq,h,hist,self.selected,self.uid)[0]
            self.assertFalse(plan['write_authorization']);self.assertTrue(plan['protected_gate']['blocked'])
        def test_protected_reader_reference_and_budget(self):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);folder=root/FOLDER;folder.mkdir(mode=0o700);p=folder/(self.r['id']+'.json');p.write_bytes(rq.canonical(self.r));p.chmod(0o600)
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    def collect(refs,limit=rq.MAX_RECORD):return read_rows(rq,h,fd,os.getuid(),self.uid,h.reserve_reader(limit),10,refs)
                    rows,err,n=collect([self.write_row()]);self.assertEqual((len(rows),err,n),(1,[],1))
                    self.assertTrue(collect([])[1]);self.assertTrue(collect([self.write_row()],1)[1]);p.chmod(0o666);self.assertTrue(collect([self.write_row()])[1])
                finally: os.close(fd)
        def test_supervisor_token_and_power_before_open(self):
            e=Mock();e.auth_uid.return_value=self.uid;e.installed_location.return_value=True;e.load_qualification_history.return_value=h
            with tempfile.TemporaryDirectory() as tmp:
                e.BASE=Path(tmp);e.user_dir.return_value=e.BASE/'1000';p=self.assess();e.power_snapshot.return_value=dict(source='battery',source_quality='confirmed')
                with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)),patch.object(rq,'selection',return_value=self.selected),patch.object(h,'protected_history',return_value=self.history([self.write_row()])),patch.object(rq,'open_ro') as opened:
                    with self.assertRaises(ValueError): supervise(e,rq,'/dev/sdz','f'*64)
                    with self.assertRaises(rq.Stop): supervise(e,rq,'/dev/sdz',p['confirmation_token'])
                    opened.assert_not_called();e.atomic_json.assert_not_called()
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

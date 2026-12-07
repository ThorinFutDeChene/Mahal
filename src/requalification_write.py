"""Mahal DEV33: independent destructive qualification, never deployment authority.
GPL-3.0-only. The installed supervisor owns the descriptor, pattern and receipts.
"""
import errno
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

FOLDER = 'requalification-writes'
TYPE = 'mahal-requalification-write-v1'
PHRASE = 'EFFACER-INTEGRALEMENT'
CHUNK = 4 * 2**20
WINDOW = 64 * 2**20
SEVERE = {'instance_lost':'usb_instance_lost', 'instance_changed':'usb_instance_changed',
          'read_io':'target_raw_read_error', 'short_read':'target_raw_read_error',
          'write_io':'target_raw_write_error', 'short_write':'target_raw_write_error',
          'sync_error':'target_raw_write_error'}
OTHER = {'unavailable','cancelled','power','mismatch'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def eligibility(rq,h,history,selected):
    result=rq.assessment(h,history,selected['identity'])
    reason=result['status']
    pair=result['recent_reads'][:2]
    if reason=='matching_two_reads':
        a,b=pair
        if (a['machine'],a['boot_id'],a['port'],a['diskseq']) != (selected['machine'],selected['boot_id'],selected['port'],selected['disk']['diskseq']):
            reason='latest_instance_required'
        elif a['capacity_bytes']!=selected['disk']['size']:
            reason='geometry_changed'
        else:
            exact=next(g for g in history['groups'] if g['id']==h.identity_key(selected['identity']) and g['identity']==selected['identity'])
            prior=[r['requalification_write'] for r in exact['records'] if r.get('provenance')=='essai direct système protégé' and 'requalification_write' in r]
            # Even an abandoned attempt consumes its pair. No reuse after writing.
            if any(min(a['started'],b['started'])<=max(r['started'],r['finished'] or r['started']) for r in prior):
                reason='new_reads_after_write_required'
            else:
                reason='eligible_for_explicit_destructive_test'
    allowed=reason=='eligible_for_explicit_destructive_test'
    token=hashlib.sha256(rq.canonical(dict(purpose=TYPE,selection=selected,pair=[r['id'] for r in pair]))).hexdigest() if allowed else None
    return dict(schema=1,status=reason,destructive_test_eligible=allowed,confirmation_token=token,
                confirmation_phrase=PHRASE,comparison_ids=result['comparison_ids'],selection=selected,
                protected_gate=result['protected_gate'],write_authorization=False,
                warning='TEST DESTRUCTIF : effacement intégral des partitions et données, sans restauration. Aucun déploiement autorisé par ce résultat.')


def plan(engine,rq,device):
    require(os.getuid()!=0 and os.geteuid()!=0,'Consulter sans sudo.')
    uid=os.getuid();h=engine.load_qualification_history()
    selected=rq.selection(engine,h,device,engine.pwd.getpwuid(uid).pw_name)
    return eligibility(rq,h,h.protected_history(engine.user_dir(uid)),selected)


def initial(engine,rq,uid,selected,size,sector,pair):
    return dict(schema=1,type=TYPE,id=uuid.uuid4().hex,uid=uid,identity=selected['identity'],
                machine=selected['machine'],boot_id=selected['boot_id'],port=selected['port'],diskseq=selected['disk']['diskseq'],
                kernel=os.uname().release,version=engine.VERSION,capacity_bytes=size,sector_bytes=sector,
                pair_ids=list(pair),pattern_seed=os.urandom(32).hex(),pattern_version='shake256-offset-v1',pattern_chunk_bytes=CHUNK,
                started=time.time(),finished=None,status='started',written_bytes=0,synced_bytes=0,read_bytes=0,
                mismatch_bytes=0,first_mismatch_offset=None,sync_failed=False,code=None,
                message='Essai destructif admis ; écriture possible après ce reçu durable.')


def validate(rq,h,r,name,uid):
    keys={'schema','type','id','uid','identity','machine','boot_id','port','diskseq','kernel','version',
          'capacity_bytes','sector_bytes','pair_ids','pattern_seed','pattern_version','pattern_chunk_bytes',
          'started','finished','status','written_bytes','synced_bytes','read_bytes','mismatch_bytes',
          'first_mismatch_offset','sync_failed','code','message'}
    require(isinstance(r,dict) and set(r)==keys and type(r['schema']) is int and r['schema']==1 and r['type']==TYPE and
            rq.valid(rq.ID,r['id']) and r['id']+'.json'==name and type(uid) is int and uid>0 and type(r['uid']) is int and r['uid']==uid,
            'Identifiant ou schéma du reçu en écriture invalide.')
    i=h.identity_fields(r['identity'])
    require(i==r['identity'] and h.identity_key(i) is not None,'Identité matérielle incomplète.')
    n,s=r['capacity_bytes'],r['sector_bytes'];w,d,v,m=(r[k] for k in ('written_bytes','synced_bytes','read_bytes','mismatch_bytes'))
    require(type(n) is int and 0<n<2**63 and n==i['capacity_bytes'] and type(s) is int and s in (512,4096) and n%s==0 and
            all(type(x) is int and x%s==0 for x in (w,d,v,m)) and 0<=d<=w<=n and 0<=m<=v<=n and (not v or d==n),
            'Compteurs de qualification en écriture incohérents.')
    require(rq.valid(rq.HEX,r['machine']) and rq.valid(rq.BOOT,r['boot_id']) and rq.valid(rq.PORT,r['port']) and rq.valid(rq.SEQ,r['diskseq']),
            'Instance ou environnement non vérifiable.')
    require(all(isinstance(r[k],str) and 0<len(r[k])<=lim for k,lim in [('kernel',256),('version',128),('message',1024)]),'Métadonnées invalides.')
    pair=r['pair_ids'];off=r['first_mismatch_offset']
    require(isinstance(pair,list) and len(pair)==2 and all(rq.valid(rq.ID,x) for x in pair) and pair[0]!=pair[1] and
            rq.valid(rq.HEX,r['pattern_seed']) and r['pattern_version']=='shake256-offset-v1' and type(r['pattern_chunk_bytes']) is int and r['pattern_chunk_bytes']==CHUNK,
            'Références ou motif invalides.')
    require((m==0 and off is None) or (m>0 and type(off) is int and off%s==0 and 0<=off<v), 'Divergence incohérente.')
    require(type(r['sync_failed']) is bool and rq.timestamp(r['started']), 'Date ou synchronisation invalide.')
    st=r['status'];code=r['code']
    require(st in ('started','running','complete','interrupted','error'),'État inconnu.')
    if st in ('started','running'):
        require(r['finished'] is None and code is None and m==0 and not r['sync_failed'],'Reçu intermédiaire contradictoire.')
        if st=='started': require(w==d==v==0,'Reçu initial contradictoire.')
    else:
        require(rq.timestamp(r['finished']) and r['finished']>=r['started'],'Date finale incohérente.')
        if st=='complete':
            require(w==d==v==n and m==0 and not r['sync_failed'] and code is None,'Qualification complète non démontrée.')
        else:
            require(code in SEVERE.keys()|OTHER and (st=='interrupted')==(code in ('cancelled','power')) and
                    (code!='mismatch' or m>0) and (code!='sync_error' or r['sync_failed']), 'Résultat incomplet contradictoire.')
    return r


def row(rq,h,r,name,uid):
    validate(rq,h,r,name,uid)
    obs=[];alerts=[];code=r['code'];st=r['status'];i=r['identity']
    if code in SEVERE:
        obs.append(dict(axis='stability',outcome='negative',text='Erreur E/S ou instance pendant un essai bloc protégé ; cause non isolée.'))
        alerts.append(SEVERE[code])
    if r['sync_failed'] and 'target_raw_write_error' not in alerts:
        obs.append(dict(axis='stability',outcome='negative',text='Synchronisation bloc non confirmée pendant un essai protégé.'))
        alerts.append('target_raw_write_error')
    if r['mismatch_bytes']:
        obs.append(dict(axis='qualification',outcome='negative',text='Octets relus différents du motif écrit ; cause non isolée, arrêt à la première fenêtre divergente.'))
    if st=='complete':
        obs.append(dict(axis='qualification',outcome='positive',text='Écriture et relecture directes intégrales concordantes après fsync ; rétention après reconnexion non testée, aucune réhabilitation.'))
    elif not obs:
        obs.append(dict(axis='qualification',outcome='warning',text='Essai destructif protégé non abouti ; aucune conclusion positive.'))
    return dict(id=r['id'],kind='requalification-ecriture',status='success' if st=='complete' else 'error' if st=='error' else 'interrupted',
                date=r['started'],updated=r['finished'],identity=i,group=h.identity_key(i),observations=obs,alert_codes=alerts,
                operation_warning=st!='complete',provenance='essai direct système protégé',sources=['essai protégé '+r['id']],
                model_label=i['model'],machine=r['machine'],kernel=r['kernel'],version=r['version'],port=r['port'],link_mbps=None,
                scope='disque entier, écriture et relecture O_DIRECT',expected_bytes=r['capacity_bytes'],tested_bytes=r['read_bytes'],
                message=r['message'],requalification_write=dict(r))


def read_rows(rq,h,root_fd,owner,uid,reserve,max_records):
    return rq.read_rows(h,root_fd,owner,uid,reserve,max_records,folder=FOLDER,row_factory=lambda h,r,name,uid:row(rq,h,r,name,uid))


def run(rq,raw,fd,r,check,save,progress,*,write=os.pwritev,read=os.preadv,sync=os.fsync):
    """Fixed pattern only; no external paths or payloads. Counters are lower bounds on partial I/O."""
    flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    require(flags&os.O_ACCMODE==os.O_RDWR and flags&os.O_DIRECT,'Descripteur RW O_DIRECT requis.')
    n,s=r['capacity_bytes'],r['sector_bytes']
    seed=bytes.fromhex(r['pattern_seed']);chunk=CHUNK
    require(n>0 and s in (512,4096) and n%s==0 and chunk%s==0,'Géométrie invalide.')
    pending=False
    def sync_pending():
        nonlocal pending
        try: sync(fd)
        except OSError as exc:
            r['sync_failed']=True
            raise rq.Stop('sync_error','Synchronisation échouée : '+str(exc)) from exc
        pending=False;r['synced_bytes']=r['written_bytes']
    def io(fn,buf,offset,phase):
        try: actual=fn(fd,[buf],offset)
        except OSError as exc:
            raise rq.Stop(phase+'_io' if exc.errno in rq.IO_ERRNOS else 'unavailable',phase+' à '+str(offset)+' : '+str(exc)) from exc
        if actual!=len(buf): raise rq.Stop('short_'+phase,phase+' incomplet à '+str(offset))
    try:
        r['status']='running'
        with mmap.mmap(-1,chunk) as buf, memoryview(buf) as view:
            for offset in range(0,n,chunk):
                check();count=min(chunk,n-offset)
                with view[:count] as block:
                    block[:]=raw.pattern(seed,offset,count)
                    check();pending=True
                    io(write,block,offset,'write')
                r['written_bytes']+=count
                progress('write',r['written_bytes'],n)
                if r['written_bytes']-r['synced_bytes']>=WINDOW or r['written_bytes']==n:
                    sync_pending()
                    save()  # durable checkpoint; a storage failure stops before another write
            check()
            for offset in range(0,n,chunk):
                check();count=min(chunk,n-offset)
                with view[:count] as block:
                    io(read,block,offset,'read')
                    expected=raw.pattern(seed,offset,count)
                    r['read_bytes']+=count
                    if block!=expected:
                        for pos in range(0,count,s):
                            if block[pos:pos+s]!=expected[pos:pos+s]:
                                if r['first_mismatch_offset'] is None: r['first_mismatch_offset']=offset+pos
                                r['mismatch_bytes']+=s
                        raise rq.Stop('mismatch','Motif divergent ; arrêt à la première fenêtre concernée.')
                progress('read',r['read_bytes'],n)
                if r['read_bytes']%WINDOW==0: save()
        check(final=True)
        r.update(status='complete',code=None,message='Écriture, fsync et relecture intégrales concordantes ; rétention après reconnexion non testée.')
    except (rq.Stop,OSError,ValueError,RuntimeError) as exc:
        code=exc.code if isinstance(exc,rq.Stop) else 'unavailable'
        r.update(status='interrupted' if code in ('cancelled','power') else 'error',code=code,message=(str(exc) or type(exc).__name__)[:1024])
    finally:
        if pending:
            try: sync_pending()
            except rq.Stop as exc:
                if r['code'] not in SEVERE and r['code']!='mismatch': r.update(status='error',code='sync_error')
                r['message']=(r['message']+' | '+str(exc))[:1024]
    return r


def supervise(engine,rq,device,confirmation,phrase):
    uid=engine.auth_uid()
    require(engine.installed_location() and os.geteuid()==0,'Essai réservé au superviseur installé autorisé par pkexec.')
    require(phrase==PHRASE and rq.valid(rq.DISK,device) and rq.valid(rq.HEX,confirmation),'Disque entier, jeton et confirmation explicite EFFACER-INTEGRALEMENT requis.')
    gid=engine.prepare_launch(uid);user=engine.pwd.getpwuid(uid).pw_name;h=engine.load_qualification_history()
    lock=os.open(engine.BASE/'launch.lock',os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(lock)
        require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o022 and st.st_nlink==1,'Verrou système non sûr.')
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Une opération ou mise à jour Mahal est déjà en cours.')
        engine.ensure_idle()
        selected=rq.selection(engine,h,device,user)
        result=eligibility(rq,h,h.protected_history(engine.user_dir(uid)),selected)
        require(result['destructive_test_eligible'] and result['confirmation_token']==confirmation,'Essai refusé : '+result['status']+' ; recalculer le plan.')
        def ac():
            p=engine.power_snapshot()
            if p.get('source')!='ac' or p.get('source_quality')!='confirmed': raise rq.Stop('power','Secteur confirmé requis.')
        ac();engine.require_system_storage(uid);engine.require_report_storage(uid)
        folder=engine.user_dir(uid)/FOLDER
        engine.load_storage_guard().Guard().directory(folder);engine.protected_dir(folder,0o750,gid);engine.fsync_dir(folder.parent)
        raw=engine.load_raw_integrity();fd=raw.open_target(engine,selected['disk'],user)
        try:
            size,sector=raw.geometry(fd,selected['disk']);rq.check_selection(engine,h,selected,user)
            # Both protected RO measurements must have observed the same geometry.
            a=rq.assessment(h,h.protected_history(engine.user_dir(uid)),selected['identity'])
            require(a['comparison_ids']==result['comparison_ids'] and a['status']=='matching_two_reads' and all(x['sector_bytes']==sector and x['capacity_bytes']==size for x in a['recent_reads'][:2]),'Référence ou géométrie modifiée.')
            r=initial(engine,rq,uid,selected,size,sector,result['comparison_ids']);path=folder/(r['id']+'.json')
            require(not os.path.lexists(path),'Identifiant déjà utilisé.')
            def save():
                validate(rq,h,r,path.name,uid)
                require(len(rq.canonical(r))<=rq.MAX_RECORD,'Reçu trop volumineux.')
                engine.require_system_storage(uid);engine.load_storage_guard().Guard().directory(folder)
                engine.atomic_json(path,r,0o640,gid)
            stopped=False;previous={}
            def stop(*_):
                nonlocal stopped
                stopped=True
            try:
                for sig in (signal.SIGINT,signal.SIGTERM): previous[sig]=signal.signal(sig,stop)
                save() # no write without durable initial receipt
                last=[-math.inf];last_print=[-math.inf];last_phase=[None]
                def check(final=False):
                    if stopped: raise rq.Stop('cancelled','Annulation coopérative ; contenu potentiellement effacé.')
                    require(raw.geometry(fd,selected['disk'])==(size,sector),'Géométrie modifiée.')
                    now=time.monotonic()
                    if final or now-last[0]>=2:
                        ac();rq.check_selection(engine,h,selected,user);engine.require_system_storage(uid)
                        last[0]=now
                def progress(phase,done,total):
                    now=time.monotonic()
                    if phase!=last_phase[0] or done==total or now-last_print[0]>=2:
                        print(f'{phase} : {done}/{total} octets ({100*done/total:.1f} %)',file=sys.stderr,flush=True)
                        last_print[0]=now;last_phase[0]=phase
                run(rq,raw,fd,r,check,save,progress)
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
    import tempfile
    import unittest
    from pathlib import Path
    from unittest.mock import Mock, patch
    class Tests(unittest.TestCase):
        def setUp(self):
            self.uid=1000
            self.identity=h.identity_fields(dict(model='Test',capacity_bytes=4096,serial='SERIAL-A',usb_serial='USB-A',vid='1234',pid='5678'))
            self.selected=dict(schema=1,disk=dict(path='/dev/sdz',size=4096,diskseq='8'),identity=self.identity,
                               machine='b'*64,boot_id='12345678-1234-1234-1234-123456789abc',port='2-2')
            self.ro=dict(schema=1,type=rq.TYPE,id='a'*32,uid=self.uid,identity=self.identity,machine=self.selected['machine'],
                         boot_id=self.selected['boot_id'],port='2-1',diskseq='7',kernel='test',version='test',capacity_bytes=4096,
                         sector_bytes=512,started=10.,finished=11.,status='complete',read_bytes=4096,sha256='c'*64,code=None,message='test')
            self.r=initial(Mock(VERSION='test'),rq,self.uid,self.selected,4096,512,['d'*32,'a'*32]);self.r['started']=30.
            self.data=bytearray(4096)
            self.writes=[];self.syncs=[];self.saved=[]
        def rows(self,**change):
            b=dict(self.ro,id='d'*32,port='2-2',diskseq='8',started=20.,finished=21.);b.update(change)
            return [rq.row(h,r,r['id']+'.json',self.uid) for r in (b,self.ro)]
        def history(self,rows,**kw):
            groups,unassigned=h.group_rows(rows)
            return dict(groups=groups,unassigned=unassigned,**kw)
        def assess(self,rows=None,selected=None,**kw):
            return eligibility(rq,h,self.history(self.rows() if rows is None else rows,**kw),selected or self.selected)
        def receipt(self,**change):
            r=dict(self.r,**change);return row(rq,h,r,r['id']+'.json',self.uid)
        def write(self,fd,buffers,offset):
            data=buffers[0];self.data[offset:offset+len(data)]=data;self.writes.append(offset);return len(data)
        def read(self,fd,buffers,offset):
            buf=buffers[0];buf[:]=self.data[offset:offset+len(buf)];return len(buf)
        def sync(self,fd): self.syncs.append(fd)
        def save(self):
            validate(rq,h,self.r,self.r['id']+'.json',self.uid);self.saved.append(dict(self.r))
        def execute(self,**kw):
            options=dict(write=self.write,read=self.read,sync=self.sync);options.update(kw)
            check=options.pop('check',lambda final=False:None);save=options.pop('save',self.save)
            with patch.object(fcntl,'fcntl',return_value=os.O_RDWR|os.O_DIRECT): run(rq,raw,7,self.r,check,save,Mock(),**options)
            self.r['finished']=40.;return self.receipt()
        def test_pair_is_only_test_authority(self):
            p=self.assess();self.assertTrue(p['destructive_test_eligible']);self.assertFalse(p['write_authorization']);self.assertEqual(p['confirmation_phrase'],PHRASE)
            self.assertNotEqual(p['confirmation_token'],rq.token(self.selected))
        def test_exact_instance_required(self):
            for k,v in [('port','2-3'),('boot_id','22345678-1234-1234-1234-123456789abc'),('machine','f'*64),('disk',dict(self.selected['disk'],diskseq='9'))]:
                p=self.assess(selected=dict(self.selected,**{k:v}));self.assertFalse(p['destructive_test_eligible']);self.assertIsNone(p['confirmation_token'])
        def test_history_partial_refused(self):
            self.assertFalse(self.assess(protected_partial=True)['destructive_test_eligible'])
        def test_differing_pair_refused(self):
            self.assertFalse(self.assess(self.rows(sha256='e'*64))['destructive_test_eligible'])
        def test_consumed_pair_refused_even_started(self):
            p=self.assess(self.rows()+[self.receipt()]);self.assertEqual(p['status'],'new_reads_after_write_required');self.assertIsNone(p['confirmation_token'])
        def test_prior_negative_retained_after_success(self):
            neg=dict(self.ro,id='f'*32,started=1.,finished=2.,status='error',code='read_io',read_bytes=0,sha256=None)
            rows=self.rows()+[rq.row(h,neg,neg['id']+'.json',self.uid)]
            p=self.assess(rows);self.assertTrue(p['destructive_test_eligible']);self.assertTrue(p['protected_gate']['blocked'])
            complete=self.receipt(status='complete',finished=40.,written_bytes=4096,synced_bytes=4096,read_bytes=4096)
            gate=h.selection_assessment(self.history(rows+[complete]),self.identity,'resume');self.assertTrue(gate['blocked'])
        def test_token_binds_pair(self):
            self.assertNotEqual(self.assess()['confirmation_token'],self.assess(self.rows(id='e'*32))['confirmation_token'])
        def test_initial_warning_and_invalid_records(self):
            self.assertEqual(self.receipt()['observations'][0]['outcome'],'warning')
            for kw in [dict(status='complete',finished=40.),dict(synced_bytes=512),dict(read_bytes=512),dict(pattern_chunk_bytes=512),dict(pair_ids=['a'*32]*2),dict(sync_failed=True),dict(started=float('nan'))]:
                with self.assertRaises(ValueError): self.receipt(**kw)
        def test_complete_full_write_and_read(self):
            row1=self.execute();self.assertEqual(self.r['status'],'complete');self.assertEqual(self.r['read_bytes'],4096)
            self.assertEqual(self.syncs,[7]);self.assertEqual(self.saved[0]['synced_bytes'],4096);self.assertEqual(row1['observations'][0]['outcome'],'positive')
            self.assertEqual(bytes(self.data),raw.pattern(bytes.fromhex(self.r['pattern_seed']),0,4096))
        def test_mismatch_negative(self):
            def wrong(fd,buf,off):
                n=self.read(fd,buf,off);buf[0][512]^=1;return n
            r=self.execute(read=wrong);self.assertEqual(self.r['code'],'mismatch');self.assertEqual(self.r['mismatch_bytes'],512)
            self.assertEqual(self.r['first_mismatch_offset'],512);self.assertTrue(h.selection_assessment(self.history([r]),self.identity,'create')['blocked'])
        def test_short_write_and_cleanup_sync(self):
            r=self.execute(write=Mock(return_value=1));self.assertEqual(self.r['code'],'short_write');self.assertEqual(self.r['written_bytes'],0);self.assertEqual(self.syncs,[7]);self.assertEqual(r['alert_codes'],['target_raw_write_error'])
        def test_io_write_and_read_negative(self):
            for phase in ('write','read'):
                self.r=initial(Mock(VERSION='test'),rq,self.uid,self.selected,4096,512,['d'*32,'a'*32]);self.r['started']=30.
                r=self.execute(**{phase:Mock(side_effect=OSError(errno.EIO,'EIO'))});self.assertEqual(self.r['code'],phase+'_io');self.assertTrue(h.selection_assessment(self.history([r]),self.identity,'create')['blocked'])
        def test_sync_failure_never_erased_by_retry(self):
            s=Mock(side_effect=[OSError(errno.EIO,'sync'),None]);reader=Mock()
            r=self.execute(sync=s,read=reader);reader.assert_not_called();self.assertEqual(self.r['code'],'sync_error');self.assertTrue(self.r['sync_failed']);self.assertEqual(s.call_count,2);self.assertEqual(r['observations'][0]['outcome'],'negative')
        def test_cancel_before_write(self):
            writer=Mock();r=self.execute(write=writer,check=Mock(side_effect=rq.Stop('cancelled','stop')))
            writer.assert_not_called();self.assertEqual(self.syncs,[]);self.assertEqual(self.r['status'],'interrupted');self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_final_guard_required(self):
            def check(final=False):
                if final: raise rq.Stop('power','stop')
            self.execute(check=check);self.assertEqual(self.r['status'],'interrupted');self.assertEqual(self.r['read_bytes'],4096)
        def test_checkpoint_error_stops_before_read(self):
            reader=Mock();self.execute(read=reader,save=Mock(side_effect=OSError('archive')));reader.assert_not_called();self.assertEqual(self.r['status'],'error')
        def test_wrong_descriptor_refused(self):
            with patch.object(fcntl,'fcntl',return_value=os.O_DIRECT|os.O_RDONLY):
                with self.assertRaises(ValueError): run(rq,raw,7,self.r,Mock(),Mock(),Mock())
        def test_protected_reader_budget_and_mode(self):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);folder=root/FOLDER;folder.mkdir(mode=0o700);p=folder/(self.r['id']+'.json');p.write_bytes(rq.canonical(self.r));p.chmod(0o600)
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    rows,err,n=read_rows(rq,h,fd,os.getuid(),self.uid,h.reserve_reader(rq.MAX_RECORD),10);self.assertEqual((len(rows),err,n),(1,[],1))
                    self.assertTrue(read_rows(rq,h,fd,os.getuid(),self.uid,h.reserve_reader(1),10)[1])
                    p.chmod(0o666);self.assertTrue(read_rows(rq,h,fd,os.getuid(),self.uid,h.reserve_reader(rq.MAX_RECORD),10)[1])
                finally: os.close(fd)
        def test_phrase_refusal_precedes_prepare(self):
            e=Mock();e.auth_uid.return_value=self.uid;e.installed_location.return_value=True
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(ValueError): supervise(e,rq,'/dev/sdz','a'*64,'NO')
            e.prepare_launch.assert_not_called()
        def test_lock_and_token_refusal_precede_open(self):
            e=Mock();e.auth_uid.return_value=self.uid;e.installed_location.return_value=True;e.load_qualification_history.return_value=h
            with tempfile.TemporaryDirectory() as tmp:
                e.BASE=Path(tmp);e.user_dir.return_value=e.BASE/'1000';fd=os.open(e.BASE/'launch.lock',os.O_CREAT|os.O_RDONLY,0o600)
                try:
                    with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)):
                        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        with self.assertRaises(RuntimeError): supervise(e,rq,'/dev/sdz','a'*64,PHRASE)
                        e.ensure_idle.assert_not_called();fcntl.flock(fd,fcntl.LOCK_UN)
                        with patch.object(rq,'selection',return_value=self.selected),patch(__name__+'.eligibility',return_value=dict(destructive_test_eligible=False,status='history_partial',confirmation_token=None)):
                            with self.assertRaises(ValueError): supervise(e,rq,'/dev/sdz','a'*64,PHRASE)
                finally: os.close(fd)
            e.load_raw_integrity.assert_not_called()
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

"""Mahal DEV37: one-shot administrative grant lifecycle, simulation only.
GPL-3.0-only. No grant is accepted by the actual deployment gate.
"""
import fcntl
import json
import os
import stat
import time
import uuid

FOLDER = 'requalification-grants'
TYPE = 'mahal-requalification-grant-test-v1'
ISSUE = 'CONFIRMER-AUTORISATION-TEST'
USE = 'CONSOMMER-SANS-ECRITURE'
REVOKE = 'CONFIRMER-REVOCATION'
MAX_RECORDS = 512
MAX_BYTES = 8 * 2**20 + MAX_RECORDS
MAX_AGE = 1800


def require(ok, message):
    if not ok:
        raise ValueError(message)


def clock():
    # CLOCK_BOOTTIME includes suspend. Never substitute wall time.
    return time.time(), time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def digest(rq, value):
    return rq.load_decision().hash_value(rq, value)


def validate(rq, h, r, name, uid):
    keys = {'schema', 'type', 'id', 'uid', 'identity', 'machine', 'boot_id', 'port', 'diskseq',
            'capacity_bytes', 'selection_sha256', 'decision_id', 'decision_sha256', 'chain_ids',
            'covered_incident_ids', 'issued_at', 'expires_at', 'issued_boot_ns', 'expires_boot_ns',
            'state', 'closed_at', 'test_task_id', 'version', 'write_authorization'}
    require(isinstance(r, dict) and set(r) == keys and type(r['schema']) is int and r['schema'] == 1 and
            r['type'] == TYPE and rq.valid(rq.ID, r['id']) and rq.valid(rq.ID, r['decision_id']) and
            name == r['decision_id'] + '.json' and r['id'] != r['decision_id'] and type(uid) is int and uid > 0 and
            type(r['uid']) is int and r['uid'] == uid and r['write_authorization'] is False,
            'Recu de simulation invalide.')
    i = h.identity_fields(r['identity'])
    require(i == r['identity'] and h.identity_key(i) is not None and type(r['capacity_bytes']) is int and
            0 < r['capacity_bytes'] < 2**63 and r['capacity_bytes'] == i['capacity_bytes'], 'Identite ou capacite invalide.')
    require(rq.valid(rq.HEX, r['machine']) and rq.valid(rq.BOOT, r['boot_id']) and rq.valid(rq.PORT, r['port']) and
            rq.valid(rq.SEQ, r['diskseq']) and rq.valid(rq.HEX, r['selection_sha256']) and rq.valid(rq.HEX, r['decision_sha256']),
            'Contexte ou empreinte invalide.')
    ids, incidents = r['chain_ids'], r['covered_incident_ids']
    require(isinstance(ids, list) and len(ids) == 4 and all(rq.valid(rq.ID, x) for x in ids) and len(set(ids)) == 4 and
            isinstance(incidents, list) and 0 < len(incidents) <= 128 and all(rq.valid(rq.ID, x) for x in incidents) and
            incidents == sorted(set(incidents)) and not set(ids) & set(incidents) and
            not {r['id'], r['decision_id']} & set(ids + incidents), 'References invalides.')
    a, b = r['issued_at'], r['expires_at']
    m, n = r['issued_boot_ns'], r['expires_boot_ns']
    require(rq.timestamp(a) and rq.timestamp(b) and a < b <= a + MAX_AGE and type(m) is int and type(n) is int and
            0 <= m < n < 2**63 and n-m <= int((b-a)*10**9), 'Echeance invalide.')
    require(isinstance(r['version'], str) and 0 < len(r['version']) <= 128, 'Version invalide.')
    if r['state'] == 'issued':
        require(r['closed_at'] is None and r['test_task_id'] is None, 'Recu initial contradictoire.')
    elif r['state'] == 'revoked':
        # Revocation remains possible after reboot or civil-clock rollback.
        require(rq.timestamp(r['closed_at']) and r['test_task_id'] is None, 'Revocation invalide.')
    elif r['state'] == 'consumed_test':
        require(rq.timestamp(r['closed_at']) and a <= r['closed_at'] < b and rq.valid(rq.ID, r['test_task_id']) and
                r['test_task_id'] not in ids + incidents + [r['id'], r['decision_id']], 'Consommation invalide.')
    else:
        raise ValueError('Etat inconnu.')
    return r


def read_registry(rq, h, root, uid, *, owner=0):
    """Independent bounded root-only store, not evidence and not a launch authority."""
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return [], []
    except OSError as exc:
        return [], [str(exc)]
    try:
        st = os.fstat(fd)
        require(st.st_uid == owner and not st.st_mode & 0o022, 'Registre parent non protege.')
        # Check folder independently, including unexpected names; the shared
        # reader accepts only canonical names and rejects unsafe receipt files.
        try:
            folder = os.open(FOLDER, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except FileNotFoundError:
            return [], []
        try:
            st = os.fstat(folder)
            require(st.st_uid == owner and not st.st_mode & 0o022, 'Registre de simulation non protege.')
            with os.scandir(folder) as entries:
                for count, entry in enumerate(entries, 1):
                    require(count <= MAX_RECORDS, 'Limite de registre atteinte.')
                    require(entry.name.endswith('.json') and rq.valid(rq.ID, entry.name[:-5]), 'Entree inattendue dans le registre de simulation.')
        finally:
            os.close(folder)
        rows, errors, count = rq.read_rows(h, fd, owner, uid, h.reserve_reader(MAX_BYTES), MAX_RECORDS,
                                           folder=FOLDER, row_factory=lambda h, r, name, uid: validate(rq, h, r, name, uid))
        if count != len(rows) or len({r['id'] for r in rows}) != len(rows) or len({r['decision_id'] for r in rows}) != len(rows):
            errors.append('Registre incomplet ou identifiants dupliques.')
        return rows, errors
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return [], [str(exc) or type(exc).__name__]
    finally:
        os.close(fd)


def assess(rq, h, history, selected, uid, records, errors, *, now, boot_ns):
    policy = rq.load_derogation().evaluate(rq, h, history, selected, uid, now=now)
    p = dict(schema=1, status=policy['status'], policy=policy, grant=None, issue_token=None, use_token=None,
             issue_phrase=ISSUE, use_phrase=USE, revoke_phrase=REVOKE, write_authorization=False,
             warning='Simulation uniquement. Le verrou de deploiement reste actif.')
    if errors:
        p.update(status='grant_registry_partial', registry_errors=errors[:10]); return p
    if not policy['candidate']:
        return p
    require(type(boot_ns) is int and 0 <= boot_ns < 2**63, 'Horloge noyau invalide.')
    dec = rq.load_decision(); rows = rq.load_derogation().exact_records(h, history, selected['identity'])
    review = next(r['requalification_decision'] for r in rows if r['id'] == policy['decision_id'])
    binding = dict(decision_id=review['id'], decision_sha256=digest(rq, review), selection_sha256=digest(rq, selected),
                   chain_ids=policy['chain_ids'], covered_incident_ids=policy['covered_incident_ids'], expires_at=policy['expires_at'])
    p['binding'] = binding
    found = [r for r in records if r['decision_id'] == review['id']]
    require(len(found) <= 1, 'Plusieurs recus pour un examen.')
    if not found:
        if len(records) >= MAX_RECORDS or len(binding['covered_incident_ids']) > 128:
            p['status'] = 'grant_registry_limit'; return p
        p.update(status='issue_test_grant_available', issue_token=digest(rq, dict(purpose=ISSUE, uid=uid, binding=binding)))
        return p
    r = found[0]; validate(rq, h, r, r['decision_id']+'.json', uid); p['grant'] = r
    if r['state'] != 'issued':
        p['status'] = 'grant_' + r['state']; return p
    if not all(r[k] == v for k, v in binding.items()) or not dec.same_instance(selected, r):
        p['status'] = 'grant_obsolete'; return p
    if now < r['issued_at'] or boot_ns < r['issued_boot_ns'] or now >= r['expires_at'] or boot_ns >= r['expires_boot_ns']:
        p['status'] = 'grant_expired_or_clock_invalid'; return p
    p.update(status='test_grant_available', use_token=digest(rq, dict(purpose=USE, uid=uid, grant=r, binding=binding)))
    return p


def initial(engine, rq, uid, selected, plan, now, boot_ns):
    require(plan['status'] == 'issue_test_grant_available' and plan['issue_token'], 'Aucune emission admise.')
    binding = plan['binding']; end = binding['expires_at']
    return dict(schema=1, type=TYPE, id=uuid.uuid4().hex, uid=uid, identity=selected['identity'], machine=selected['machine'],
                boot_id=selected['boot_id'], port=selected['port'], diskseq=selected['disk']['diskseq'], capacity_bytes=selected['disk']['size'],
                **binding, issued_at=now, issued_boot_ns=boot_ns, expires_boot_ns=boot_ns+int((end-now)*10**9),
                state='issued', closed_at=None, test_task_id=None, version=engine.VERSION, write_authorization=False)


def boundary(engine, rq, h, selected, user, uid):
    rq.check_selection(engine, h, selected, user)
    power = engine.power_snapshot()
    require(power.get('source') == 'ac' and power.get('source_quality') == 'confirmed', 'Secteur confirme requis.')
    engine.require_system_storage(uid)


def snapshot(engine, rq, h, uid, user, selected):
    root = engine.user_dir(uid)
    records, errors = read_registry(rq, h, root, uid)
    now, boot_ns = clock()
    p = assess(rq, h, h.protected_history(root), selected, uid, records, errors, now=now, boot_ns=boot_ns)
    if p['issue_token'] or p['use_token']:
        boundary(engine, rq, h, selected, user, uid)
        require(rq.selection(engine, h, selected['disk']['path'], user) == selected, 'Selection modifiee.')
    return p, now, boot_ns


def plan(engine, rq, device):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Consulter sans sudo.')
    uid = os.getuid(); h = engine.load_qualification_history(); user = engine.pwd.getpwuid(uid).pw_name
    selected = rq.selection(engine, h, device, user)
    p, _, _ = snapshot(engine, rq, h, uid, user, selected)
    return p


def listing(engine, rq):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Consulter sans sudo.')
    uid = os.getuid(); h = engine.load_qualification_history()
    rows, errors = read_registry(rq, h, engine.user_dir(uid), uid)
    return dict(schema=1, records=rows, partial=bool(errors), errors=errors, write_authorization=False,
                warning='Etats historiques uniquement ; le plan revalide les conditions actuelles.')


def supervise(engine, rq, action, target, confirmation, phrase):
    uid = engine.auth_uid()
    require(engine.installed_location() and os.geteuid() == 0, 'Superviseur installe et pkexec requis.')
    require(action in ('issue','use','revoke'), 'Action inconnue.')
    if action == 'revoke':
        require(phrase == REVOKE and rq.valid(rq.ID, target) and confirmation is None, 'Identifiant d examen et confirmation requis.')
    else:
        require(phrase == (ISSUE if action == 'issue' else USE) and rq.valid(rq.DISK, target) and rq.valid(rq.HEX, confirmation), 'Disque, jeton et confirmation explicite requis.')
    gid = engine.prepare_launch(uid); h = engine.load_qualification_history(); user = engine.pwd.getpwuid(uid).pw_name
    lock = os.open(engine.BASE/'launch.lock', os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(lock)
        require(st.st_uid == 0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022 and st.st_nlink == 1, 'Verrou systeme non sur.')
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Une operation Mahal est deja en cours.')
        engine.ensure_idle(); engine.require_system_storage(uid)
        root = engine.user_dir(uid); folder = root/FOLDER
        if action == 'revoke':
            # Revocation needs no connected USB, no candidate and no AC check.
            records, errors = read_registry(rq,h,root,uid)
            require(not errors,'Registre de simulation partiel.')
            found = [r for r in records if r['decision_id'] == target]
            require(len(found) == 1 and found[0]['state'] == 'issued','Aucun recu initial revocable.')
            r = dict(found[0],state='revoked',closed_at=time.time())
        else:
            selected = rq.selection(engine,h,target,user)
            def current():
                p,now,ns = snapshot(engine,rq,h,uid,user,selected)
                key = 'issue_token' if action == 'issue' else 'use_token'
                require(p[key] is not None and p[key] == confirmation,'Action refusee : '+p['status']+' ; recalculer le plan.')
                return p,now,ns
            current()
            engine.load_storage_guard().Guard().directory(folder)
            engine.protected_dir(folder,0o750,gid); engine.fsync_dir(folder.parent)
            p,now,ns = current()
            if action == 'issue':
                r = initial(engine,rq,uid,selected,p,now,ns)
            else:
                r = dict(p['grant'],state='consumed_test',closed_at=now,test_task_id=uuid.uuid4().hex)
        path = folder/(r['decision_id']+'.json')
        validate(rq,h,r,path.name,uid)
        require(len(json.dumps(r,ensure_ascii=False).encode('utf-8')) <= rq.MAX_RECORD,'Recu trop volumineux.')
        engine.require_system_storage(uid); engine.load_storage_guard().Guard().directory(folder)
        if action == 'issue':
            require(not os.path.lexists(path),'Un recu existe deja pour cet examen.')
        else:
            require(os.path.lexists(path),'Recu initial absent.')
        if action != 'revoke':
            # Final revalidation before atomic transition, no USB descriptor open.
            final,now,ns = current()
            if action == 'issue':
                r = initial(engine,rq,uid,selected,final,now,ns)
            else:
                r = dict(final['grant'],state='consumed_test',closed_at=now,test_task_id=r['test_task_id'])
            validate(rq,h,r,path.name,uid)
            require(len(json.dumps(r,ensure_ascii=False).encode('utf-8')) <= rq.MAX_RECORD,'Recu trop volumineux.')
            wall, boot = clock()
            require(now <= wall < r['expires_at'] and ns <= boot < r['expires_boot_ns'], 'Echeance ou horloge modifiee avant enregistrement.')
        engine.atomic_json(path,r,0o640,gid)
        print(json.dumps(r,ensure_ascii=False,indent=2,allow_nan=False))
        return 0
    finally:
        os.close(lock)


def self_test(rq, h):
    import tempfile
    import unittest
    from pathlib import Path
    from unittest.mock import Mock, patch

    class Tests(unittest.TestCase):
        def setUp(self):
            self.uid = 1000
            self.dec = rq.load_decision()
            self.identity = h.identity_fields(dict(model='Test', capacity_bytes=4096, serial='SERIAL-A', usb_serial='USB-A', vid='1234', pid='5678'))
            self.selected = dict(schema=1, disk=dict(path='/dev/sdz',size=4096,diskseq='9'), identity=self.identity,
                                 machine='b'*64, boot_id='12345678-1234-1234-1234-123456789abc', port='2-3')
            source = dict(self.selected, disk=dict(self.selected['disk'],diskseq='8'),port='2-2')
            a = dict(schema=1,type=rq.TYPE,id='a'*32,uid=self.uid,identity=self.identity,machine=source['machine'],boot_id=source['boot_id'],port='2-1',diskseq='7',kernel='test',version='test',capacity_bytes=4096,sector_bytes=512,started=10.,finished=11.,status='complete',read_bytes=4096,sha256='c'*64,code=None,message='test')
            b = dict(a,id='b'*32,port='2-2',diskseq='8',started=20.,finished=21.)
            neg = dict(a,id='f'*32,started=1.,finished=2.,status='error',code='read_io',read_bytes=0,sha256=None)
            w = rq.load_write().initial(Mock(VERSION='test'),rq,self.uid,source,4096,512,[b['id'],a['id']])
            w.update(started=30.,finished=40.,status='complete',written_bytes=4096,synced_bytes=4096,read_bytes=4096)
            p = rq.load_persistence().initial(Mock(VERSION='test'),rq,self.uid,self.selected,w,4096,512)
            p.update(started=50.,finished=60.,status='complete',read_bytes=4096)
            self.rows = [rq.row(h,r,r['id']+'.json',self.uid) for r in (a,b,neg)]
            self.rows[2]['alert_codes']=['target_raw_read_error']
            self.rows.extend([rq.load_write().row(rq,h,w,w['id']+'.json',self.uid),rq.load_persistence().row(rq,h,p,p['id']+'.json',self.uid,w)])
            plan = self.dec.assessment(rq,h,self.history(),self.selected,self.uid,now=70.)
            self.review = self.dec.initial(Mock(VERSION='test'),rq,self.uid,plan);self.review['created']=70.
            self.rows.append(self.dec.row(rq,h,self.review,self.review['id']+'.json',self.uid,self.rows))
            self.now=100.; self.ns=10**11
            self.engine=Mock(VERSION='test')
            self.initial_plan=self.assess()
            self.r=initial(self.engine,rq,self.uid,self.selected,self.initial_plan,self.now,self.ns)
        def history(self,rows=None,**kw):
            groups,unassigned=h.group_rows(self.rows if rows is None else rows)
            return dict(groups=groups,unassigned=unassigned,**kw)
        def assess(self,records=(),errors=(),selected=None,now=None,ns=None,history=None,uid=None):
            return assess(rq,h,self.history() if history is None else history,selected or self.selected,self.uid if uid is None else uid,list(records),list(errors),now=self.now if now is None else now,boot_ns=self.ns if ns is None else ns)
        def valid(self,**change):
            r=dict(self.r,**change);return validate(rq,h,r,self.review['id']+'.json',self.uid)
        def test_issue_only_simulation(self):
            p=self.initial_plan;self.assertEqual(p['status'],'issue_test_grant_available');self.assertTrue(p['issue_token']);self.assertIsNone(p['use_token']);self.assertFalse(p['write_authorization']);self.assertFalse(self.valid()['write_authorization'])
        def test_token_domains(self):
            p=self.assess([self.r]);self.assertEqual(p['status'],'test_grant_available');self.assertIsNone(p['issue_token']);self.assertNotEqual(p['use_token'],self.initial_plan['issue_token'])
        def test_consumed_never_reissues(self):
            r=self.valid(state='consumed_test',closed_at=110.,test_task_id='7'*32);p=self.assess([r]);self.assertEqual(p['status'],'grant_consumed_test');self.assertIsNone(p['issue_token']);self.assertIsNone(p['use_token'])
        def test_revoked_never_reissues(self):
            r=self.valid(state='revoked',closed_at=90.);p=self.assess([r]);self.assertEqual(p['status'],'grant_revoked');self.assertIsNone(p['issue_token']);self.assertIsNone(p['use_token'])
        def test_expiry_monotonic_even_wall_rollback(self):
            p=self.assess([self.r],now=101.,ns=self.r['expires_boot_ns']);self.assertEqual(p['status'],'grant_expired_or_clock_invalid');self.assertIsNone(p['issue_token']);self.assertIsNone(p['use_token'])
        def test_clock_rollback(self):
            for opts in (dict(now=99.),dict(ns=self.ns-1)):
                self.assertEqual(self.assess([self.r],**opts)['status'],'grant_expired_or_clock_invalid')
        def test_wall_expiry(self):
            p=self.assess([self.r],now=self.r['expires_at']);self.assertIsNone(p['use_token']);self.assertIsNone(p['issue_token'])
        def test_same_context(self):
            for selected in (dict(self.selected,port='2-4'),dict(self.selected,boot_id='22345678-1234-1234-1234-123456789abc'),dict(self.selected,disk=dict(self.selected['disk'],diskseq='10'))):
                self.assertIsNone(self.assess([self.r],selected=selected)['use_token'])
        def test_path_change_binding(self):
            p=self.assess([self.r],selected=dict(self.selected,disk=dict(self.selected['disk'],path='/dev/sdy')));self.assertEqual(p['status'],'grant_obsolete')
        def test_new_observation(self):
            rows=self.rows+[dict(self.rows[2],id='e'*32,date=75.,updated=76.)];p=self.assess([self.r],history=self.history(rows));self.assertIsNone(p['use_token']);self.assertIsNone(p['issue_token'])
        def test_partial_history_and_registry(self):
            self.assertIsNone(self.assess([self.r],history=self.history(protected_partial=True))['use_token']);self.assertEqual(self.assess([self.r],['error'])['status'],'grant_registry_partial')
        def test_invalid_uid(self):
            self.assertIsNone(self.assess([self.r],uid=1001)['use_token'])
        def test_invalid_record(self):
            for changes in (dict(write_authorization=True),dict(state='consumed_test'),dict(state='revoked'),dict(issued_at=float('nan')),dict(expires_boot_ns=self.r['expires_boot_ns']+1),dict(uid=1001),dict(selection_sha256='bad'),dict(covered_incident_ids=['f'*32]*2),dict(state='issued',closed_at=110.)):
                with self.assertRaises(ValueError):self.valid(**changes)
        def test_record_limit(self):
            records=[dict(self.r,decision_id=f'{i+1:032x}') for i in range(MAX_RECORDS)];self.assertEqual(self.assess(records)['status'],'grant_registry_limit')
        def test_duplicate_refused(self):
            with self.assertRaises(ValueError):self.assess([self.r,dict(self.r,id='7'*32)])
        def test_decision_hash_binding(self):
            self.assertEqual(self.assess([dict(self.r,decision_sha256='1'*64)])['status'],'grant_obsolete')
        def test_protected_registry(self):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);folder=root/FOLDER;folder.mkdir(mode=0o700);p=folder/(self.r['decision_id']+'.json');p.write_bytes(rq.canonical(self.r));p.chmod(0o600)
                def read():return read_registry(rq,h,root,self.uid,owner=os.getuid())
                self.assertEqual(read(),([self.r],[]));p.chmod(0o666);self.assertTrue(read()[1]);p.chmod(0o600)
                p.unlink();p.symlink_to('/dev/null');self.assertTrue(read()[1]);p.unlink();(folder/'unexpected').touch();self.assertTrue(read()[1])
        def test_root_directory_protection(self):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);root.chmod(0o777);self.assertTrue(read_registry(rq,h,root,self.uid,owner=os.getuid())[1])
        def test_live_gate_unchanged(self):
            self.assertTrue(self.assess([self.r])['policy']['protected_gate']['blocked'])
            with patch.object(h,'protected_history',return_value=self.history()):
                for cfg in (dict(mode='create'),dict(mode='resume'),dict(mode='resume',repair_plan={})):
                    with self.assertRaisesRegex(RuntimeError,'D\u00e9ploiement refus\u00e9'):
                        h.protected_launch_guard(cfg,self.identity,Path('/nonexistent/1000'))
        def test_bad_confirmation_before_prepare(self):
            e=self.engine;e.auth_uid.return_value=self.uid;e.installed_location.return_value=True
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(ValueError):supervise(e,rq,'issue','/dev/sdz','a'*64,'NO')
            e.prepare_launch.assert_not_called()
        def test_supervisor_lifecycle_no_io(self):
            e=self.engine;e.auth_uid.return_value=self.uid;e.installed_location.return_value=True;e.load_qualification_history.return_value=h;e.power_snapshot.return_value=dict(source='ac',source_quality='confirmed')
            with tempfile.TemporaryDirectory() as tmp:
                e.BASE=Path(tmp);root=e.BASE/'1000';root.mkdir();folder=root/FOLDER;e.user_dir.return_value=root
                e.protected_dir.side_effect=lambda p,*args:p.mkdir(exist_ok=True)
                records=[]
                def atomic(p,r,*args):
                    p.write_bytes(rq.canonical(r));records[:]=[dict(r)]
                e.atomic_json.side_effect=atomic
                with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)),patch.object(rq,'selection',return_value=self.selected),patch.object(rq,'check_selection',create=True),patch.object(h,'protected_history',return_value=self.history()),patch(__name__+'.clock',return_value=(self.now,self.ns)),patch(__name__+'.read_registry',side_effect=lambda *a,**kw:(records.copy(),[])),patch('builtins.print'):
                    with self.assertRaises(ValueError):supervise(e,rq,'issue','/dev/sdz','e'*64,ISSUE)
                    e.atomic_json.assert_not_called()
                    self.assertEqual(supervise(e,rq,'issue','/dev/sdz',self.initial_plan['issue_token'],ISSUE),0)
                    p=self.assess(records);self.assertTrue(p['use_token']);self.assertEqual(records[0]['state'],'issued')
                    with self.assertRaises(ValueError):supervise(e,rq,'issue','/dev/sdz',self.initial_plan['issue_token'],ISSUE)
                    self.assertEqual(supervise(e,rq,'use','/dev/sdz',p['use_token'],USE),0);self.assertEqual(records[0]['state'],'consumed_test')
                    with self.assertRaises(ValueError):supervise(e,rq,'use','/dev/sdz',p['use_token'],USE)
                    with self.assertRaises(ValueError):supervise(e,rq,'revoke',self.review['id'],None,REVOKE)
            self.assertEqual(e.atomic_json.call_count,2);e.load_raw_integrity.assert_not_called();e.launch_locked.assert_not_called()
        def test_revocation_without_usb(self):
            e=self.engine;e.auth_uid.return_value=self.uid;e.installed_location.return_value=True;e.load_qualification_history.return_value=h
            with tempfile.TemporaryDirectory() as tmp:
                e.BASE=Path(tmp);root=e.BASE/'1000';folder=root/FOLDER;folder.mkdir(parents=True);e.user_dir.return_value=root;(folder/(self.review['id']+'.json')).write_bytes(rq.canonical(self.r))
                with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)),patch.object(rq,'selection') as select,patch(__name__+'.read_registry',return_value=([self.r],[])),patch.object(time,'time',return_value=99.),patch('builtins.print'):
                    self.assertEqual(supervise(e,rq,'revoke',self.review['id'],None,REVOKE),0);select.assert_not_called()
                    self.assertEqual(e.atomic_json.call_args.args[1]['state'],'revoked');e.power_snapshot.assert_not_called();e.load_raw_integrity.assert_not_called()
        def test_boundary_power(self):
            e=self.engine;e.power_snapshot.return_value=dict(source='battery',source_quality='confirmed')
            with patch.object(rq,'check_selection',create=True):
                with self.assertRaises(ValueError):boundary(e,rq,h,self.selected,'test',self.uid)
            e.require_system_storage.assert_not_called()
        def test_plan_and_listing_root_refused(self):
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(ValueError):plan(self.engine,rq,'/dev/sdz')
                with self.assertRaises(ValueError):listing(self.engine,rq)
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

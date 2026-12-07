"""Mahal DEV35: protected administrative review, no deployment authorization.
GPL-3.0-only. A review is not a certificate and does not change the gate.
"""
import fcntl
import hashlib
import json
import os
import stat
import sys
import time
import uuid

FOLDER = 'requalification-decisions'
TYPE = 'mahal-requalification-decision-v1'
PROVENANCE = 'examen administratif systeme protege'
PHRASE = 'CONFIRMER-EXAMEN-SANS-LEVEE'
READ_PROVENANCE = 'lecture directe syst\u00e8me prot\u00e9g\u00e9e'
WRITE_PROVENANCE = 'essai direct syst\u00e8me prot\u00e9g\u00e9'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def hash_value(rq, value):
    return hashlib.sha256(rq.canonical(value)).hexdigest()


def select_records(rows, key, provenance):
    return sorted((r[key] for r in rows if r.get('provenance') == provenance and isinstance(r.get(key), dict)),
                  key=lambda r: (r['started'], r['id']), reverse=True)


def validate_chain(rq, h, chain, uid):
    """Four original receipts, in chronological order, not a local report."""
    require(isinstance(chain, list) and len(chain) == 4, 'Quatre recus proteges requis.')
    a, b, w, p = chain
    for r in (a, b):
        rq.validate_record(h, r, r['id'] + '.json', uid)
    rq.load_write().validate(rq, h, w, w['id'] + '.json', uid)
    rq.load_persistence().validate(rq, h, p, p['id'] + '.json', uid, w)
    require(len({r['id'] for r in chain}) == 4 and all(r['status'] == 'complete' for r in chain), 'Chaine incomplete ou identifiants dupliques.')
    require(all((r['identity'], r['machine'], r['boot_id'], r['capacity_bytes'], r['sector_bytes']) ==
                (a['identity'], a['machine'], a['boot_id'], a['capacity_bytes'], a['sector_bytes']) for r in chain), 'Contexte ou geometrie discordants.')
    require(a['sha256'] == b['sha256'] and a['port'] != b['port'] and a['diskseq'] != b['diskseq'], 'Paire RO non concordante.')
    require(w['pair_ids'] == [b['id'], a['id']] and (w['port'], w['diskseq']) == (b['port'], b['diskseq']), 'Essai ecriture non lie a la seconde lecture.')
    require(all(x['finished'] <= y['started'] for x, y in zip(chain, chain[1:])), 'Chronologie non confirmee.')
    return chain


def chain_from_rows(rq, h, rows, ids, uid):
    specs = [('requalification_read', READ_PROVENANCE), ('requalification_read', READ_PROVENANCE),
             ('requalification_write', WRITE_PROVENANCE), ('requalification_persistence', rq.load_persistence().PROVENANCE)]
    chain = []
    for ident, (key, provenance) in zip(ids, specs):
        found = [r for r in rows if r.get('id') == ident]
        require(len(found) == 1 and found[0].get('provenance') == provenance and isinstance(found[0].get(key), dict) and found[0][key]['id'] == ident, 'Reference protegee absente ou ambigue.')
        chain.append(found[0][key])
    return validate_chain(rq, h, chain, uid)


def same_instance(selected, r):
    return (selected['identity'], selected['machine'], selected['boot_id'], selected['port'], selected['disk']['diskseq'], selected['disk']['size']) == (
        r['identity'], r['machine'], r['boot_id'], r['port'], r['diskseq'], r['capacity_bytes'])


def evidence_digest(rq, rows):
    # Hash only the normalized fields needed for the review. Order-independent;
    # all exact-group records are covered, including historical negatives.
    fields = ('id', 'kind', 'date', 'updated', 'status', 'identity', 'observations', 'alert_codes', 'operation_warning', 'provenance')
    hashes = [hash_value(rq, {k: r.get(k) for k in fields}) for r in rows if r.get('provenance') != PROVENANCE]
    return hash_value(rq, sorted(hashes))


def assessment(rq, h, history, selected, uid, *, now=None):
    now = time.time() if now is None else now
    identity = selected['identity']
    gate = h.selection_assessment(history, identity, 'resume')
    status = 'history_partial'
    chain = []
    exact = next((g for g in history.get('groups', []) if g['id'] == h.identity_key(identity) and g['identity'] == identity), None)
    rows = (exact or {}).get('records', [])
    digest = None
    if gate['partial'] or gate['protected_partial']:
        pass
    elif gate['ambiguous'] or gate['related_unassigned'] or h.identity_key(identity) is None:
        status = 'identity_ambiguous'
    elif not gate['blocked']:
        status = 'no_restriction_to_review'
    else:
        writes = select_records(rows, 'requalification_write', WRITE_PROVENANCE)
        checks = select_records(rows, 'requalification_persistence', rq.load_persistence().PROVENANCE)
        reads = select_records(rows, 'requalification_read', READ_PROVENANCE)
        if not writes or not checks or len(reads) < 2:
            status = 'measurements_needed'
        elif writes[0]['status'] != 'complete' or checks[0]['status'] != 'complete':
            status = 'latest_incomplete'
        elif checks[0]['reference_id'] != writes[0]['id']:
            status = 'latest_reference_mismatch'
        else:
            try:
                ids = list(reversed(writes[0]['pair_ids'])) + [writes[0]['id'], checks[0]['id']]
                chain = chain_from_rows(rq, h, rows, ids, uid)
                require([r['id'] for r in reads[:2]] == [ids[1], ids[0]], 'Lectures plus recentes ou paire non courante.')
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                status = 'chain_invalid_or_superseded'
            else:
                if not same_instance(selected, chain[-1]):
                    status = 'latest_persistence_instance_required'
                elif not rq.timestamp(now) or chain[-1]['finished'] > now:
                    status = 'clock_chronology_unconfirmed'
                else:
                    status = 'eligible_for_administrative_review'
                    for row in rows:
                        if row.get('id') in ids or row.get('provenance') == PROVENANCE:
                            continue
                        dates = [row.get('date'), row.get('updated')]
                        # Require a known start and no malformed non-null end.
                        if not rq.timestamp(dates[0]) or (dates[1] is not None and not rq.timestamp(dates[1])):
                            status = 'history_date_unknown'; break
                        if max(v for v in dates if rq.timestamp(v)) >= chain[0]['started']:
                            status = 'intervening_or_new_observation'; break
                    if status == 'eligible_for_administrative_review':
                        digest = evidence_digest(rq, rows)
    eligible = status == 'eligible_for_administrative_review'
    chain_ids = [r['id'] for r in chain] if eligible else []
    chain_sha = hash_value(rq, chain) if eligible else None
    decisions = [r['requalification_decision'] for r in rows if r.get('provenance') == PROVENANCE and isinstance(r.get('requalification_decision'), dict)]
    decisions.sort(key=lambda r: (r['created'], r['id']), reverse=True)
    latest = decisions[0] if decisions else None
    current = bool(eligible and latest and latest['chain_ids'] == chain_ids and latest['chain_sha256'] == chain_sha and latest['evidence_sha256'] == digest and same_instance(selected, latest) and chain[-1]['finished'] <= latest['created'] <= now)
    token = hash_value(rq, dict(purpose=TYPE, selection=selected, chain=chain_sha, evidence=digest, previous=latest['id'] if latest else None)) if eligible and not current else None
    return dict(schema=1, status=status, review_eligible=eligible, review_recordable=bool(token), confirmation_token=token,
                confirmation_phrase=PHRASE, selection=selected, chain_ids=chain_ids, chain_sha256=chain_sha,
                evidence_sha256=digest, latest_decision_id=latest['id'] if latest else None,
                decision_status='recorded_current' if current else 'obsolete_or_unconfirmed' if latest else 'not_recorded',
                protected_gate=gate, write_authorization=False,
                warning='Examen administratif seulement : les restrictions de deploiement restent integralement applicables.')


def initial(engine, rq, uid, plan):
    selected = plan['selection']
    return dict(schema=1, type=TYPE, id=uuid.uuid4().hex, uid=uid, identity=selected['identity'],
                machine=selected['machine'], boot_id=selected['boot_id'], port=selected['port'], diskseq=selected['disk']['diskseq'],
                capacity_bytes=selected['disk']['size'], chain_ids=list(plan['chain_ids']), chain_sha256=plan['chain_sha256'],
                evidence_sha256=plan['evidence_sha256'], created=time.time(), kernel=os.uname().release, version=engine.VERSION,
                decision='reviewed_without_release', write_authorization=False)


def validate(rq, h, r, name, uid, rows):
    keys = {'schema', 'type', 'id', 'uid', 'identity', 'machine', 'boot_id', 'port', 'diskseq', 'capacity_bytes',
            'chain_ids', 'chain_sha256', 'evidence_sha256', 'created', 'kernel', 'version', 'decision', 'write_authorization'}
    require(isinstance(r, dict) and set(r) == keys and type(r['schema']) is int and r['schema'] == 1 and r['type'] == TYPE and
            rq.valid(rq.ID, r['id']) and r['id'] + '.json' == name and type(uid) is int and uid > 0 and type(r['uid']) is int and r['uid'] == uid,
            'Recu administratif invalide.')
    require(r['decision'] == 'reviewed_without_release' and r['write_authorization'] is False, 'Une decision DEV35 ne peut autoriser une ecriture.')
    ids = r['chain_ids']
    require(isinstance(ids, list) and len(ids) == 4 and all(rq.valid(rq.ID, x) for x in ids) and len(set(ids)) == 4 and r['id'] not in ids,
            'Identifiants de chaine invalides.')
    require(rq.valid(rq.HEX, r['chain_sha256']) and rq.valid(rq.HEX, r['evidence_sha256']) and rq.timestamp(r['created']), 'Empreinte ou date invalide.')
    chain = chain_from_rows(rq, h, rows, ids, uid)
    p = chain[-1]
    require(hash_value(rq, chain) == r['chain_sha256'] and all(r[k] == p[k] for k in ('identity', 'machine', 'boot_id', 'port', 'diskseq', 'capacity_bytes')) and type(r['capacity_bytes']) is int and p['finished'] <= r['created'], 'Chaine ou contexte non concordant.')
    require(all(isinstance(r[k], str) and 0 < len(r[k]) <= lim for k, lim in [('kernel', 256), ('version', 128)]), 'Metadonnees invalides.')
    return r


def row(rq, h, r, name, uid, refs):
    validate(rq, h, r, name, uid, refs)
    i = r['identity']
    return dict(id=r['id'], kind='requalification-examen', status='success', date=r['created'], updated=r['created'],
                identity=i, group=h.identity_key(i), observations=[dict(axis='qualification', outcome='warning', text='Examen administratif enregistre sans levee des restrictions.')],
                alert_codes=[], operation_warning=False, provenance=PROVENANCE, sources=['examen protege ' + r['id']],
                model_label=i['model'], machine=r['machine'], kernel=r['kernel'], version=r['version'], port=r['port'], link_mbps=None,
                scope='examen des quatre recus proteges, sans operation USB', expected_bytes=r['capacity_bytes'], tested_bytes=None,
                message='Aucune autorisation de deploiement.', requalification_decision=dict(r))


def read_rows(rq, h, root_fd, owner, uid, reserve, max_records, refs):
    # Index once rather than scan all receipts once per decision.
    index = {}
    for r in refs:
        index.setdefault(r['id'], []).append(r)
    def factory(h, r, name, uid):
        ids = r.get('chain_ids')
        require(isinstance(ids, list) and len(ids) == 4 and all(rq.valid(rq.ID, x) for x in ids), 'References invalides.')
        subset = [item for ident in ids for item in index.get(ident, [])]
        return row(rq, h, r, name, uid, subset)
    return rq.read_rows(h, root_fd, owner, uid, reserve, max_records, folder=FOLDER, row_factory=factory)


def plan(engine, rq, device):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Consulter sans sudo.')
    uid = os.getuid(); h = engine.load_qualification_history()
    selected = rq.selection(engine, h, device, engine.pwd.getpwuid(uid).pw_name)
    return assessment(rq, h, h.protected_history(engine.user_dir(uid)), selected, uid)


def supervise(engine, rq, device, confirmation, phrase):
    uid = engine.auth_uid()
    require(engine.installed_location() and os.geteuid() == 0, 'Examen reserve au superviseur installe autorise par pkexec.')
    require(phrase == PHRASE and rq.valid(rq.DISK, device) and rq.valid(rq.HEX, confirmation), 'Disque, jeton et confirmation explicite requis.')
    gid = engine.prepare_launch(uid); user = engine.pwd.getpwuid(uid).pw_name; h = engine.load_qualification_history()
    lock = os.open(engine.BASE / 'launch.lock', os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(lock)
        require(st.st_uid == 0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022 and st.st_nlink == 1, 'Verrou systeme non sur.')
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Une operation Mahal est deja en cours.')
        engine.ensure_idle()
        selected = rq.selection(engine, h, device, user)
        def current():
            require(rq.selection(engine, h, device, user) == selected, 'Selection modifiee.')
            history = h.protected_history(engine.user_dir(uid))
            p = assessment(rq, h, history, selected, uid)
            require(p['review_recordable'] and p['confirmation_token'] == confirmation, 'Examen refuse : ' + p['status'] + ' ; recalculer le plan.')
            return p, history
        p, _ = current()
        engine.require_system_storage(uid)
        folder = engine.user_dir(uid) / FOLDER
        engine.load_storage_guard().Guard().directory(folder)
        engine.protected_dir(folder, 0o750, gid); engine.fsync_dir(folder.parent)
        p, history = current()
        r = initial(engine, rq, uid, p)
        refs = [row for group in history['groups'] if group['identity'] == selected['identity'] for row in group['records']]
        path = folder / (r['id'] + '.json')
        validate(rq, h, r, path.name, uid, refs)
        require(len(rq.canonical(r)) <= rq.MAX_RECORD and not os.path.lexists(path), 'Recu trop volumineux ou identifiant deja utilise.')
        engine.require_system_storage(uid); engine.load_storage_guard().Guard().directory(folder)
        require(rq.selection(engine, h, device, user) == selected, 'Selection modifiee avant enregistrement.')
        # No open of the USB device, no change to the deployment gate.
        engine.atomic_json(path, r, 0o640, gid)
        print(json.dumps(r, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    finally: os.close(lock)


def self_test(rq, h):
    import tempfile
    import unittest
    from pathlib import Path
    from unittest.mock import Mock, patch

    class Tests(unittest.TestCase):
        def setUp(self):
            self.uid = 1000
            self.identity = h.identity_fields(dict(model='Test', capacity_bytes=4096, serial='SERIAL-A', usb_serial='USB-A', vid='1234', pid='5678'))
            self.selected = dict(schema=1, disk=dict(path='/dev/sdz', size=4096, diskseq='9'), identity=self.identity,
                                 machine='b'*64, boot_id='12345678-1234-1234-1234-123456789abc', port='2-3')
            source = dict(self.selected, disk=dict(self.selected['disk'], diskseq='8'), port='2-2')
            self.a = dict(schema=1, type=rq.TYPE, id='a'*32, uid=self.uid, identity=self.identity, machine=source['machine'], boot_id=source['boot_id'], port='2-1', diskseq='7', kernel='test', version='test', capacity_bytes=4096, sector_bytes=512, started=10., finished=11., status='complete', read_bytes=4096, sha256='c'*64, code=None, message='test')
            self.b = dict(self.a, id='b'*32, port='2-2', diskseq='8', started=20., finished=21.)
            self.w = rq.load_write().initial(Mock(VERSION='test'), rq, self.uid, source, 4096, 512, [self.b['id'], self.a['id']])
            self.w.update(started=30., finished=40., status='complete', written_bytes=4096, synced_bytes=4096, read_bytes=4096)
            self.p = rq.load_persistence().initial(Mock(VERSION='test'), rq, self.uid, self.selected, self.w, 4096, 512)
            self.p.update(started=50., finished=60., status='complete', read_bytes=4096)
            self.neg = dict(self.a, id='f'*32, started=1., finished=2., status='error', code='read_io', read_bytes=0, sha256=None)
        def records(self):
            return [rq.row(h, r, r['id']+'.json', self.uid) for r in (self.a, self.b, self.neg)] + [rq.load_write().row(rq, h, self.w, self.w['id']+'.json', self.uid), rq.load_persistence().row(rq, h, self.p, self.p['id']+'.json', self.uid, self.w)]
        def history(self, rows, **kw):
            groups, unassigned = h.group_rows(rows)
            return dict(groups=groups, unassigned=unassigned, **kw)
        def assess(self, rows=None, selected=None, **kw):
            return assessment(rq, h, self.history(self.records() if rows is None else rows, **kw), selected or self.selected, self.uid, now=100.)
        def decision(self):
            r = initial(Mock(VERSION='test'), rq, self.uid, self.assess()); r['created'] = 70.
            return r
        def decrow(self, r=None):
            r = self.decision() if r is None else r
            return row(rq, h, r, r['id']+'.json', self.uid, self.records())
        def test_valid_chain_no_authorization(self):
            p = self.assess(); self.assertTrue(p['review_recordable']); self.assertFalse(p['write_authorization']); self.assertTrue(p['protected_gate']['blocked'])
            self.assertEqual(p['chain_ids'], [r['id'] for r in (self.a, self.b, self.w, self.p)])
        def test_no_restriction(self):
            self.assertEqual(self.assess([r for r in self.records() if r['id'] != self.neg['id']])['status'], 'no_restriction_to_review')
        def test_partial(self):
            self.assertFalse(self.assess(protected_partial=True)['review_eligible'])
        def test_ambiguous(self):
            rows = self.records(); rows[0]['archive_conflict'] = True
            self.assertEqual(self.assess(rows)['status'], 'identity_ambiguous')
        def test_import_cannot_be_reference(self):
            rows = self.records(); rows[-1]['provenance'] = 'import utilisateur'
            self.assertFalse(self.assess(rows)['review_eligible'])
        def test_latest_incomplete(self):
            p = dict(self.p, id='e'*32, started=65., finished=None, status='started', read_bytes=0)
            self.assertEqual(self.assess(self.records()+[rq.load_persistence().row(rq,h,p,p['id']+'.json',self.uid,self.w)])['status'], 'latest_incomplete')
        def test_new_incident(self):
            r = dict(self.neg, id='e'*32, started=65., finished=66.)
            self.assertEqual(self.assess(self.records()+[rq.row(h,r,r['id']+'.json',self.uid)])['status'], 'chain_invalid_or_superseded')
        def test_other_observation_invalidates(self):
            r = dict(self.records()[2], id='e'*32, date=65., updated=66., provenance='journal systeme protege')
            r.pop('requalification_read')
            self.assertEqual(self.assess(self.records()+[r])['status'], 'intervening_or_new_observation')
        def test_unknown_date(self):
            rows = self.records(); rows[2]['date'] = None
            self.assertEqual(self.assess(rows)['status'], 'history_date_unknown')
        def test_wrong_instance(self):
            self.assertEqual(self.assess(selected=dict(self.selected, port='2-4'))['status'], 'latest_persistence_instance_required')
        def test_differing_pair(self):
            self.b['sha256'] = 'd'*64
            self.assertEqual(self.assess()['status'], 'chain_invalid_or_superseded')
        def test_wrong_pair_reference(self):
            self.w['pair_ids'] = ['e'*32, self.a['id']]
            self.p['reference_sha256'] = hash_value(rq,self.w)
            self.assertFalse(self.assess()['review_eligible'])
        def test_overlapping_chain(self):
            self.b['started'] = 10.5
            self.assertFalse(self.assess()['review_eligible'])
        def test_current_decision_no_lift(self):
            p = self.assess(self.records()+[self.decrow()]); self.assertEqual(p['decision_status'],'recorded_current'); self.assertFalse(p['review_recordable']); self.assertTrue(p['protected_gate']['blocked']); self.assertFalse(p['write_authorization'])
        def test_evidence_change_obsoletes_decision(self):
            r = self.decrow(); rows = self.records(); rows[2]['message'] = 'changed'; rows[2]['observations'][0]['text'] += ' autre'
            p = self.assess(rows+[r]); self.assertEqual(p['decision_status'],'obsolete_or_unconfirmed'); self.assertTrue(p['review_recordable'])
        def test_partial_decision_never_current(self):
            p = self.assess(self.records()+[self.decrow()], protected_partial=True)
            self.assertEqual(p['decision_status'],'obsolete_or_unconfirmed'); self.assertFalse(p['review_recordable'])
        def test_order_independent(self):
            self.assertEqual(self.assess()['confirmation_token'],self.assess(list(reversed(self.records())))['confirmation_token'])
        def test_invalid_decision(self):
            r = self.decision()
            for change in (dict(write_authorization=True), dict(chain_sha256='e'*64), dict(uid=1001), dict(port='2-4'), dict(created=59.), dict(chain_ids=['a'*32]*4)):
                with self.assertRaises(ValueError): self.decrow(dict(r, **change))
        def test_missing_reference(self):
            r = self.decision()
            with self.assertRaises(ValueError): row(rq,h,r,r['id']+'.json',self.uid,self.records()[:-1])
        def test_protected_reader(self):
            r = self.decision()
            with tempfile.TemporaryDirectory() as tmp:
                folder=Path(tmp)/FOLDER; folder.mkdir(mode=0o700); path=folder/(r['id']+'.json'); path.write_bytes(rq.canonical(r)); path.chmod(0o600)
                fd=os.open(tmp,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    def collect(refs, budget=rq.MAX_RECORD): return read_rows(rq,h,fd,os.getuid(),self.uid,h.reserve_reader(budget),10,refs)
                    rows,errors,n=collect(self.records()); self.assertEqual((len(rows),errors,n),(1,[],1))
                    self.assertTrue(collect(self.records()[:-1])[1]); self.assertTrue(collect(self.records(),1)[1]); path.chmod(0o666); self.assertTrue(collect(self.records())[1])
                finally: os.close(fd)
        def test_confirmation_refusal_before_prepare(self):
            e=Mock(); e.auth_uid.return_value=self.uid; e.installed_location.return_value=True
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(ValueError): supervise(e,rq,'/dev/sdz','a'*64,'NO')
            e.prepare_launch.assert_not_called(); e.atomic_json.assert_not_called()
        def test_duplicate_reference(self):
            rows=self.records(); self.assertFalse(self.assess(rows+[dict(rows[0])])['review_eligible'])
        def test_supervisor_success_no_usb_io(self):
            e=Mock(); e.auth_uid.return_value=self.uid; e.installed_location.return_value=True; e.load_qualification_history.return_value=h; e.VERSION='test'
            with tempfile.TemporaryDirectory() as tmp:
                e.BASE=Path(tmp); e.user_dir.return_value=e.BASE/'1000'
                e.protected_dir.side_effect=lambda p,*args:p.mkdir(parents=True,mode=0o700,exist_ok=True)
                p=self.assess(); saved=[]
                e.atomic_json.side_effect=lambda path,r,*args:saved.append((path,dict(r),args))
                with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)),patch.object(rq,'selection',return_value=self.selected),patch.object(h,'protected_history',return_value=self.history(self.records())),patch.object(rq,'open_ro') as opened,patch('builtins.print'):
                    self.assertEqual(supervise(e,rq,'/dev/sdz',p['confirmation_token'],PHRASE),0)
                    opened.assert_not_called(); e.load_raw_integrity.assert_not_called()
                self.assertEqual(len(saved),1); path,r,args=saved[0]; self.assertEqual(path.parent,e.BASE/'1000'/FOLDER)
                self.assertFalse(r['write_authorization']); self.assertEqual(args[0],0o640)
                self.assertEqual(assessment(rq,h,self.history(self.records()+[row(rq,h,r,path.name,self.uid,self.records())]),self.selected,self.uid)['decision_status'],'recorded_current')
        def test_supervisor_token_refusal(self):
            e=Mock(); e.auth_uid.return_value=self.uid; e.installed_location.return_value=True; e.load_qualification_history.return_value=h
            with tempfile.TemporaryDirectory() as tmp:
                e.BASE=Path(tmp); e.user_dir.return_value=e.BASE/'1000'
                with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)),patch.object(rq,'selection',return_value=self.selected),patch.object(h,'protected_history',return_value=self.history(self.records())):
                    with self.assertRaises(ValueError): supervise(e,rq,'/dev/sdz','f'*64,PHRASE)
                e.atomic_json.assert_not_called(); e.load_raw_integrity.assert_not_called()
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

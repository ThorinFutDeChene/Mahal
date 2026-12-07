"""Mahal DEV36: evaluation of a narrowly scoped deployment exception.
GPL-3.0-only. Preview only, no authorization, receipt or deployment bypass.
"""
import os
import time

# Conservative scope: access incidents only. A capacity/content/qualification
# defect or an unclassified stability anomaly is not a candidate for release.
ACCESS_CODES = frozenset(('usb_instance_lost', 'usb_instance_changed',
                          'target_tree_io_error', 'target_raw_read_error'))
REVIEW_MAX_AGE = 30 * 60
PERSISTENCE_MAX_AGE = 30 * 60
MODES = frozenset(('create', 'resume', 'repair'))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact_records(h, history, identity):
    key = h.identity_key(identity)
    groups = [g for g in history.get('groups', []) if g['id'] == key and g['identity'] == identity]
    require(len(groups) == 1, 'Groupe protege absent ou ambigu.')
    rows = groups[0]['records']
    require(len({r['id'] for r in rows}) == len(rows), 'Identifiants de releves dupliques.')
    return rows


def historical_scope(rows):
    """No inference of hardware health from a later successful test."""
    considered = []
    for r in rows:
        negative = [o for o in r['observations'] if o['outcome'] == 'negative']
        if not negative:
            continue
        codes = r.get('alert_codes') or []
        if any(o['axis'] != 'stability' for o in negative):
            return 'non_access_negative_history', []
        if not codes or any(c not in ACCESS_CODES for c in codes):
            return 'unclassified_or_excluded_stability_history', []
        considered.append(r['id'])
    return ('access_incidents_only', sorted(considered)) if considered else ('no_access_incident', [])


def evaluate(rq, h, history, selected, uid, mode='create', *, now=None):
    """Shadow policy: even a candidate never authorizes or consumes a write."""
    require(mode in MODES, 'Mode de deploiement inconnu.')
    require(type(uid) is int and uid > 0, 'UID utilisateur invalide.')
    now = time.time() if now is None else now
    dec = rq.load_decision()
    gate = h.selection_assessment(history, selected['identity'], mode)
    result = dict(schema=1, mode=mode, status='not_evaluated', candidate=False,
                  enforcement='preview_only', write_authorization=False,
                  exception_token=None, grant_id=None, protected_gate=gate,
                  decision_id=None, chain_ids=[], covered_incident_ids=[],
                  expires_at=None, selection=selected,
                  scope='Une creation neuve uniquement, sur la meme instance et le meme UID ; consommation unique future.',
                  warning='Evaluation seulement. Aucune derogation effective, aucun jeton de deploiement. Le verrou existant reste applicable.')
    if gate['partial'] or gate['protected_partial']:
        result['status'] = 'history_partial'; return result
    if gate['ambiguous'] or gate['related_unassigned'] or h.identity_key(selected['identity']) is None:
        result['status'] = 'identity_ambiguous'; return result
    if mode != 'create':
        result['status'] = 'mode_excluded'; return result
    if not gate['blocked']:
        result['status'] = 'no_restriction_to_review'; return result
    if not rq.timestamp(now):
        result['status'] = 'clock_chronology_unconfirmed'; return result
    try:
        rows = exact_records(h, history, selected['identity'])
        scope, incidents = historical_scope(rows)
        if scope != 'access_incidents_only':
            result['status'] = scope; return result
        assessment = dec.assessment(rq, h, history, selected, uid, now=now)
        result['review_status'] = assessment['status']
        result['decision_status'] = assessment['decision_status']
        if not assessment['review_eligible'] or assessment['decision_status'] != 'recorded_current':
            result['status'] = 'current_review_required'; return result
        ident = assessment['latest_decision_id']
        decision_rows = [r for r in rows if r.get('id') == ident and r.get('provenance') == dec.PROVENANCE]
        require(len(decision_rows) == 1, 'Decision protegee absente ou ambigue.')
        review = decision_rows[0]['requalification_decision']
        dec.validate(rq, h, review, ident + '.json', uid, rows)
        chain = dec.chain_from_rows(rq, h, rows, assessment['chain_ids'], uid)
        # Revalidate context and canonical data rather than trusting a summary.
        require(review['chain_sha256'] == dec.hash_value(rq, chain) and
                review['evidence_sha256'] == dec.evidence_digest(rq, rows) and
                dec.same_instance(selected, review) and dec.same_instance(selected, chain[-1]),
                'Decision ou contexte non concordant.')
        require(chain[-1]['finished'] <= review['created'] <= now, 'Chronologie non confirmee.')
        expiry = min(review['created'] + REVIEW_MAX_AGE, chain[-1]['finished'] + PERSISTENCE_MAX_AGE)
        result.update(decision_id=ident, chain_ids=list(assessment['chain_ids']), covered_incident_ids=incidents, expires_at=expiry)
        if now >= expiry:
            result['status'] = 'review_or_persistence_expired'; return result
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RuntimeError) as exc:
        result.update(status='evidence_invalid', reason=(str(exc) or type(exc).__name__)[:300]); return result
    result.update(status='candidate_for_future_one_shot_create', candidate=True)
    return result


def plan(engine, rq, device, mode='create'):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Consulter sans sudo.')
    uid = os.getuid(); h = engine.load_qualification_history()
    user = engine.pwd.getpwuid(uid).pw_name
    selected = rq.selection(engine, h, device, user)
    result = evaluate(rq, h, h.protected_history(engine.user_dir(uid)), selected, uid, mode)
    if result['candidate']:
        # No privileged open: reuse the existing no-mount/SWAP/holder boundary.
        try:
            rq.check_selection(engine, h, selected, user)
            power = engine.power_snapshot()
            if power.get('source') != 'ac' or power.get('source_quality') != 'confirmed':
                result.update(candidate=False, status='confirmed_ac_required')
            else:
                engine.require_system_storage(uid)
                # Refuse changed selection rather than reporting a stale candidate.
                require(rq.selection(engine, h, device, user) == selected, 'Selection modifiee.')
                result = evaluate(rq, h, h.protected_history(engine.user_dir(uid)), selected, uid, mode)
                if result['candidate']:
                    rq.check_selection(engine, h, selected, user)
                    power = engine.power_snapshot()
                    if power.get('source') != 'ac' or power.get('source_quality') != 'confirmed':
                        result.update(candidate=False, status='confirmed_ac_required')
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError) as exc:
            result.update(candidate=False, status='boundary_unconfirmed', reason=(str(exc) or type(exc).__name__)[:300])
    return result


def self_test(rq, h):
    import unittest
    from unittest.mock import Mock, patch

    class Tests(unittest.TestCase):
        def setUp(self):
            self.uid = 1000
            self.dec = rq.load_decision()
            self.identity = h.identity_fields(dict(model='Test', capacity_bytes=4096, serial='SERIAL-A', usb_serial='USB-A', vid='1234', pid='5678'))
            self.selected = dict(schema=1, disk=dict(path='/dev/sdz', size=4096, diskseq='9'), identity=self.identity,
                                 machine='b'*64, boot_id='12345678-1234-1234-1234-123456789abc', port='2-3')
            source = dict(self.selected, disk=dict(self.selected['disk'], diskseq='8'), port='2-2')
            self.a = dict(schema=1, type=rq.TYPE, id='a'*32, uid=self.uid, identity=self.identity, machine=source['machine'],
                          boot_id=source['boot_id'], port='2-1', diskseq='7', kernel='test', version='test', capacity_bytes=4096,
                          sector_bytes=512, started=10., finished=11., status='complete', read_bytes=4096, sha256='c'*64, code=None, message='test')
            self.b = dict(self.a, id='b'*32, port='2-2', diskseq='8', started=20., finished=21.)
            self.w = rq.load_write().initial(Mock(VERSION='test'), rq, self.uid, source, 4096, 512, [self.b['id'], self.a['id']])
            self.w.update(started=30., finished=40., status='complete', written_bytes=4096, synced_bytes=4096, read_bytes=4096)
            self.p = rq.load_persistence().initial(Mock(VERSION='test'), rq, self.uid, self.selected, self.w, 4096, 512)
            self.p.update(started=50., finished=60., status='complete', read_bytes=4096)
            self.neg = dict(self.a, id='f'*32, started=1., finished=2., status='error', code='read_io', read_bytes=0, sha256=None)
        def records(self):
            rows = [rq.row(h, r, r['id']+'.json', self.uid) for r in (self.a, self.b, self.neg)]
            # Native protected row carries the access-incident classification.
            rows[2]['alert_codes'] = ['target_raw_read_error']
            rows.extend([rq.load_write().row(rq, h, self.w, self.w['id']+'.json', self.uid),
                         rq.load_persistence().row(rq, h, self.p, self.p['id']+'.json', self.uid, self.w)])
            return rows
        def history(self, rows, **kw):
            groups, unassigned = h.group_rows(rows)
            return dict(groups=groups, unassigned=unassigned, **kw)
        def reviewed(self, rows=None):
            rows = self.records() if rows is None else rows
            p = self.dec.assessment(rq, h, self.history(rows), self.selected, self.uid, now=70.)
            self.assertTrue(p['review_recordable'])
            r = self.dec.initial(Mock(VERSION='test'), rq, self.uid, p); r['created'] = 70.
            return rows+[self.dec.row(rq, h, r, r['id']+'.json', self.uid, rows)]
        def eval(self, rows=None, selected=None, mode='create', now=100., **kw):
            return evaluate(rq, h, self.history(self.reviewed() if rows is None else rows, **kw), selected or self.selected, self.uid, mode, now=now)
        def test_candidate_never_unlocks(self):
            p = self.eval(); self.assertTrue(p['candidate']); self.assertEqual(p['status'],'candidate_for_future_one_shot_create')
            self.assertTrue(p['protected_gate']['blocked']); self.assertFalse(p['write_authorization']); self.assertIsNone(p['exception_token']); self.assertIsNone(p['grant_id'])
            self.assertEqual(p['covered_incident_ids'],[self.neg['id']]); self.assertEqual(p['expires_at'],1860.)
        def test_resume_and_repair_excluded(self):
            for mode in ('resume','repair'):
                p = self.eval(mode=mode); self.assertFalse(p['candidate']); self.assertEqual(p['status'],'mode_excluded'); self.assertTrue(p['protected_gate']['blocked'])
        def test_bad_mode(self):
            with self.assertRaises(ValueError): self.eval(mode='verify')
        def test_no_review(self):
            self.assertEqual(self.eval(self.records())['status'],'current_review_required')
        def test_expired_exact_boundary(self):
            rows = self.reviewed(); self.assertTrue(self.eval(rows,now=1859.)['candidate']); self.assertEqual(self.eval(rows,now=1860.)['status'],'review_or_persistence_expired')
        def test_clock_rollback(self):
            self.assertFalse(self.eval(now=69.)['candidate'])
        def test_nonfinite_clock(self):
            self.assertEqual(self.eval(now=float('nan'))['status'],'clock_chronology_unconfirmed')
        def test_new_instance(self):
            self.assertFalse(self.eval(selected=dict(self.selected,disk=dict(self.selected['disk'],diskseq='10')))['candidate'])
        def test_different_boot(self):
            self.assertFalse(self.eval(selected=dict(self.selected,boot_id='22345678-1234-1234-1234-123456789abc'))['candidate'])
        def test_new_port(self):
            self.assertFalse(self.eval(selected=dict(self.selected,port='2-4'))['candidate'])
        def test_partial(self):
            self.assertEqual(self.eval(protected_partial=True)['status'],'history_partial')
        def test_ambiguous(self):
            rows = self.reviewed(); rows[0]['archive_conflict']=True
            self.assertEqual(self.eval(rows)['status'],'identity_ambiguous')
        def test_unrelated_clean(self):
            p = self.eval([r for r in self.records() if r['id'] != self.neg['id']]); self.assertEqual(p['status'],'no_restriction_to_review')
        def test_excluded_negative_axes(self):
            for axis in ('capacity','qualification','content','filesystem','boot'):
                rows = self.records(); rows[2]['observations'].append(dict(axis=axis,outcome='negative',text='test'))
                self.assertEqual(self.eval(rows)['status'],'non_access_negative_history')
        def test_excluded_stability_codes(self):
            for codes in ([],['unstable_target'],['transient_match'],['target_raw_write_error'],['target_raw_read_error','other']):
                rows = self.records(); rows[2]['alert_codes']=codes
                self.assertEqual(self.eval(rows)['status'],'unclassified_or_excluded_stability_history')
        def test_new_observation(self):
            rows = self.reviewed(); extra = dict(rows[2],id='e'*32,date=75.,updated=76.,provenance='journal systeme protege')
            extra.pop('requalification_read',None); rows.append(extra)
            self.assertFalse(self.eval(rows)['candidate'])
        def test_changed_evidence(self):
            rows = self.reviewed(); rows[2]['observations'][0]['text'] += ' autre'
            self.assertFalse(self.eval(rows)['candidate'])
        def test_duplicate_record(self):
            rows = self.reviewed(); rows.append(dict(rows[2])); self.assertEqual(self.eval(rows)['status'],'evidence_invalid')
        def test_missing_chain(self):
            rows = self.reviewed(); rows.pop(0); self.assertFalse(self.eval(rows)['candidate'])
        def test_import_no_authority(self):
            rows = self.reviewed(); rows[-1]['provenance']='import utilisateur'; self.assertFalse(self.eval(rows)['candidate'])
        def test_plan_power_and_boundary(self):
            e = Mock(); e.load_qualification_history.return_value=h; e.power_snapshot.return_value=dict(source='battery',source_quality='confirmed')
            rows = self.reviewed()
            with patch.object(os,'getuid',return_value=self.uid),patch.object(os,'geteuid',return_value=self.uid), \
                    patch.object(rq,'selection',return_value=self.selected),patch.object(rq,'check_selection',create=True) as boundary, \
                    patch.object(h,'protected_history',return_value=self.history(rows)),patch.object(time,'time',return_value=100.):
                self.assertEqual(plan(e,rq,'/dev/sdz')['status'],'confirmed_ac_required')
                e.power_snapshot.return_value=dict(source='ac',source_quality='confirmed')
                self.assertTrue(plan(e,rq,'/dev/sdz')['candidate'])
                boundary.side_effect=RuntimeError('montage')
                self.assertEqual(plan(e,rq,'/dev/sdz')['status'],'boundary_unconfirmed')
            e.atomic_json.assert_not_called(); e.load_raw_integrity.assert_not_called()
        def test_tampered_decision_never_candidate(self):
            rows=self.reviewed(); rows[-1]['requalification_decision']['write_authorization']=True
            self.assertEqual(self.eval(rows)['status'],'evidence_invalid')
        def test_wrong_uid_never_candidate(self):
            self.assertFalse(evaluate(rq,h,self.history(self.reviewed()),self.selected,self.uid+1,now=100.)['candidate'])
        def test_history_change_during_preview(self):
            e=Mock(); e.load_qualification_history.return_value=h; e.power_snapshot.return_value=dict(source='ac',source_quality='confirmed')
            rows=self.reviewed()
            with patch.object(os,'getuid',return_value=self.uid),patch.object(os,'geteuid',return_value=self.uid), \
                    patch.object(rq,'selection',return_value=self.selected),patch.object(rq,'check_selection',create=True), \
                    patch.object(h,'protected_history',side_effect=[self.history(rows),self.history(rows,protected_partial=True)]),patch.object(time,'time',return_value=100.):
                self.assertEqual(plan(e,rq,'/dev/sdz')['status'],'history_partial')
        def test_live_deployment_guard_unchanged(self):
            from pathlib import Path
            hist = self.history(self.reviewed())
            self.assertTrue(evaluate(rq,h,hist,self.selected,self.uid,now=100.)['candidate'])
            with patch.object(h,'protected_history',return_value=hist):
                for config in (dict(mode='create'),dict(mode='resume'),dict(mode='resume',repair_plan={})):
                    with self.assertRaisesRegex(RuntimeError,'D\u00e9ploiement refus\u00e9'):
                        h.protected_launch_guard(config,self.identity,Path('/nonexistent/1000'))
        def test_plan_root_refused(self):
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(ValueError): plan(Mock(),rq,'/dev/sdz')
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

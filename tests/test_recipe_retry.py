"""One bounded RAW retry; no physical USB access."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from src import mahal

r=mahal.load_requalification_recipe()
h=mahal.load_qualification_history()
rq=h.load_requalification()


class RetryTests(unittest.TestCase):
    def setUp(self):
        self.uid=1000
        self.task='a'*32
        self.parent='b'*32
        self.inc='c'*32
        self.sel=dict(disk=dict(path='/dev/sdz',size=4096,diskseq='9'),identity={'serial':'test'},machine='m',boot_id='boot',port='1-2')
        self.plan=dict(selection=self.sel,authorization_id=self.parent,covered_incident_ids=[self.inc],prior_qualification=False,warning='risk',candidate=True)
        self.receipt=dict(self.sel, schema=1,type=r.URGENT_TYPE,authorization_id=self.parent,task_id=self.task,uid=self.uid,
                          prior_qualification=False,covered_incident_ids=[self.inc],iso='/tmp/a.iso',iso_identity=[1,2,512,3],iso_sha256='e'*64)
        self.state=dict(unit='thorinux-cle-usb-v2-'+self.task+'.service',mode='create',status='cancelled',recipe_only=True,
                        recipe_without_requalification=True,cleanup_unmount_ok=True,updated=50.,
                        recipe_reference=dict(task_id=self.task,authorization_id=self.parent,type=r.URGENT_TYPE,covered_incident_ids=[self.inc]),
                        raw_creation=dict(status='incomplete',sha256='e'*64,bytes=512,exit_sync='confirmed'),
                        cancellation=dict(clean=True,sync_status='confirmed'),
                        resource_cleanup=dict(status='confirmed',mount_errors=[],monitor_stopped=True,temporary={'errors':[]},loop={'status':'not_applicable_raw'}))
        self.rows=[dict(id=self.task,provenance='journal système protégé',status='cancelled',identity=self.sel['identity'],updated=50.,alert_codes=[],observations=[{'outcome':'warning'}]),
                   dict(id=self.inc,updated=10.,observations=[{'outcome':'negative'}])]
    def check(self):
        return r.retry_evidence(self.plan,self.receipt,self.state,self.rows,self.uid)
    def legacy(self):
        del self.state['raw_creation']['exit_sync']
        self.state['cancellation']['sync_status']='not_needed'
        self.state['resource_cleanup'].update(status='not_confirmed',loop={'status':'not_tracked'})
    def test_confirmed(self): self.assertFalse(self.check())
    def test_legacy_requires_attestation(self): self.legacy();self.assertTrue(self.check())
    def test_failed_or_successful(self):
        for status in ('success','error','interrupted','running'):
            self.state['status']=status
            with self.assertRaises(ValueError): self.check()
    def test_bad_sync(self):
        self.state['raw_creation']['exit_sync']='failed'
        with self.assertRaises(ValueError): self.check()
    def test_cleanup_error(self):
        self.state['resource_cleanup']['temporary']['errors']=['error']
        with self.assertRaises(ValueError): self.check()
    def test_incident(self):
        self.state['usb_incident']={'classification':'usb_instance_lost'}
        with self.assertRaises(ValueError): self.check()
    def test_changed_instance(self):
        self.receipt['disk']=dict(self.sel['disk'],diskseq='10')
        with self.assertRaises(ValueError): self.check()
    def test_new_observation(self):
        self.rows.append(dict(id='d'*32,updated=60.))
        with self.assertRaises(ValueError): self.check()
    def test_unprotected_row(self):
        self.rows[0]['provenance']='archive locale utilisateur'
        with self.assertRaises(ValueError): self.check()
    def test_receipt_child_cannot_be_parent(self):
        self.receipt['retry_of']='f'*32
        with self.assertRaises(ValueError): self.check()
    def invoke_plan(self, *, child_used=False, privileged=False, tamper=False, active=False):
        engine=Mock(INACTIVE_UNITS={'inactive','failed'})
        engine.unit_state.return_value='active' if active else 'failed'
        engine.mount_entries.return_value=[]
        old=copy.deepcopy(self.plan)
        def record(h,root,folder,name,limit):
            return self.receipt if folder==r.URGENT_FOLDER else ({'recipe_authorization':self.receipt} if name=='config.json' else self.state)
        with patch.object(r,'already_used',return_value=child_used),patch.object(r,'protected_record',side_effect=record),\
             patch.object(r,'protected_bytes',return_value=b'wrong' if tamper else b'correct'),\
             patch.object(r,'LEGACY_RAW_CANCEL',{'worker.py':hashlib.sha256(b'correct').hexdigest(),'raw_iso.py':hashlib.sha256(b'correct').hexdigest()}),\
             patch.object(r.os,'geteuid',return_value=0 if privileged else 1000),\
             patch.object(rq,'load_derogation',return_value=Mock(exact_records=Mock(return_value=self.rows))):
            return r.retry_plan(engine,rq,h,Path('/protected'),old,{},self.uid)
    def test_new_key_deterministic(self):
        p=self.invoke_plan();q=self.invoke_plan(privileged=True)
        self.assertEqual(p,q);self.assertNotEqual(p['authorization_id'],self.parent)
        self.assertEqual(p['retry_of'],self.parent);self.assertEqual(p['retry_source']['iso_sha256'],'e'*64)
    def test_second_retry_refused(self):
        p=self.invoke_plan(child_used=True);self.assertFalse(p['candidate']);self.assertEqual(p['status'],'retry_already_used')
    def test_active_refused(self):
        with self.assertRaises(ValueError):self.invoke_plan(active=True)
    def test_legacy_root_checks_worker(self):
        self.legacy();self.assertTrue(self.invoke_plan(privileged=True)['retry_legacy'])
        with self.assertRaises(ValueError):self.invoke_plan(privileged=True,tamper=True)
    def test_token_binds_retry(self):
        p=self.invoke_plan();p.update(decision_id=None,decision_sha256=None,chain_ids=[],expires_at=100,history_sha256='a'*64)
        src=p['retry_source'];a=r.confirmation(rq,self.uid,p,src)
        self.assertNotEqual(a,r.confirmation(rq,self.uid,dict(p,retry_task='f'*32),src))
        self.assertNotEqual(a,r.confirmation(rq,self.uid,p,dict(src,iso_sha256='f'*64)))

if __name__=='__main__': unittest.main()

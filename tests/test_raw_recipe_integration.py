"""RAW recipe integration using temporary regular files; never a real disk."""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch
from src import mahal, raw_integrity, progress_view


class RawRecipeIntegrationTests(unittest.TestCase):
    def run_creation(self, receipt, *, denied=False, reserved=True, mismatch=False, cancel=False, sync_fail=False):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as target:
            job = Path(tmp)
            shutil.copyfile(Path(mahal.__file__).with_name('raw_iso.py'), job/'raw_iso.py')
            source = job/'source.iso'
            data = b'x'*(4*1024*1024+512 if cancel else 1024)
            source.write_bytes(data)
            capacity = max(4096,len(data)+512)
            target.truncate(capacity)
            expected = {'size':capacity}
            disk, selected, user = {}, {}, 'test'
            config = dict(disk=expected, uid=123, coordinated=True, iso=str(source),
                          iso_identity=mahal.source_identity(source), recipe_authorization=receipt)
            digest = hashlib.sha256(data).hexdigest()
            report = Mock()
            report.metrics = mahal.SessionMetrics()
            report.state = {'bars':[0,0,0]}
            snapshots = []
            def persist(phase, percent, message, **kw):
                report.state['bars'][phase-1] = int(percent)
                report.state.update(phase=phase,percent=percent,message=message)
                snapshots.append((phase, int(percent), tuple(report.state['bars']), report.metrics.snapshot()))
            report.emit.side_effect = persist
            guard = Mock()
            def authorize(*args):
                self.assertEqual(args,(job,config,disk,digest))
                self.assertEqual(os.pread(target.fileno(),4096,0),b'\0'*4096)
                if denied:
                    raise RuntimeError('receipt refused')
            with ExitStack() as stack:
                def mock(name, **kwargs):
                    return stack.enter_context(patch.object(mahal,name,**kwargs))
                mock('ensure_selected',return_value=(disk,selected,user))
                mock('registry_entries',return_value=[{'id':job.name,'uid':123}] if reserved else [])
                for name in ('source_not_on_target','require_job_storage','no_active_swap','unmount_user_volumes'):
                    mock(name)
                mock('volume_identity',return_value='selected')
                boundary = mock('destructive_boundary',return_value=disk)
                mock('load_raw_integrity',return_value=raw_integrity)
                auth = mock('recipe_write_boundary',side_effect=authorize)
                stack.enter_context(patch.object(raw_integrity,'geometry',return_value=(capacity,512)))
                stack.enter_context(patch.object(raw_integrity,'check_target',return_value=disk))
                opened = stack.enter_context(patch.object(raw_integrity,'open_target',side_effect=lambda *a:os.dup(target.fileno())))
                if mismatch:
                    original = os.preadv
                    def wrong(fd, buffers, offset):
                        n = original(fd,buffers,offset)
                        buffers[0][0] ^= 1
                        return n
                    stack.enter_context(patch.object(os,'preadv',side_effect=wrong))
                if cancel:
                    original = os.pwritev
                    def written(*args):
                        n = original(*args)
                        guard.check.side_effect = mahal.Cancelled('stop')
                        return n
                    stack.enter_context(patch.object(os,'pwritev',side_effect=written))
                if sync_fail:
                    stack.enter_context(patch.object(os,'fsync',side_effect=OSError('sync failed')))
                if mismatch or cancel or sync_fail:
                    with self.assertRaises((ValueError, mahal.Cancelled, OSError)):
                        mahal.perform_raw_creation(job,config,report,guard,digest)
                    self.assertEqual(report.metrics.counts['verified_bytes'],0)
                    self.assertNotEqual(report.state.get('integrity'),'verified')
                    self.assertEqual(report.state['raw_creation']['exit_sync'], 'failed' if sync_fail else 'confirmed')
                    if cancel:
                        self.assertEqual(report.metrics.counts['written_bytes'],4*1024*1024)
                        self.assertNotIn('raw_final',report.metrics.sync_audit.by_reason)
                        self.assertEqual(report.metrics.sync_audit.by_reason['raw_exit']['calls'],1)
                elif not reserved or denied:
                    with self.assertRaises(RuntimeError):
                        mahal.perform_raw_creation(job,config,report,guard,digest)
                    self.assertEqual(os.pread(target.fileno(),4096,0),b'\0'*4096)
                    self.assertNotEqual(report.state.get('integrity'),'verified')
                else:
                    mahal.perform_raw_creation(job,config,report,guard,digest)
                    self.assertEqual(os.pread(target.fileno(),len(data),0),data)
                    self.assertEqual(report.state['integrity'],'verified')
                    self.assertEqual(report.state['bars'],[100,100,100])
                    self.assertEqual(report.metrics.counts['verified_bytes'],len(data))
                    self.assertEqual(report.metrics.metadata['planned_bytes'],len(data))
                    self.assertEqual(report.metrics.metadata['raw_timing']['copy:target_write']['calls'],1)
                    self.assertEqual(report.metrics.metadata['raw_timing']['verify:target_read']['calls'],1)
                    self.assertTrue(report.metrics.final_sync_success)
                    self.assertEqual(report.metrics.sync_audit.by_method['raw_fsync']['calls'],2)
                    self.assertEqual(report.metrics.sync_audit.last_raw_accepted,len(data))
                    copy = next(x for x in snapshots if x[0]==2)
                    self.assertEqual(copy[2],(100,0,0))
                    self.assertEqual(copy[3]['active_phase'],'copy')
                    verify = next(x for x in snapshots if x[0]==3)
                    self.assertEqual(verify[2],(100,100,0))
                    self.assertEqual(verify[3]['counts']['verified_bytes'],0)
                    self.assertEqual(progress_view.progress_values(verify[3],'verify')[1:3],(0,len(data)))
                if not reserved:
                    opened.assert_not_called()
                    auth.assert_not_called()
                elif receipt is not None:
                    auth.assert_called_once_with(job,config,disk,digest)
                    self.assertGreaterEqual(boundary.call_count,2)
                else:
                    auth.assert_not_called()

    def test_normal_creation(self):
        self.run_creation(None)

    def test_urgent_recipe(self):
        self.run_creation({'type':'mahal-recipe-urgent-v1'})

    def test_reviewed_recipe(self):
        self.run_creation({'type':'mahal-recipe-create-v1'})

    def test_receipt_refused_even_when_empty(self):
        self.run_creation({},denied=True)

    def test_no_reservation(self):
        self.run_creation({'type':'mahal-recipe-urgent-v1'},reserved=False)

    def test_hash_mismatch_never_reports_verified_bytes(self):
        self.run_creation(None,mismatch=True)

    def test_cooperative_cancel_syncs_exclusive_descriptor(self):
        self.run_creation(None,cancel=True)

    def test_sync_failure_not_verified(self):
        self.run_creation(None,sync_fail=True)

    def test_log_mode_under_restrictive_umask(self):
        with tempfile.TemporaryDirectory() as tmp:
            job = Path(tmp)
            r = mahal.Reporter(job,dict(gid=os.getgid(),unit='test',mode='create',iso='source.iso',disk={'path':'test'}))
            old = os.umask(0o077)
            try:
                with patch.object(os,'fchown'):
                    r.emit(1,0,'test',force=True)
                    self.assertEqual((job/'operations.log').stat().st_mode & 0o777,0o640)
                    os.chmod(job/'operations.log',0o600)
                    r.emit(1,1,'test2',force=True)
                    self.assertEqual((job/'operations.log').stat().st_mode & 0o777,0o640)
            finally:
                os.umask(old)

    def test_raw_cleanup_without_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            job = Path(tmp)
            with patch.object(mahal,'clean_atomic_temps',return_value={'removed':[],'errors':[]}):
                self.assertEqual(mahal.cleanup_result(job,[],raw=True)['status'],'confirmed')
                self.assertEqual(mahal.cleanup_result(job,['mount'],raw=True)['status'],'not_confirmed')
                self.assertEqual(mahal.cleanup_result(job,[])['status'],'not_confirmed')

    def test_raw_progress_estimation_and_labels(self):
        e = progress_view.Estimate()
        for t,done in ((1,100),(2,200),(3,300)):
            state=dict(status='running',updated=100,metrics=dict(active_phase='copy',phase_active_seconds={'copy':t},pause_seconds=0,metadata={'creation_engine':'RAW','logical_bytes':1000},counts={'written_bytes':done}))
            result=e.sample(state,now=100)
        self.assertEqual(result['average'],100)
        self.assertEqual(result['eta'],7)
        self.assertNotIn('Fichiers',progress_view.progress_text(result,{},'running'))

    def test_raw_estimate_after_frequent_syncs(self):
        e = progress_view.Estimate()
        base=dict(status='running',updated=100,metrics=dict(active_phase='copy',phase_active_seconds={'copy':20},pause_seconds=0,metadata={'creation_engine':'RAW','logical_bytes':100*2**20},counts={'written_bytes':20*2**20}))
        sync=dict(base,metrics=dict(base['metrics'],final_sync_active=True))
        self.assertIsNone(e.sample(sync,now=100)['eta'])
        self.assertEqual(e.sample(base,now=100)['eta'],80)
        self.assertIsNone(e.sample(base,now=120)['eta'])

    def test_log_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            job = Path(tmp)
            sentinel=job/'sentinel'
            sentinel.write_text('unchanged')
            (job/'operations.log').symlink_to(sentinel)
            r=mahal.Reporter(job,dict(gid=os.getgid(),unit='test',mode='create',iso='source.iso',disk={'path':'test'}))
            with patch.object(os,'fchown'):
                with self.assertRaises(OSError):
                    r.emit(1,0,'test',force=True)
            self.assertEqual(sentinel.read_text(),'unchanged')

"""Independent RAW verification: regular files only, no physical USB writes."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import Mock, patch
from src import mahal, raw_iso, raw_integrity


class ReadOnlyDigestTests(unittest.TestCase):
    def test_hash_exact_image_prefix_without_writes_or_sync(self):
        data = b'a'*1536
        with tempfile.NamedTemporaryFile() as target:
            target.write(data+b'b'*512); target.flush()
            with open(target.name,'rb') as ro, patch.object(raw_integrity,'geometry',return_value=(2048,512)), patch.object(os,'pwritev') as write, patch.object(os,'fsync') as sync:
                events=[]
                actual=raw_iso.readonly_digest(ro.fileno(),{},len(data),lambda:None,lambda *a:events.append(a),chunk=1024)
                self.assertEqual(actual,hashlib.sha256(data).hexdigest())
                self.assertEqual(events,[(1024,1536),(1536,1536)])
                write.assert_not_called();sync.assert_not_called()
            target.seek(0); self.assertEqual(target.read(),data+b'b'*512)

    def test_rw_descriptor_refused(self):
        with tempfile.TemporaryFile() as t, patch.object(os,'preadv') as read:
            with self.assertRaisesRegex(ValueError,'lecture seule'):
                raw_iso.readonly_digest(t.fileno(),{},512,lambda:None,lambda *a:None)
            read.assert_not_called()

    def test_alignment_and_capacity(self):
        with tempfile.NamedTemporaryFile() as t, open(t.name,'rb') as ro, patch.object(raw_integrity,'geometry',return_value=(1024,512)), patch.object(os,'preadv') as read:
            for size in (0,513,1536):
                with self.assertRaises(ValueError):
                    raw_iso.readonly_digest(ro.fileno(),{},size,lambda:None,lambda *a:None)
            read.assert_not_called()

    def test_short_read_and_guard_error_distinct(self):
        with tempfile.NamedTemporaryFile() as t, open(t.name,'rb') as ro, patch.object(raw_integrity,'geometry',return_value=(1024,512)), patch.object(os,'preadv',return_value=0):
            with self.assertRaises(raw_iso.RawReadError):
                raw_iso.readonly_digest(ro.fileno(),{},512,lambda:None,lambda *a:None)
            with self.assertRaises(OSError) as exc:
                raw_iso.readonly_digest(ro.fileno(),{},512,Mock(side_effect=OSError('source or guard')),lambda *a:None)
            self.assertNotIsInstance(exc.exception,raw_iso.RawReadError)

    def test_geometry_change_refused_before_read(self):
        with tempfile.NamedTemporaryFile() as t, open(t.name,'rb') as ro, patch.object(raw_integrity,'geometry',side_effect=[(1024,512),(2048,512)]), patch.object(os,'preadv') as read:
            with self.assertRaisesRegex(RuntimeError,'Geometrie'):
                raw_iso.readonly_digest(ro.fileno(),{},512,lambda:None,lambda *a:None)
            read.assert_not_called()


class RawVerifyIntegrationTests(unittest.TestCase):
    def run_verify(self, *, mismatch=False, denied=False, cancel=False, read_error=False):
        with tempfile.TemporaryDirectory() as tmp:
            job=Path(tmp); source=job/'source.iso'; target=job/'target'
            data=b'x'*1024; source.write_bytes(data); target.write_bytes((b'y' if mismatch else b'x')*1024+b'z'*512)
            before=target.read_bytes(); digest=hashlib.sha256(data).hexdigest()
            shutil.copyfile(Path(mahal.__file__).with_name('raw_iso.py'),job/'raw_iso.py')
            disk={}; expected={'path':str(target),'size':1536}
            config=dict(mode='verify',selected_volume={'type':'disk'},disk=expected,uid=123,coordinated=True,iso=str(source),iso_identity=mahal.source_identity(source))
            report=Mock();report.metrics=mahal.SessionMetrics();report.state={'bars':[0,0,0]}; guard=Mock()
            def emit(phase,percent,*a,**kw): report.state['bars'][phase-1]=int(percent)
            report.emit.side_effect=emit
            with ExitStack() as stack:
                def mock(name,**kw): return stack.enter_context(patch.object(mahal,name,**kw))
                mock('ensure_selected',return_value=(disk,disk,'test'))
                mock('registry_entries',return_value=[] if denied else [{'id':job.name,'uid':123}])
                mock('require_job_storage');mock('load_raw_integrity',return_value=raw_integrity)
                stack.enter_context(patch.object(raw_integrity,'check_target',return_value=disk))
                stack.enter_context(patch.object(raw_integrity,'geometry',return_value=(1536,512)))
                write=stack.enter_context(patch.object(os,'pwritev'));sync=stack.enter_context(patch.object(os,'fsync'))
                original_open=os.open
                def emulate_open(path, flags, *a, **kw):
                    return original_open(path,flags & ~os.O_DIRECT if path==str(target) else flags,*a,**kw)
                opened=stack.enter_context(patch.object(os,'open',side_effect=emulate_open))
                if cancel: guard.check.side_effect=[None,mahal.Cancelled('stop')]
                if read_error: stack.enter_context(patch.object(os,'preadv',side_effect=OSError('I/O')))
                if denied or mismatch or cancel or read_error:
                    with self.assertRaises((RuntimeError,mahal.Cancelled,OSError)):
                        mahal.perform_raw_verification(job,config,report,guard,digest)
                    self.assertEqual(report.metrics.counts['verified_bytes'],0)
                    self.assertNotEqual(report.state.get('integrity'),'verified')
                    if mismatch: self.assertEqual(report.state['raw_verification']['status'],'mismatch')
                    if read_error: self.assertEqual(report.state['read_alert']['classification'],'target_raw_read_error')
                else:
                    mahal.perform_raw_verification(job,config,report,guard,digest)
                    self.assertEqual(report.state['raw_verification']['status'],'verified')
                    self.assertEqual(report.metrics.counts['verified_bytes'],len(data))
                    self.assertEqual(report.metrics.counts['written_bytes'],0)
                    self.assertEqual(report.state['bars'],[100,0,100])
                if denied: opened.assert_not_called()
                else:
                    calls=[c for c in opened.call_args_list if c.args and c.args[0]==str(target)]
                    self.assertEqual(len(calls),1)
                    flags=calls[0].args[1]
                    self.assertEqual(flags&os.O_ACCMODE,os.O_RDONLY)
                    for flag in (os.O_EXCL,os.O_DIRECT,os.O_NOFOLLOW): self.assertTrue(flags&flag)
                write.assert_not_called();sync.assert_not_called()
            self.assertEqual(target.read_bytes(),before)

    def test_match(self): self.run_verify()
    def test_mismatch(self): self.run_verify(mismatch=True)
    def test_no_reservation(self): self.run_verify(denied=True)
    def test_cancel(self): self.run_verify(cancel=True)
    def test_target_read_error(self): self.run_verify(read_error=True)

    def test_hybrid_selection_whole_disk_not_efi(self):
        part=dict(type='part',path='/dev/sdz1',kname='sdz1',size=1024,ro=False,fstype='iso9660',mountpoints=['/run/media/test/ISO'])
        efi=dict(type='part',path='/dev/sdz2',kname='sdz2',size=512,ro=False,fstype='vfat',mountpoints=[])
        disk=dict(type='disk',path='/dev/sdz',kname='sdz',size=4096,ro=False,tran='usb',fstype='iso9660',children=[part,efi],mountpoints=[])
        expected=dict(path='/dev/sdz',diskseq='7',major_minor='8:240',size=4096,sysfs='/fake/sdz')
        with patch.object(mahal,'check_disk'),patch.object(mahal,'identity',return_value=expected):
            rows=mahal.usb_volume_choices('test','verify',[disk])
            self.assertEqual(len(rows),1);self.assertEqual(rows[0]['volume']['type'],'disk')
            self.assertEqual(rows[0]['mounts'],['/run/media/test/ISO'])
            self.assertEqual(mahal.usb_volume_choices('test','verify',[disk],reserved=[expected]),[])
        with self.assertRaises(RuntimeError): mahal.volume_for_mode(disk,efi,'test','verify')


class KernelConnectionTests(unittest.TestCase):
    def test_previous_device_name_reuse_not_attributed_to_current(self):
        from src import usb_diagnostics as diag
        text='\n'.join(['usb 1-2: new high-speed USB device number 3 using xhci_hcd',
                        'usb 1-2: USB disconnect, device number 3',
                        'device offline error, dev sda',
                        '[sda] 60628992 512-byte logical blocks',
                        'usb 1-2: new high-speed USB device number 4 using xhci_hcd',
                        '[sda] 30310400 512-byte logical blocks'])
        events=diag.associated_events(text,['sda'],'1-2')
        scoped=diag.connection_scopes(events,{'port':'1-2','device_number':'004'})
        self.assertEqual([x['connection_scope'] for x in scoped],['earlier']*4+['current_window']*2)
        self.assertEqual([x['message'] for x in scoped],[x['message'] for x in events])
        self.assertTrue(scoped[2]['possible_error'])

    def test_no_current_enumeration_is_unknown(self):
        from src import usb_diagnostics as diag
        events=diag.associated_events('usb 1-2: USB disconnect, device number 3\n[sda] error',['sda'],'1-2')
        self.assertEqual([x['connection_scope'] for x in diag.connection_scopes(events,{'port':'1-2','device_number':'4'})],['unknown']*2)


class RawVerifyRoutingTests(unittest.TestCase):
    def run_route(self, candidate):
        with tempfile.TemporaryDirectory() as tmp:
            job=Path(tmp); iso=job/'source.iso'; iso.write_bytes(b'x'*512)
            disk={'path':'/dev/sdz'}; expected={'path':'/dev/sdz','size':4096}
            config=dict(mode='verify',selected_volume={'type':'disk'},disk=expected,iso=str(iso),iso_identity=mahal.source_identity(iso),gid=1000)
            report=Mock();report.metrics=mahal.SessionMetrics();guard=Mock(); digest=hashlib.sha256(iso.read_bytes()).digest()
            with ExitStack() as stack:
                def mock(name,**kw): return stack.enter_context(patch.object(mahal,name,**kw))
                mock('require_job_storage');mock('ensure_selected',return_value=(disk,disk,'test'))
                mock('support_metadata',return_value={});mock('load_checkpoint',return_value={})
                mock('initial_checkpoint',return_value={});mock('checkpoint_save')
                mock('digest_file',return_value=digest);mock('probe_creation_image',return_value={'raw_candidate':candidate})
                verify=mock('perform_raw_verification');legacy=mock('inventory');command=mock('cmd');create=mock('perform_raw_creation')
                if candidate:
                    mahal.perform(job,config,report,guard)
                    verify.assert_called_once_with(job,config,report,guard,digest.hex())
                else:
                    with self.assertRaisesRegex(RuntimeError,'ISO hybride reconnue'):
                        mahal.perform(job,config,report,guard)
                    verify.assert_not_called()
                legacy.assert_not_called();command.assert_not_called();create.assert_not_called()

    def test_hybrid_goes_to_raw_not_legacy(self): self.run_route(True)
    def test_non_hybrid_refused_before_any_mount(self): self.run_route(False)

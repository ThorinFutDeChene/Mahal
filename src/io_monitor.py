"""Read-only, per-job Linux block telemetry. GPL-3.0-only.

The privileged worker snapshots this module beside worker.py. Never opens a
block device, changes tunables, or trusts a reused /dev name as an identity.
Counters are whole-device kernel counters, not physical flash measurements.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

INTERVAL = 1.0
FIELDS = ('read_ops', 'read_merges', 'read_sectors', 'read_ms', 'write_ops',
          'write_merges', 'write_sectors', 'write_ms', 'in_flight', 'busy_ms', 'queue_ms')
CUMULATIVE = tuple(k for k in FIELDS if k != 'in_flight')
USB_NAME = re.compile(r'\d+-\d+(?:\.\d+)*')
SCSI_NAME = re.compile(r'\d+:\d+:\d+:\d+')
ERROR = re.compile(r'error|fail|reset|disconnect|timeout|timed out|abort|offline|reject|corrupt|not responding|over.current|unable|invalid|dirty|not properly unmounted|warning|I/O', re.I)


def parse_stat(text):
    fields = text.split()
    if len(fields) < 11:
        raise ValueError('Compteurs bloc incomplets.')
    values = [int(x) for x in fields[:11]]
    if any(x < 0 for x in values):
        raise ValueError('Compteurs bloc invalides.')
    return dict(zip(FIELDS, values))


def delta(old, new, seconds):
    if seconds <= 0 or seconds > 5 or any(new[k] < old[k] for k in CUMULATIVE):
        return None
    d = {k: new[k] - old[k] for k in CUMULATIVE}
    r, w = d['read_sectors'] * 512, d['write_sectors'] * 512
    return dict(seconds=seconds, read_bytes=r, write_bytes=w,
                read_ops=d['read_ops'], write_ops=d['write_ops'], read_ms=d['read_ms'], write_ms=d['write_ms'],
                busy_ms=d['busy_ms'], queue_ms=d['queue_ms'], in_flight=new['in_flight'],
                read_Bps=r/seconds, write_Bps=w/seconds,
                read_iops=d['read_ops']/seconds, write_iops=d['write_ops']/seconds,
                read_latency_ms=d['read_ms']/d['read_ops'] if d['read_ops'] else None,
                write_latency_ms=d['write_ms']/d['write_ops'] if d['write_ops'] else None,
                busy_percent=min(100.0, d['busy_ms']/seconds/10),
                average_queue=d['queue_ms']/seconds/1000)


def read_text(path):
    return path.read_text().strip()


class DiskReader:
    def __init__(self, expected, sys_dev=Path('/sys/dev/block')):
        self.expected = expected
        self.link = Path(sys_dev) / str(expected['major_minor'])
        self.block = Path(expected['sysfs'])
        self.kname = self.block.name
        self.port = next((p.name for p in (self.block, *self.block.parents) if USB_NAME.fullmatch(p.name)), None)
        self.usb = next((p for p in (self.block, *self.block.parents) if p.name == self.port), None)
        self.scsi = next((p.name for p in self.block.parents if SCSI_NAME.fullmatch(p.name)), None)
        self.controller = next((p.name for p in self.block.parents if re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]', p.name)), None)

    def check(self):
        e = self.expected
        if e.get('diskseq') is None:
            raise ValueError('diskseq indisponible : identité de l’instance bloc non démontrable.')
        if (self.link.resolve(strict=True) != self.block or
                read_text(self.block/'dev') != e['major_minor'] or
                read_text(self.block/'diskseq') != str(e['diskseq']) or
                int(read_text(self.block/'size'))*512 != e['size']):
            raise ValueError('Identité du périphérique bloc modifiée.')

    def read(self):
        self.check()
        counts = parse_stat(read_text(self.block/'stat'))
        speed = None
        if self.usb is not None:
            try:
                value = float(read_text(self.usb/'speed'))
                if 0 < value < 1000000:
                    speed = value
            except (OSError, ValueError):
                pass
        self.check()
        return counts, speed

    def classify(self, message, identity_ok=True):
        if not ERROR.search(message):
            return None
        if self.port and re.search(r'\busb\s+'+re.escape(self.port)+r'(?![\d.\-])', message, re.I):
            return 'port USB (association indicative)' if identity_ok else 'port USB après perte de l’identité (association incertaine)'
        if not identity_ok:
            return None
        if re.search(r'(?<![\w/])(?:/dev/)?'+re.escape(self.kname)+r'(?:p?\d+)?(?![\w])', message):
            return 'nom bloc (association indicative)'
        if self.scsi and re.search(r'(?<![\d:])'+re.escape(self.scsi)+r'(?!\d|:\d)', message):
            return 'adresse SCSI (association indicative)'
        if self.controller and 'xhci' in message.lower() and self.controller in message:
            return 'contrôleur xHCI partagé (origine non certaine)'
        return None


class Accumulator:
    def __init__(self):
        self.data = dict(intervals=0, seconds=0.0, read_bytes=0, write_bytes=0,
                         read_ops=0, write_ops=0, read_ms=0, write_ms=0, busy_ms=0,
                         queue_ms=0, max_read_Bps=None, max_write_Bps=None)

    def add(self, d):
        a = self.data
        a['intervals'] += 1
        for k in ('seconds','read_bytes','write_bytes','read_ops','write_ops','read_ms','write_ms','busy_ms','queue_ms'):
            a[k] += d[k]
        for k in ('read_Bps','write_Bps'):
            target = 'max_'+k
            a[target] = d[k] if a[target] is None else max(a[target], d[k])

    def snapshot(self):
        a = dict(self.data)
        s = a['seconds']
        a.update(mean_read_Bps=a['read_bytes']/s if s else None,
                 mean_write_Bps=a['write_bytes']/s if s else None,
                 mean_read_iops=a['read_ops']/s if s else None,
                 mean_write_iops=a['write_ops']/s if s else None,
                 mean_read_latency_ms=a['read_ms']/a['read_ops'] if a['read_ops'] else None,
                 mean_write_latency_ms=a['write_ms']/a['write_ops'] if a['write_ops'] else None,
                 mean_busy_percent=min(100.0,a['busy_ms']/s/10) if s else None,
                 mean_queue=a['queue_ms']/s/1000 if s else None)
        if not s:
            for k in ('read_bytes','write_bytes','read_ops','write_ops','read_ms','write_ms','busy_ms','queue_ms'):
                a[k] = None
        return a


class Measurements:
    def __init__(self, reader, monotonic=time.monotonic):
        self.reader, self.clock = reader, monotonic
        self.origin = monotonic()
        self.previous = None
        self.total = Accumulator()
        self.phases = {}
        self.gaps = 0
        self.latest = None
        self.quiet_since = None
        self.identity_ok = False
        self.lost_identity = False
        self.kernel_state = 'non démarré'
        self.events = 0
        self.recent = []
        self.final = False
        self.failure = None

    def sample(self, phase, paused=False):
        stamp = self.clock()
        row = dict(type='sample', timestamp=time.time(), elapsed=stamp-self.origin, phase=phase,
                   paused=paused, speed_mbps=None, status='unavailable', reason=None, values=None, warning=None)
        try:
            counts, speed = self.reader.read()
        except (OSError, ValueError) as exc:
            self.identity_ok = False
            self.lost_identity = True
            self.previous = None
            self.gaps += 1
            row['reason'] = ('Support indisponible pendant le retrait sécurisé.' if phase == 'eject'
                             else str(exc))
            self.quiet_since = None
        else:
            self.identity_ok = True
            row['speed_mbps'] = speed
            row['status'] = 'baseline'
            if self.previous is not None:
                old, then, old_phase, was_paused = self.previous
                d = delta(old, counts, stamp-then)
                if d is None:
                    self.gaps += 1
                    row.update(status='unavailable',reason='Compteurs réinitialisés ou intervalle trop long.')
                    self.quiet_since = None
                else:
                    row.update(status='ok', values=d)
                    self.total.add(d)
                    key = phase if old_phase == phase and paused == was_paused else 'transition'
                    if key != 'transition' and paused:
                        key += ':pause'
                    row['interval_phase'] = key
                    self.phases.setdefault(key, Accumulator()).add(d)
                    if key not in ('copy','verify') or d['read_ops'] or d['write_ops'] or d['read_bytes'] or d['write_bytes']:
                        self.quiet_since = None
                    elif self.quiet_since is None:
                        self.quiet_since = then
                    elif stamp-self.quiet_since >= 15:
                        row['warning'] = ('Aucune E/S lecture/écriture terminée depuis %.0f s ; '%(stamp-self.quiet_since) +
                                          ('requêtes encore en vol, ' if d['in_flight'] else '')+
                                          'cache, calcul, attente ou synchronisation possibles. Aucun arrêt automatique.')
            self.previous = (counts, stamp, phase, paused)
        self.latest = row
        return row

    def kernel_event(self, record, started, phase):
        msg = record.get('MESSAGE')
        try:
            timestamp = int(record['__REALTIME_TIMESTAMP'])/1e6
        except (KeyError, ValueError, TypeError):
            return None
        if timestamp < started or not isinstance(msg,str):
            return None
        association = self.reader.classify(msg, self.identity_ok and not self.lost_identity)
        if not association:
            return None
        row = dict(type='kernel', timestamp=timestamp, received_phase=phase, association=association,
                   message=msg[:3000], priority=record.get('PRIORITY'))
        self.events += 1
        self.recent = (self.recent+[row])[-12:]
        return row

    def snapshot(self):
        data = dict(schema=1, updated=time.time(), finished=self.final, elapsed_seconds=self.clock()-self.origin,
                    source='Linux sysfs whole-disk stat, sectors 512 bytes', latest=self.latest, gaps=self.gaps,
                    total=self.total.snapshot(), phases={k:v.snapshot() for k,v in self.phases.items()},
                    kernel_status=self.kernel_state, kernel_events=self.events, recent_kernel=self.recent,
                    monitor_failure=self.failure)
        data['text'] = summary_text(data)
        return data


def speed(value):
    return 'indisponible' if value is None else f'{value/1e6:.2f} Mo/s'


def short_text(data):
    row = data.get('latest') or {}
    v = row.get('values')
    if not v:
        line = 'E/S bloc : mesure indisponible' + (' ('+str(row['reason'])+')' if row.get('reason') else ' (premier relevé ou surveillance arrêtée)')
    else:
        line = f'E/S bloc : lecture {speed(v["read_Bps"])} | écriture {speed(v["write_Bps"])} | occupation estimée {v["busy_percent"]:.0f} %'
    phase = row.get('phase')
    if phase == 'sync_final':
        line += ' | synchronisation finale'
    elif phase == 'sync_periodic':
        line += ' | synchronisation périodique'
    elif row.get('paused'):
        line += ' | tâche en pause'
    if row.get('speed_mbps') is not None:
        line += f' | liaison USB {row["speed_mbps"]:g} Mbit/s'
        if row['speed_mbps'] <= 480:
            line += ' (USB 2.0 ou inférieur négocié)'
    if row.get('warning'):
        line += '\n'+row['warning']
    if data.get('kernel_events'):
        line += f' | {data["kernel_events"]} événement(s) noyau associé(s), à examiner.'
    return line


def summary_text(data):
    total = data['total']
    def n(v, suffix=''):
        return 'indisponible' if v is None else f'{v:.2f}{suffix}'
    def b(v):
        return 'indisponible' if v is None else f'{v} octets'
    lines = ['SURVEILLANCE BLOC USB — mesures du disque entier', short_text(data),
             f'Couverture : {total["seconds"]:.1f} s de deltas valides sur {data["elapsed_seconds"]:.1f} s observées ; {data["gaps"]} relevé(s) non utilisables.',
             'Volumes cumulés observés : lecture '+b(total['read_bytes'])+' ; écriture '+b(total['write_bytes']),
             'Débits moyens sur les intervalles valides : lecture '+speed(total['mean_read_Bps'])+' ; écriture '+speed(total['mean_write_Bps']),
             'Maxima échantillonnés : lecture '+speed(total['max_read_Bps'])+' ; écriture '+speed(total['max_write_Bps']),
             'Requêtes/s moyennes : lecture '+n(total['mean_read_iops'])+' ; écriture '+n(total['mean_write_iops']),
             'Latences moyennes bloc : lecture '+n(total['mean_read_latency_ms'],' ms')+' ; écriture '+n(total['mean_write_latency_ms'],' ms'),
             'Occupation estimée '+n(total['mean_busy_percent'],' %')+' ; profondeur moyenne '+n(total['mean_queue']),
             'Mesures par phase (intervalles chevauchants isolés) :']
    for key, a in data['phases'].items():
        lines.append(f'  {key} : {a["seconds"]:.1f} s ; R {b(a["read_bytes"])} / {speed(a["mean_read_Bps"])} (max {speed(a["max_read_Bps"])}) ; W {b(a["write_bytes"])} / {speed(a["mean_write_Bps"])} (max {speed(a["max_write_Bps"])}) ; requêtes/s R/W {n(a["mean_read_iops"])} / {n(a["mean_write_iops"])} ; latences R/W {n(a["mean_read_latency_ms"]," ms")} / {n(a["mean_write_latency_ms"]," ms")} ; occupation {n(a["mean_busy_percent"]," %")}')
    lines += ['Journal noyau : '+str(data['kernel_status'])+f' ; {data["kernel_events"]} événement(s) filtré(s).',
              'Association indicative ; absence de message ne prouve pas l’absence d’erreur.']
    for event in data['recent_kernel']:
        lines.append('  '+time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(event['timestamp']))+' ['+event['association']+' ; phase de réception '+event['received_phase']+'] '+event['message'])
    if data.get('monitor_failure'):
        lines.append('Surveillance incomplète : '+data['monitor_failure'])
    lines += ['Compteurs noyau du disque entier (y compris les E/S d’autres processus) ; secteurs conventionnels de 512 octets.',
              'Les deltas mesurent les E/S achevées au niveau bloc, pas la persistance dans la mémoire flash. Un débit nul peut être normal.',
              'Série chronologique et événements disponibles dans le journal IO JSONL associé.']
    return '\n'.join(lines)


class Monitor:
    def __init__(self, job, expected, gid, get_phase, started):
        self.job, self.gid, self.get_phase, self.started = job, gid, get_phase, started
        self.reader = DiskReader(expected)
        self.measure = Measurements(self.reader)
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.run, name='mahal-io', daemon=True)
        self.proc = None
        self.pending = b''

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=5)
        return not self.thread.is_alive()

    def publish(self):
        fd, tmp = tempfile.mkstemp(prefix='.io-', dir=self.job)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                os.fchmod(f.fileno(),0o640)
                os.fchown(f.fileno(),0,self.gid)
                json.dump(self.measure.snapshot(),f,ensure_ascii=False,allow_nan=False)
                f.flush(); os.fsync(f.fileno())
            os.replace(tmp,self.job/'io-summary.json')
            dfd=os.open(self.job,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    def open_journal(self):
        try:
            self.proc = subprocess.Popen(['/usr/bin/journalctl','-k','-b','--no-pager','--quiet',
                '--since=@'+str(int(self.started)),'--lines=all','--follow','--output=json',
                '--output-fields=MESSAGE,PRIORITY'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,env={**os.environ,'LC_ALL':'C'})
            os.set_blocking(self.proc.stdout.fileno(),False)
            self.measure.kernel_state='suivi journalctl actif (couverture non garantie)'
        except OSError as exc:
            self.measure.kernel_state='indisponible : '+str(exc)
            if self.proc is not None:
                with contextlib.suppress(OSError,subprocess.SubprocessError):
                    self.close_journal()
                self.proc=None

    def drain(self, phase, emit):
        if self.proc is None:
            return
        # Bounded non-blocking drain; never stall the copying worker.
        try:
            for _ in range(8):
                try:
                    chunk=os.read(self.proc.stdout.fileno(),65536)
                except BlockingIOError:
                    break
                if not chunk:
                    break
                lines=(self.pending+chunk).split(b'\n')
                self.pending=lines.pop()
                if len(self.pending)>65536:
                    self.pending=b''
                    self.measure.kernel_state='suivi partiel : ligne noyau trop longue'
                for line in lines:
                    try:
                        record=json.loads(line)
                    except (ValueError,UnicodeError):
                        continue
                    if isinstance(record,dict):
                        event=self.measure.kernel_event(record,self.started,phase)
                        if event:
                            emit(event)
            else:
                self.measure.kernel_state='suivi partiel : volume important de messages noyau'
            if self.proc.poll() is not None:
                self.measure.kernel_state='suivi journalctl arrêté (code '+str(self.proc.returncode)+') ; couverture partielle ou indisponible'
        except OSError as exc:
            self.measure.kernel_state='suivi interrompu : '+str(exc)

    def close_journal(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait(timeout=1)
            if self.measure.kernel_state.startswith('suivi journalctl actif'):
                self.measure.kernel_state='suivi arrêté normalement en fin de tâche (couverture non garantie)'
        self.proc.stdout.close()

    def run(self):
        try:
            fd=os.open(self.job/'io-samples.jsonl',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o640)
            with os.fdopen(fd,'w',encoding='utf-8') as f:
                os.fchown(f.fileno(),0,self.gid)
                def emit(row):
                    f.write(json.dumps(row,ensure_ascii=False,allow_nan=False)+'\n')
                self.open_journal()
                try:
                    while not self.stop_event.is_set():
                        phase,paused=self.get_phase()
                        emit(self.measure.sample(phase,paused))
                        self.drain(phase,emit)
                        f.flush(); os.fsync(f.fileno())
                        self.publish()
                        self.stop_event.wait(INTERVAL)
                    # No short, misleading final rate: last full valid interval is retained.
                    phase,_=self.get_phase()
                    self.drain(phase,emit)
                    f.flush(); os.fsync(f.fileno())
                finally:
                    self.close_journal()
        except Exception as exc:
            self.measure.failure=str(exc)
            print('Surveillance E/S Mahal indisponible : '+str(exc),flush=True)
        finally:
            self.measure.final=True
            try:
                self.publish()
            except Exception as exc:
                print('Rapport surveillance indisponible : '+str(exc),flush=True)


def read_summary(job):
    try:
        data=json.loads((job/'io-summary.json').read_text(encoding='utf-8'))
        return data if isinstance(data,dict) and data.get('schema')==1 else None
    except (OSError,ValueError):
        return None


def self_test():
    import unittest
    from unittest.mock import Mock, patch

    def counters(**values):
        c={k:0 for k in FIELDS}; c.update(values); return c

    class Tests(unittest.TestCase):
        def setUp(self):
            temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
            self.root=Path(temp.name)
            self.usb=self.root/'devices'/'0000:00:14.0'/'usb2'/'2-1'
            self.block=self.usb/'2-1:1.0'/'host6'/'target6:0:0'/'6:0:0:0'/'block'/'sda'
            self.block.mkdir(parents=True)
            self.sys_dev=self.root/'dev'; self.sys_dev.mkdir()
            (self.sys_dev/'8:0').symlink_to(self.block)
            for k,v in {'dev':'8:0','diskseq':'11','size':'2048','stat':'0 0 0 0 0 0 0 0 0 0 0'}.items():
                (self.block/k).write_text(v)
            (self.usb/'speed').write_text('5000')
            self.expected=dict(major_minor='8:0',sysfs=str(self.block),diskseq='11',size=1048576)
            self.reader=DiskReader(self.expected,self.sys_dev)
            self.time=0
            self.measure=Measurements(self.reader,lambda:self.time)

        def set_stat(self,**kwargs):
            values=counters(**kwargs)
            (self.block/'stat').write_text(' '.join(str(values[k]) for k in FIELDS))

        def test_stat_parse_extended(self):
            self.assertEqual(parse_stat('1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17')['write_sectors'],7)
        def test_stat_invalid(self):
            for value in ('0 1','0 0 0 0 0 0 0 0 0 0 -1','0 0 0 0 0 0 0 0 0 0 bad'):
                with self.assertRaises(ValueError): parse_stat(value)
        def test_sector_units_and_rates(self):
            d=delta(counters(),counters(read_sectors=2048,write_sectors=4096,read_ops=4,write_ops=8,read_ms=40,write_ms=160,busy_ms=1000,queue_ms=3000),2)
            self.assertEqual(d['read_bytes'],1048576)
            self.assertEqual(d['write_Bps'],1048576)
            self.assertEqual(d['read_iops'],2)
            self.assertEqual(d['write_latency_ms'],20)
            self.assertEqual(d['busy_percent'],50)
            self.assertEqual(d['average_queue'],1.5)
        def test_reset_gap_and_in_flight_gauge(self):
            self.assertIsNone(delta(counters(read_sectors=2),counters(),1))
            self.assertIsNone(delta(counters(),counters(),6))
            self.assertIsNone(delta(counters(),counters(),0))
            self.assertIsNotNone(delta(counters(in_flight=4),counters(),1))
        def test_identity_speed_and_replacement(self):
            self.assertEqual(self.reader.read()[1],5000)
            (self.block/'diskseq').write_text('12')
            with self.assertRaisesRegex(ValueError,'Identité'): self.reader.read()
        def test_missing_diskseq_is_unavailable(self):
            self.expected['diskseq']=None
            with self.assertRaisesRegex(ValueError,'diskseq'): self.reader.read()
        def test_revalidate_after_stat_read(self):
            def read(path):
                if path.name=='stat': (self.block/'diskseq').write_text('12')
                return path.read_text().strip()
            with patch.object(__import__(__name__),'read_text',side_effect=read):
                with self.assertRaisesRegex(ValueError,'Identité'): self.reader.read()
        def test_unavailable_not_zero_and_no_cross_gap(self):
            first=self.measure.sample('copy')
            self.assertEqual(first['status'],'baseline')
            self.assertIsNone(self.measure.snapshot()['total']['read_bytes'])
            self.time=1; self.set_stat(write_sectors=1024,write_ops=1)
            self.measure.sample('copy')
            (self.block/'stat').unlink(); self.time=2
            self.assertEqual(self.measure.sample('copy')['status'],'unavailable')
            self.time=3; self.set_stat(write_sectors=4096,write_ops=4)
            self.assertEqual(self.measure.sample('copy')['status'],'baseline')
            self.time=4; self.set_stat(write_sectors=5120,write_ops=5)
            self.measure.sample('copy')
            self.assertEqual(self.measure.snapshot()['total']['write_bytes'],1024*1024)
        def test_transition_and_pause_isolated(self):
            self.measure.sample('copy')
            self.time=1; self.set_stat(write_ops=1,write_sectors=2); self.measure.sample('copy')
            self.time=2; self.set_stat(write_ops=2,write_sectors=4); self.measure.sample('verify')
            self.time=3; self.measure.sample('verify',True)
            self.time=4; self.measure.sample('verify',True)
            phases=self.measure.snapshot()['phases']
            self.assertEqual(phases['copy']['write_bytes'],1024)
            self.assertEqual(phases['transition']['write_bytes'],1024)
            self.assertEqual(phases['verify:pause']['seconds'],1)
        def test_no_activity_warning_and_pause(self):
            for i in range(18):
                self.time=i; row=self.measure.sample('copy')
            self.assertIn('Aucun arrêt automatique',row['warning'])
            self.time=18; self.assertIsNone(self.measure.sample('copy',True)['warning'])
            self.time=19; self.assertIsNone(self.measure.sample('verify')['warning'])
        def test_kernel_association_exact_and_shared(self):
            for msg in ('usb 2-1: reset SuperSpeed USB device','I/O error, dev sda1','sd 6:0:0:0: error','xhci_hcd 0000:00:14.0: timeout'):
                self.assertIsNotNone(self.reader.classify(msg))
            for msg in ('usb 2-10: reset','I/O error, dev sdaa','I/O error, dev sdb','usb 2-1.3: reset','unrelated error'):
                self.assertIsNone(self.reader.classify(msg))
            self.assertIsNone(self.reader.classify('I/O error, dev sda',False))
            self.assertIn('incertaine',self.reader.classify('usb 2-1: disconnect',False))
        def test_kernel_time_filter_and_count(self):
            self.measure.sample('copy')
            def event(t,msg): return self.measure.kernel_event({'MESSAGE':msg,'__REALTIME_TIMESTAMP':str(t*1000000)},10,'copy')
            self.assertIsNone(event(9,'I/O error, dev sda'))
            self.assertIsNone(event(11,'I/O error, dev sdb'))
            self.assertIsNotNone(event(11,'FAT-fs (sda1): Volume was not properly unmounted'))
            self.assertEqual(self.measure.snapshot()['kernel_events'],1)
        def test_weighted_latency_and_maxima(self):
            a=Accumulator(); old=counters(); b=counters(read_ops=1,read_ms=100,read_sectors=2); c=counters(read_ops=10,read_ms=109,read_sectors=20)
            a.add(delta(old,b,1)); a.add(delta(b,c,2))
            d=a.snapshot(); self.assertAlmostEqual(d['mean_read_latency_ms'],10.9)
            self.assertEqual(d['max_read_Bps'],4608)
            self.assertAlmostEqual(d['mean_read_Bps'],10240/3)
        def test_expected_eject_disappearance(self):
            self.measure.sample('eject'); self.time=1
            (self.sys_dev/'8:0').unlink()
            row=self.measure.sample('eject')
            self.assertIn('retrait sécurisé',row['reason'])
            self.assertIsNone(row['values'])
        def test_kernel_monitor_unavailable_explicit(self):
            m=Monitor(self.root,self.expected,os.getgid(),lambda:('copy',False),10)
            with patch.object(subprocess,'Popen',side_effect=OSError('journal inaccessible')):
                m.open_journal()
            self.assertIn('indisponible',m.measure.kernel_state)
        def test_monitor_live_persistence_and_stop(self):
            m=Monitor(self.root,self.expected,os.getgid(),lambda:('copy',False),10)
            m.reader=self.reader; m.measure=Measurements(self.reader)
            with patch.object(m,'open_journal'), patch.object(os,'fchown'), patch.object(__import__(__name__),'INTERVAL',.02):
                m.start()
                deadline=time.monotonic()+2
                while not (self.root/'io-summary.json').exists() and time.monotonic()<deadline: time.sleep(.01)
                self.assertTrue(m.stop())
            data=read_summary(self.root)
            self.assertTrue(data['finished'])
            self.assertTrue((self.root/'io-samples.jsonl').read_text().endswith('\n'))
            self.assertEqual((self.root/'io-summary.json').stat().st_mode & 0o777,0o640)

    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

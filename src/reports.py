"""Mahal automatic user-facing operation records (GPL-3.0-only).
Never run as root. The privileged creation engine remains authoritative in
its protected system job store. Reports are derived, not recovery input.
"""
import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import sys
import tempfile
import time
import unicodedata
import uuid

TERMINAL = {'success', 'error', 'cancelled', 'interrupted'}
ACTIVE = {'running', 'queued', 'paused'}
LABEL = {'success': 'Réussie', 'error': 'Échouée', 'cancelled': 'Annulée',
         'interrupted': 'Interrompue', 'running': 'En cours', 'queued': 'En attente', 'paused': 'En pause'}
STORE = Path('/var/lib/thorinux-cle-usb-v2')


def load_storage_guard():
    import importlib.util
    import sys
    name = 'mahal_storage_guard'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('storage_guard.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_graph_archive():
    import importlib.util
    import sys
    name = 'mahal_graph_archive'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('graph_archive.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_tool_output():
    import importlib.util
    name = 'mahal_tool_output'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('tool_output.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def require_user():
    if os.geteuid() == 0 or os.getuid() == 0:
        raise RuntimeError('Les rapports utilisateur ne doivent jamais être écrits en root.')


def documents_root():
    home = Path.home()
    try:
        result = subprocess.run(['/usr/bin/xdg-user-dir', 'DOCUMENTS'], text=True,
                                capture_output=True, check=True, timeout=3)
        path = Path(result.stdout.strip())
        if path.is_absolute() and path != home:
            return path / 'Mahal'
    except (OSError, subprocess.SubprocessError):
        pass
    return home / 'Documents' / 'Mahal'


def state_root():
    return Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state') / 'mahal' / 'reports'


def internal_storage_paths():
    state = Path(os.environ.get('XDG_STATE_HOME') or Path.home()/'.local/state')
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')/'mahal'
    config = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home()/'.config')/'mahal'
    return (state/'mahal', state/'thorinux-cle-usb-v2', data, data/'benchmarks',
            data/'diagnostics', data/'usb-ports', config)


def require_storage(root=None, index=None, *, files=()):
    require_user()
    root = Path(root) if root is not None else documents_root()
    index = Path(index) if index is not None else state_root()
    guard = load_storage_guard().check_paths(root,index,internal=internal_storage_paths())
    for path in files: guard.file(path)
    return guard


def ensure_folders(root=None, *, index=None):
    require_user()
    root = Path(root) if root is not None else documents_root()
    require_storage(root,index)
    for path in (root, root / 'Rapports', root / 'Journaux', root / 'Benchmarks', root / 'Historique'):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def safe(value, limit=48):
    s = unicodedata.normalize('NFKC', str(value or 'inconnu'))
    s = ''.join(c if c.isalnum() or c in '-_.' else '_' for c in s)
    s = re.sub(r'_+', '_', s).strip('._-')
    # Bound encoded length, not only character count, for multibyte names.
    return (s.encode('utf-8')[:limit].decode('utf-8', 'ignore').strip('._-') or 'inconnu')


def now():
    return dt.datetime.now().astimezone().isoformat(timespec='seconds')


def stem(started, kind, model, iso, ident):
    stamp = dt.datetime.fromtimestamp(float(started)).strftime('%Y-%m-%d_%H-%M-%S')
    return '_'.join((stamp, safe(kind, 25), safe(model), safe(Path(str(iso)).name if iso else 'sans-ISO', 65), safe(ident, 32)))


def atomic_text(path, value):
    fd, tmp = tempfile.mkstemp(prefix='.mahal-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def process_token(pid):
    try:
        # /proc stat field 22, after the final ')' of comm.
        fields = Path(f'/proc/{int(pid)}/stat').read_text().rsplit(')', 1)[1].split()
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        return boot + ':' + fields[19] if fields[0] != 'Z' else None
    except (OSError, ValueError, IndexError):
        return None


def interrupted_detail(record, status, message):
    """Keep a durable F3 write checkpoint usable, but never invent a read result."""
    previous = record.get('detail')
    if not isinstance(previous,dict) or previous.get('protocol') != 'f3-cold-v1' or previous.get('profile') != 'f3-free-space':
        return None
    manifest = previous.get('reconnect_manifest')
    if not isinstance(manifest,dict) or manifest.get('sync_confirmed') is not True:
        return None
    d = dict(previous, status=status, error=str(message), archive_interrupted=True)
    lost = previous.get('lost_bytes')
    if not (previous.get('integrity') is False or previous.get('verdict') == 'corruption_detected' or (type(lost) is int and lost>0)):
        d.update(integrity=None,verdict='inconclusive')
    return d


class Operation:
    """One record with an append-only journal and atomic report snapshots."""
    def __init__(self, kind, model=None, iso=None, *, ident=None, started=None, root=None, index=None):
        self.index = Path(index) if index is not None else state_root()
        self.root = ensure_folders(root,index=self.index)
        self.index.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.ident = ident or uuid.uuid4().hex
        if not re.fullmatch(r'[0-9a-f]{32}', self.ident):
            raise ValueError('Identifiant de rapport invalide.')
        self.started = float(started if started is not None else time.time())
        self.record = self.index / (self.ident + '.json')
        self.name = stem(self.started, kind, model or 'USB', iso, self.ident)
        require_storage(self.root,self.index,files=(self.record,))
        if self.record.exists():
            name = read_json(self.record).get('name')
            if isinstance(name, str) and name.endswith('_' + self.ident) and Path(name).name == name:
                self.name = name
        self.log = self.root / 'Journaux' / (self.name + '.log')
        # Preserve old benchmark reports in place. New benchmark documents have their own directory.
        folder = self.root / 'Rapports'
        if kind.startswith('benchmark') and not any((folder / (self.name + suffix)).exists() for suffix in ('.txt', '.json')):
            folder = self.root / 'Benchmarks'
        self.report = folder / (self.name + '.txt')
        self.json = folder / (self.name + '.json')
        self.history = self.root / 'Historique' / (self.name + '.json')
        self.io_log = self.root / 'Journaux' / (self.name + '_io.jsonl')
        self.verification_log = self.root / 'Journaux' / (self.name + '_verification.jsonl')
        self.sync_log = self.root / 'Journaux' / (self.name + '_sync.jsonl')
        self.lock = self.index / (self.ident + '.lock')
        self.initial = dict(schema=1, id=self.ident, name=self.name, kind=kind, model=model or 'USB', iso=iso or None,
                            started=self.started, status='queued', message='Opération préparée.',
                            pid=os.getpid(), process_token=process_token(os.getpid()), engine=False)

    def check_storage(self):
        return require_storage(self.root,self.index,files=(self.record,self.lock,self.log,
            self.report,self.json,self.history,self.io_log,self.verification_log,self.sync_log,
            self.log.with_name(self.log.stem+'_service.log')))

    def _locked(self):
        guard=self.check_storage()
        fd=guard.open_file(self.lock,os.O_CREAT|os.O_RDWR)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            # Waiting for the lock may have crossed a mount change.
            self.check_storage()
            return os.fdopen(fd,'a')
        except BaseException:
            os.close(fd); raise

    def _load(self):
        return read_json(self.record) if self.record.exists() else dict(self.initial)

    def _write(self, record, detail=None):
        # Internal record is not an authoritative privileged recovery checkpoint.
        public = {k: v for k, v in record.items() if k not in ('pid', 'process_token', 'engine', 'last_engine_key', 'source_updated')}
        guard=self.check_storage()
        guard.atomic_text(self.json, json.dumps(public, ensure_ascii=False, indent=2) + '\n')
        started = dt.datetime.fromtimestamp(record['started']).astimezone().isoformat(timespec='seconds')
        lines = ['MAHAL — RAPPORT D’OPÉRATION', '', 'Type : ' + str(record['kind']),
                 'Début : ' + started, 'Dernière activité : ' + str(record['updated']),
                 'Support : ' + str(record['model']), 'ISO : ' + str(record['iso'] or 'Sans ISO'),
                 'État : ' + LABEL.get(record['status'], str(record['status'])),
                 'Message : ' + str(record['message']), 'Journal : ' + self.log.name]
        if record.get('engine') and isinstance(detail, dict) and isinstance(detail.get('state'), dict) and detail['state'].get('bilan'):
            lines += ['', detail['state']['bilan']]
            if detail['state'].get('status') != record['status']:
                lines += ['', 'État réconcilié : ' + LABEL.get(record['status'], str(record['status'])) + ' ; les mesures sont celles du dernier état enregistré.']
            lines += ['', 'Journal source complet : ' + self.log.stem + '_service.log',
                      'Mesures détaillées et journal source également disponibles dans le fichier JSON associé.']
        elif detail is not None:
            shown=detail
            if isinstance(detail,dict) and isinstance(detail.get('tool_output_original'),dict):
                shown=dict(detail)
                shown['tool_output_original']={k:v for k,v in detail['tool_output_original'].items() if k!='data_b64'}
                shown['tool_output_original']['data_location']='Octets originaux base64 dans le rapport JSON associé.'
            lines += ['', 'DÉTAILS', shown if isinstance(shown,str) else json.dumps(shown,ensure_ascii=False,indent=2)]
        elif record.get('detail') is not None:
            lines += ['', 'DÉTAILS', str(record['detail'])]
        if record.get('engine') and isinstance(detail, dict):
            if detail.get('io_monitor'):
                lines += ['', detail['io_monitor']['text']]
            if detail.get('io_error'):
                lines += ['', 'Surveillance / export E/S : ' + str(detail['io_error'])]
            if detail.get('io_journal'):
                lines += ['Journal chronologique E/S : ' + detail['io_journal']]
            if detail.get('verification_journal'):
                lines += ['Journal détaillé de vérification : ' + detail['verification_journal']]
            if detail.get('verification_export_error'):
                lines += ['Export du journal de vérification : ' + str(detail['verification_export_error'])]
            if detail.get('sync_journal'):
                lines += ['Journal détaillé des synchronisations : ' + detail['sync_journal']]
            if detail.get('sync_journal_status'):
                check = detail['sync_journal_status']
                lines += ['Appariement des appels : ' + ('complet' if check.get('complete') else 'non confirmé') +
                          f" ({check.get('started',0)} commencés / {check.get('finished',0)} terminés)."]
                if check.get('error'): lines += ['Trace : ' + str(check['error'])]
            if detail.get('sync_export_error'):
                lines += ['Export du journal de synchronisation : ' + str(detail['sync_export_error'])]
            if detail.get('fsck_archive'):
                archive=detail['fsck_archive']
                lines += ['Sortie originale FSCK : '+str(archive.get('file'))+' — '+
                          ('intégrale' if archive.get('complete') else 'partielle / non confirmée'),
                          'SHA-256 : '+str(archive.get('sha256'))]
            if detail.get('fsck_archive_error'):
                lines += ['Export FSCK non confirmé : '+str(detail['fsck_archive_error'])]
            if detail.get('graph_archive'):
                graph=detail['graph_archive']
                lines += ['Graphique de session : Graphiques/'+graph['name']+' — '+('journal partiel / non confirmé' if graph['partial'] else 'relevés observés'), 'SHA-256 du journal source : '+graph['source_sha256']]
            if detail.get('graph_archive_error'):
                lines += ['Graphique PNG non confirmé : '+str(detail['graph_archive_error'])]
        guard.atomic_text(self.report, '\n'.join(lines) + '\n')
        if record.get('engine') and isinstance(detail, dict) and detail.get('source_journal'):
            guard.atomic_text(self.log.with_name(self.log.stem + '_service.log'), detail['source_journal'])
        # One small, atomic history index per operation (relative document paths).
        index_entry = {k: public.get(k) for k in ('id', 'kind', 'model', 'iso', 'started', 'updated', 'status', 'message')}
        index_entry.update(report=str(self.report.relative_to(self.root)), data=str(self.json.relative_to(self.root)),
                           journal=str(self.log.relative_to(self.root)))
        if record.get('engine') and isinstance(detail,dict) and detail.get('io_journal'):
            index_entry['io_journal'] = str(self.io_log.relative_to(self.root))
        if record.get('engine') and isinstance(detail,dict) and detail.get('verification_journal'):
            index_entry['verification_journal'] = str(self.verification_log.relative_to(self.root))
        if record.get('engine') and isinstance(detail,dict) and detail.get('sync_journal'):
            index_entry['sync_journal'] = str(self.sync_log.relative_to(self.root))
        if record.get('engine') and isinstance(detail,dict) and detail.get('graph_archive'):
            index_entry['graph_archive']='Graphiques/'+detail['graph_archive']['name']
        guard.atomic_text(self.history, json.dumps(index_entry, ensure_ascii=False, indent=2) + '\n')
        guard.atomic_text(self.record, json.dumps(record, ensure_ascii=False, indent=2) + '\n')

    def event(self, message, status='running', detail=None, *, engine=False, key=None, source_updated=None):
        if status not in ACTIVE | TERMINAL:
            raise ValueError('État de rapport invalide.')
        with self._locked():
            record = self._load()
            if engine and source_updated is not None and record.get('source_updated', 0) > source_updated:
                return self.report
            if key is not None and record.get('last_engine_key') == key and all(p.exists() for p in (self.report, self.json, self.log)):
                if not self.history.exists():
                    self._write(record, record.get('detail'))
                return self.report
            if not engine and record['status'] in TERMINAL and self.record.exists():
                return self.report
            if not engine and detail is None and status in TERMINAL - {'success'}:
                detail = interrupted_detail(record,status,message)
            record.update(status=status, message=str(message), updated=now(), engine=engine)
            if source_updated is not None:
                record['source_updated'] = source_updated
            if detail is not None:
                record['detail'] = detail
            if key is not None:
                record['last_engine_key'] = key
            fd = self.check_storage().open_file(self.log,os.O_CREAT|os.O_APPEND|os.O_WRONLY)
            with os.fdopen(fd, 'a', encoding='utf-8') as f:
                f.write(f'{record["updated"]} [{status}] {message}\n')
                f.flush()
                os.fsync(f.fileno())
            self._write(record, record.get('detail'))
        return self.report


def from_record(r, root=None, index=None):
    return Operation(r['kind'], r['model'], r.get('iso'), ident=r['id'], started=r['started'], root=root, index=index)


def reconcile_user(root=None, index=None, alive=process_token):
    index = Path(index) if index is not None else state_root()
    errors = []
    require_storage(root,index)
    for path in index.glob('*.json'):
        try:
            r = read_json(path)
            if r.get('engine'):
                continue
            if r['status'] in TERMINAL:
                op = from_record(r, root, index)
                with op._locked():
                    if not op.history.exists() and op.report.exists() and op.json.exists():
                        op._write(op._load(), r.get('detail'))
                continue
            if not r.get('process_token') or alive(r['pid']) != r['process_token']:
                from_record(r, root, index).event('Processus arrêté avant la fin ; résultat non confirmé.', 'interrupted')
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            errors.append(f'{path.name}: {exc}')
    return errors


def append_io_journal(source, op, destination=None):
    """Export only new complete lines of the protected append-only series.

    Never root; serialize concurrent GUI and service exports. A partial write
    after a crash can be repaired only if its bytes match the source. Never
    truncate a longer or independently modified archive.
    """
    with op._locked(), source.open('rb') as src:
        limit = os.fstat(src.fileno()).st_size
        fd = op.check_storage().open_file(op.io_log if destination is None else destination,os.O_CREAT|os.O_RDWR)
        with os.fdopen(fd, 'r+b') as dst:
            end = dst.seek(0, os.SEEK_END)
            if end > limit:
                raise ValueError('Journal E/S archivé plus long que la source ; conservé sans modification.')
            if end:
                start = max(0,end-65536)
                dst.seek(start); src.seek(start)
                tail = dst.read(end-start)
                if tail != src.read(end-start):
                    raise ValueError('Journal E/S archivé différent de la source ; conservé sans modification.')
                if not tail.endswith(b'\n'):
                    line_end = tail.rfind(b'\n')
                    if line_end < 0 and start:
                        raise ValueError('Fin du journal E/S non réparable automatiquement.')
                    end = start + line_end + 1
                    dst.truncate(end)
            src.seek(end); dst.seek(end)
            remaining = limit-end
            pending = b''
            while remaining:
                chunk = src.read(min(65536,remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                data = pending + chunk
                last = data.rfind(b'\n')
                if last >= 0:
                    dst.write(data[:last+1]); pending = data[last+1:]
                else:
                    pending = data
                if len(pending)>65536:
                    raise ValueError('Ligne E/S source excessivement longue.')
            dst.flush(); os.fsync(dst.fileno())
            return dst.tell()


def sync_archive_status(path):
    """Check paired start/end records at terminal reconciliation, bounded IO.

    This is archive completeness only, not a successful USB operation.
    The root service's result remains authoritative.
    """
    result=dict(started=0,finished=0,complete=False,unpaired_sequence=None,error=None)
    pending=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>128*2**20:
                raise ValueError('Journal non régulier ou trop volumineux pour contrôle automatique.')
            while True:
                line=f.readline(65537)
                if not line: break
                if len(line)>65536 or not line.endswith(b'\n'):
                    raise ValueError('Dernière ligne incomplète ou excessive.')
                e=json.loads(line)
                if not isinstance(e,dict) or e.get('schema')!=1 or type(e.get('sequence')) is not int:
                    raise ValueError('Entrée de synchronisation invalide.')
                if e.get('event')=='start':
                    if pending is not None or e['sequence']!=result['started']+1:
                        raise ValueError('Début non apparié ou séquence discontinue.')
                    result['started']+=1
                    pending=tuple(e.get(k) for k in ('sequence','method','reason','phase'))
                    result['unpaired_sequence']=pending[0]
                elif e.get('event')=='end':
                    if pending is None or pending!=tuple(e.get(k) for k in ('sequence','method','reason','phase')) or e.get('result') not in ('success','error','refused'):
                        raise ValueError('Fin sans début correspondant.')
                    result['finished']+=1
                    pending=None; result['unpaired_sequence']=None
                else:
                    raise ValueError('Type d’événement inconnu.')
        result['complete']=pending is None
        if pending is not None: result['error']='Appel commencé ; résultat non enregistré.'
    except (OSError,ValueError,TypeError) as exc:
        result['error']=str(exc)
    return result


def engine_sync(job, *, root=None, index=None, unit_state=None):
    require_user()
    if not re.fullmatch(r'[0-9a-f]{32}', job.name):
        raise ValueError('Identifiant de tâche invalide.')
    s = read_json(job / 'state.json')
    try:
        cp = read_json(job / 'recovery.json')
    except FileNotFoundError:
        cp = {}
    model = s.get('model') or (cp.get('disk') or {}).get('model') or s.get('disk') or 'USB'
    started = cp.get('created', s['started'])
    mode = {'create': 'creation', 'resume': 'reprise', 'verify': 'verification'}.get(s['mode'], s['mode'])
    op = Operation(mode, model, s.get('iso'), ident=job.name, started=started, root=root, index=index)
    status = s['status']
    message = str(s['message'])
    if (status not in TERMINAL and unit_state and
            (status != 'queued' or time.time() - s['updated'] > 15) and
            unit_state(s['unit']) in ('inactive', 'failed')):
        status = 'interrupted'
        message += ' | Service arrêté sans résultat final.'
    # Copy original phase log, even for an older RC or a GUI which was closed.
    try:
        original = (job / 'operations.log').read_text(encoding='utf-8', errors='replace')
    except FileNotFoundError:
        original = ''
    detail = dict(state=s, source_journal=original)
    io_updated, io_size = None, None
    try:
        io = read_json(job / 'io-summary.json')
        if io.get('schema') == 1 and isinstance(io.get('text'),str):
            detail['io_monitor'] = io
            io_updated = io.get('updated')
    except FileNotFoundError:
        pass
    except (OSError,ValueError,TypeError,AttributeError) as exc:
        detail['io_error'] = str(exc)
    try:
        if (job/'io-samples.jsonl').is_file():
            io_size = append_io_journal(job/'io-samples.jsonl',op)
            detail['io_journal'] = op.io_log.name
    except (OSError,ValueError) as exc:
        detail['io_error'] = str(exc)
    if s.get('io_monitor_error'):
        detail['io_error'] = str(s['io_monitor_error']) + (' ; '+detail['io_error'] if detail.get('io_error') else '')
    verification_size = None
    try:
        if (job/'verification-issues.jsonl').is_file():
            verification_size = append_io_journal(job/'verification-issues.jsonl', op, op.verification_log)
            detail['verification_journal'] = op.verification_log.name
    except (OSError,ValueError) as exc:
        detail['verification_export_error'] = str(exc)
    sync_size = None
    try:
        source = job/'sync-events.jsonl'
        if source.is_file():
            sync_size = append_io_journal(source, op, op.sync_log)
            detail['sync_journal'] = op.sync_log.name
            if status in TERMINAL:
                check = sync_archive_status(source)
                trace = (s.get('metrics') or {}).get('sync_trace') or {}
                # State may be older than the journal after abrupt termination.
                if (trace.get('journal_errors') or sync_size != source.stat().st_size or
                        check['started'] < trace.get('started_calls',0)):
                    check.update(complete=False,error=check.get('error') or 'Collecte ou export incomplet.')
                detail['sync_journal_status'] = check
        elif ((s.get('metrics') or {}).get('sync_trace') or {}).get('started_calls'):
            detail['sync_export_error'] = 'Journal source absent malgré des appels comptabilisés.'
    except (OSError,ValueError) as exc:
        detail['sync_export_error'] = str(exc)
    # Render only a terminal snapshot, directly from the protected source,
    # not from a possibly modified user copy. No graph error changes status.
    source=job/'io-samples.jsonl'
    if status in TERMINAL and (source.is_file() or detail.get('io_monitor')):
        try:
            io_summary=detail.get('io_monitor') or {}
            incomplete=bool(detail.get('io_error') or io_summary.get('finished') is not True or
                            io_size!=source.lstat().st_size or io_summary.get('monitor_failure'))
            detail['graph_archive']=load_graph_archive().automatic(op.root,op.ident,source,status,incomplete=incomplete)
        except Exception as exc:
            detail['graph_archive_error']=str(exc)
    fat=s.get('fat_check') or {}
    if fat and (fat.get('status')!='running' or status in TERMINAL):
        try:
            detail['fsck_archive']=load_tool_output().export_engine_fsck(job,op,fat,status)
        except (OSError,ValueError,TypeError,RuntimeError) as exc:
            detail['fsck_archive_error']=str(exc)
    key = f'{s["updated"]}:{status}:{len(original)}:{io_updated}:{io_size}:{detail.get("io_error")}:{verification_size}:{detail.get("verification_export_error")}:{sync_size}:{detail.get("sync_export_error")}:{detail.get("sync_journal_status")}:{detail.get("fsck_archive")}:{detail.get("fsck_archive_error")}:{detail.get("graph_archive")}:{detail.get("graph_archive_error")}'
    path = op.event(message, status, detail, engine=True, key=key, source_updated=s['updated'])
    return path, status


def reconcile_engine(uid, unit_state, root=None, index=None, store=STORE):
    errors = []
    for job in (store / str(uid)).glob('*'):
        if not re.fullmatch(r'[0-9a-f]{32}', job.name) or not job.is_dir():
            continue
        try:
            engine_sync(job, root=root, index=index, unit_state=unit_state)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            errors.append(f'{job.name}: {exc}')
    return errors


def watch_job(job):
    require_user()
    if job.parent != STORE / str(os.getuid()) or not re.fullmatch(r'[0-9a-f]{32}', job.name):
        raise ValueError('Tâche hors du dossier de l’utilisateur.')
    # The worker waits for this child after persisting its final state. A killed
    # service may kill this child too; the GUI reconciles the authoritative state.
    while True:
        _, status = engine_sync(job)
        if status in TERMINAL:
            # State is written before the final service-log append.
            time.sleep(.2)
            engine_sync(job)
            return 0
        time.sleep(3)


def self_test():
    import unittest
    from unittest.mock import patch
    class Tests(unittest.TestCase):
        def setUp(self):
            self.temp = tempfile.TemporaryDirectory()
            self.addCleanup(self.temp.cleanup)
            self.root = Path(self.temp.name) / 'Documents' / 'Mahal'
            self.index = Path(self.temp.name) / 'state'
            p = patch.object(sys.modules[__name__], 'require_user')
            p.start(); self.addCleanup(p.stop)
            # Filesystem classification is tested independently using simulated
            # topology. Keep real descriptors, path and mount-ID checks here.
            for target,name,value in ((load_storage_guard().Guard,'mount',None),
                    (sys.modules[__name__],'internal_storage_paths',()),
                    (sys.modules[__name__],'state_root',self.index),
                    (sys.modules[__name__],'documents_root',self.root)):
                p=patch.object(target,name,return_value=value);p.start();self.addCleanup(p.stop)
        def op(self, kind='diagnostic', model='Clé / test', iso=None, **kw):
            return Operation(kind, model, iso, root=self.root, index=self.index, **kw)
        def test_storage_refusal_before_any_directory_creation(self):
            with patch.object(sys.modules[__name__],'require_storage',side_effect=RuntimeError('USB')):
                with self.assertRaisesRegex(RuntimeError,'USB'): self.op()
            self.assertFalse(self.root.exists()); self.assertFalse(self.index.exists())
        def test_storage_refusal_before_new_report_event(self):
            op=self.op()
            with patch.object(sys.modules[__name__],'require_storage',side_effect=RuntimeError('USB')):
                with self.assertRaisesRegex(RuntimeError,'USB'): op.event('refus')
            self.assertFalse(op.log.exists()); self.assertFalse(op.report.exists())
        def test_existing_linked_log_refused(self):
            op=self.op();other=self.root/'outside';other.write_text('keep');op.log.symlink_to(other)
            with self.assertRaisesRegex(RuntimeError,'fichier de rapport'):op.event('refus')
            self.assertEqual(other.read_text(),'keep');self.assertTrue(op.log.is_symlink())
        def test_automatic_all_folders(self):
            ensure_folders(self.root)
            self.assertTrue(all((self.root / name).is_dir() for name in ('Rapports','Journaux','Benchmarks','Historique')))
        def test_benchmark_and_history(self):
            op = self.op('benchmark-sequentiel')
            op.event('début'); op.event('fin', 'success')
            self.assertEqual(op.report.parent, self.root/'Benchmarks')
            row = read_json(op.history)
            self.assertEqual(row['status'], 'success')
            self.assertEqual(self.root/row['report'], op.report)
            self.assertFalse(list((self.root/'Rapports').glob('*.txt')))
        def test_existing_benchmark_not_moved(self):
            op = self.op('benchmark-sequentiel')
            old = self.root/'Rapports'/op.report.name
            old.write_text('historique')
            again = self.op('benchmark-sequentiel', ident=op.ident, started=op.started)
            self.assertEqual(again.report, old)
        def test_rebuild_history_no_duplicate(self):
            op = self.op(); op.event('fin', 'success')
            op.history.unlink()
            self.assertEqual(reconcile_user(self.root, self.index), [])
            self.assertEqual(len(op.log.read_text().splitlines()), 1)
            self.assertEqual(read_json(op.history)['status'], 'success')
        def test_paths_and_names(self):
            op = self.op('creation', '../../Clé USB', '../Windows.iso')
            op.event('début')
            self.assertEqual(op.report.parent, self.root / 'Rapports')
            self.assertEqual(op.log.parent, self.root / 'Journaux')
            self.assertIn('Windows.iso', op.report.name)
            self.assertNotIn('/', op.report.name)
            self.assertLess(len(op.report.name.encode()), 255)
        def test_live_and_terminal(self):
            op = self.op()
            op.event('début')
            self.assertIn('En cours', op.report.read_text())
            op.event('phase 2')
            op.event('fini', 'success', {'value': 42})
            self.assertIn('phase 2', op.log.read_text())
            self.assertIn('Réussie', op.report.read_text())
            op.event('échec tardif', 'error')
            self.assertEqual(read_json(op.json)['status'], 'success')
        def test_failed_cancelled(self):
            for status in ('error', 'cancelled'):
                op = self.op(); op.event('début'); op.event('fin', status)
                self.assertEqual(read_json(op.json)['status'], status)
        def test_interruption_recovery(self):
            op = self.op(); op.event('début')
            self.assertEqual(reconcile_user(self.root, self.index, alive=lambda pid: None), [])
            self.assertEqual(read_json(op.json)['status'], 'interrupted')
        def test_f3_checkpoint_reconciles_after_gui_crash(self):
            op=self.op('integrite-f3')
            d=dict(protocol='f3-cold-v1',profile='f3-free-space',status='interrupted',integrity=None,verdict='inconclusive',bytes=512,written_bytes=512,reconnect_manifest=dict(sync_confirmed=True))
            op.event('checkpoint',detail=d)
            self.assertEqual(reconcile_user(self.root,self.index,alive=lambda pid:None),[])
            r=read_json(op.json); self.assertEqual(r['status'],'interrupted'); self.assertEqual(r['detail']['status'],'interrupted'); self.assertTrue(r['detail']['archive_interrupted']); self.assertEqual(r['detail']['written_bytes'],512); self.assertIsNone(r['detail']['integrity'])
        def test_f3_checkpoint_error_aligns_status_without_erasing_manifest(self):
            op=self.op('integrite-f3')
            d=dict(protocol='f3-cold-v1',profile='f3-free-space',status='interrupted',reconnect_manifest=dict(sync_confirmed=True),integrity=True,verdict='no_anomaly_in_tested_space')
            op.event('checkpoint',detail=d); op.event('transport interrompu','error')
            r=read_json(op.json); self.assertEqual(r['detail']['status'],'error'); self.assertTrue(r['detail']['reconnect_manifest']['sync_confirmed']); self.assertIsNone(r['detail']['integrity']); self.assertEqual(r['detail']['verdict'],'inconclusive')
        def test_f3_checkpoint_keeps_negative_and_explicit_final_detail(self):
            d=dict(protocol='f3-cold-v1',profile='f3-free-space',status='interrupted',reconnect_manifest=dict(sync_confirmed=True),integrity=False,lost_bytes=512,verdict='corruption_detected')
            op=self.op('integrite-f3'); op.event('checkpoint',detail=d); op.event('arrêt','interrupted')
            self.assertEqual(read_json(op.json)['detail']['lost_bytes'],512); self.assertFalse(read_json(op.json)['detail']['integrity'])
            op=self.op('integrite-f3'); op.event('checkpoint',detail=d); final=dict(d,status='error',error='pertes'); op.event('pertes','error',final)
            self.assertEqual(read_json(op.json)['detail'],final)
        def test_alive_not_interrupted(self):
            op = self.op(); op.event('début')
            reconcile_user(self.root, self.index)
            self.assertEqual(read_json(op.json)['status'], 'running')
        def test_engine_live_and_dead(self):
            job = Path(self.temp.name) / ('a'*32); job.mkdir()
            s = dict(mode='create', model='Test', iso='ref.iso', started=10, updated=11,
                     status='running', message='Copie', unit='test.service')
            atomic_text(job/'state.json', json.dumps(s)); atomic_text(job/'operations.log', 'Log historique\n')
            a, status = engine_sync(job, root=self.root, index=self.index, unit_state=lambda u:'active')
            self.assertEqual(status, 'running')
            b, status = engine_sync(job, root=self.root, index=self.index, unit_state=lambda u:'failed')
            self.assertEqual(a,b); self.assertEqual(status,'interrupted')
            self.assertIn('Interrompue', b.read_text())
            self.assertTrue(list((self.root/'Journaux').glob('*_service.log')))
            reconcile_user(self.root, self.index, alive=lambda pid: None)
            self.assertIn('Interrompue', b.read_text())
        def test_engine_bilan_readable_and_interruption(self):
            job = Path(self.temp.name) / ('e'*32); job.mkdir()
            state = dict(mode='create', model='USB', iso='ref.iso', started=10, updated=11,
                         status='running', message='Copie', unit='test.service',
                         bilan='BILAN TECHNIQUE — SESSION\nDurée totale observée : 12 s',
                         metrics={'schema':1,'elapsed_seconds':12})
            atomic_text(job/'state.json', json.dumps(state)); atomic_text(job/'operations.log','historique\n')
            path, status = engine_sync(job,root=self.root,index=self.index,unit_state=lambda u:'failed')
            self.assertEqual(status,'interrupted')
            self.assertIn('BILAN TECHNIQUE — SESSION\nDurée totale observée',path.read_text())
            self.assertIn('État réconcilié', path.read_text())
            raw = read_json(path.with_suffix('.json'))
            self.assertEqual(raw['detail']['state']['metrics']['elapsed_seconds'],12)
            self.assertEqual(raw['detail']['source_journal'],'historique\n')

        def test_live_io_sidecar_and_archive(self):
            job = Path(self.temp.name) / ('f'*32); job.mkdir()
            atomic_text(job/'state.json',json.dumps(dict(mode='create',iso='ref.iso',started=10,updated=11,
                status='running',message='Copie',unit='a',bilan='Bilan existant')))
            atomic_text(job/'io-summary.json',json.dumps(dict(schema=1,updated=12,text='Mesure bloc 1')))
            atomic_text(job/'io-samples.jsonl','{"sample":1}\n{"incomplete":')
            path,_ = engine_sync(job,root=self.root,index=self.index)
            io = next((self.root/'Journaux').glob('*_io.jsonl'))
            self.assertEqual(io.read_text(),'{"sample":1}\n')
            self.assertIn('Mesure bloc 1',path.read_text())
            with (job/'io-samples.jsonl').open('a') as f: f.write('2}\n')
            atomic_text(job/'io-summary.json',json.dumps(dict(schema=1,updated=13,text='Mesure bloc 2')))
            engine_sync(job,root=self.root,index=self.index)
            engine_sync(job,root=self.root,index=self.index)
            self.assertEqual(io.read_text(),'{"sample":1}\n{"incomplete":2}\n')
            self.assertIn('Mesure bloc 2',path.read_text())
            self.assertEqual(read_json(path.with_suffix('.json'))['detail']['io_monitor']['updated'],13)

        def test_io_export_partial_crash_repaired(self):
            op=self.op()
            source=Path(self.temp.name)/'source.jsonl'
            atomic_text(source,'one\ntwo\n')
            atomic_text(op.io_log,'one\ntw')
            self.assertEqual(append_io_journal(source,op),8)
            self.assertEqual(op.io_log.read_text(),'one\ntwo\n')

        def test_io_export_modified_archive_not_overwritten(self):
            op=self.op()
            source=Path(self.temp.name)/'source.jsonl'
            atomic_text(source,'one\ntwo\n')
            atomic_text(op.io_log,'bad\n')
            with self.assertRaisesRegex(ValueError,'différent'):
                append_io_journal(source,op)
            self.assertEqual(op.io_log.read_text(),'bad\n')

        def test_verification_sidecar_live_and_archive(self):
            job = Path(self.temp.name) / ('9'*32); job.mkdir()
            atomic_text(job/'state.json',json.dumps(dict(mode='verify',iso='ref.iso',started=10,updated=11,
                status='running',message='Contrôle',unit='a',bilan='Bilan existant')))
            source=job/'verification-issues.jsonl'
            atomic_text(source,'{"issue":1}\n{"issue":')
            path,_=engine_sync(job,root=self.root,index=self.index)
            journal=next((self.root/'Journaux').glob('*_verification.jsonl'))
            self.assertEqual(journal.read_text(),'{"issue":1}\n')
            with source.open('a') as f: f.write('2}\n')
            engine_sync(job,root=self.root,index=self.index)
            engine_sync(job,root=self.root,index=self.index)
            self.assertEqual(journal.read_text(),'{"issue":1}\n{"issue":2}\n')
            self.assertIn('Journal détaillé de vérification',path.read_text())
            detail=read_json(path.with_suffix('.json'))['detail']
            self.assertEqual(detail['verification_journal'],journal.name)
            history=next((self.root/'Historique').glob('*.json'))
            self.assertEqual(self.root/read_json(history)['verification_journal'],journal)

        def test_verification_archive_conflict_not_overwritten(self):
            op=self.op()
            source=Path(self.temp.name)/'source.jsonl'
            atomic_text(source,'one\ntwo\n')
            atomic_text(op.verification_log,'bad\n')
            with self.assertRaisesRegex(ValueError,'différent'):
                append_io_journal(source,op,op.verification_log)
            self.assertEqual(op.verification_log.read_text(),'bad\n')

        def sync_fixture(self,event,sequence=1,**change):
            d=dict(schema=1,event=event,sequence=sequence,method='syncfs',reason='copy_final',phase='copy')
            if event=='end':d.update(result='success')
            d.update(change);return json.dumps(d)+'\n'

        def test_sync_archive_pairs(self):
            p=Path(self.temp.name)/'sync.jsonl';atomic_text(p,self.sync_fixture('start')+self.sync_fixture('end'))
            r=sync_archive_status(p);self.assertTrue(r['complete']);self.assertEqual(r['finished'],1)

        def test_sync_archive_unpaired(self):
            p=Path(self.temp.name)/'sync.jsonl';atomic_text(p,self.sync_fixture('start'))
            r=sync_archive_status(p);self.assertFalse(r['complete']);self.assertEqual(r['unpaired_sequence'],1)

        def test_sync_archive_wrong_pair_and_truncated(self):
            p=Path(self.temp.name)/'sync.jsonl'
            for tail in (self.sync_fixture('end',2),'{"event":',self.sync_fixture('end',reason='other')):
                atomic_text(p,self.sync_fixture('start')+tail)
                self.assertFalse(sync_archive_status(p)['complete'])

        def test_sync_archive_refusal_is_paired_not_success(self):
            p=Path(self.temp.name)/'sync.jsonl';atomic_text(p,self.sync_fixture('start')+self.sync_fixture('end',result='refused'))
            self.assertTrue(sync_archive_status(p)['complete'])

        def test_sync_archive_incremental_and_terminal(self):
            job=Path(self.temp.name)/('7'*32);job.mkdir()
            state=dict(mode='create',iso='ref.iso',started=10,updated=11,status='running',message='Copie',unit='a',bilan='Bilan')
            atomic_text(job/'state.json',json.dumps(state))
            source=job/'sync-events.jsonl';atomic_text(source,self.sync_fixture('start'))
            path,_=engine_sync(job,root=self.root,index=self.index)
            journal=next((self.root/'Journaux').glob('*_sync.jsonl'))
            self.assertEqual(journal.read_text(),source.read_text())
            with source.open('a') as f:f.write(self.sync_fixture('end')+self.sync_fixture('start',2))
            state.update(status='interrupted',updated=12);atomic_text(job/'state.json',json.dumps(state))
            for i in range(2):engine_sync(job,root=self.root,index=self.index)
            self.assertEqual(journal.read_text(),source.read_text())
            detail=read_json(path.with_suffix('.json'))['detail']
            self.assertFalse(detail['sync_journal_status']['complete'])
            self.assertEqual(detail['sync_journal_status']['unpaired_sequence'],2)
            history=next((self.root/'Historique').glob('*.json'))
            self.assertEqual(self.root/read_json(history)['sync_journal'],journal)

        def test_terminal_graph_and_no_duplicate(self):
            job=Path(self.temp.name)/('c'*32);job.mkdir()
            state=dict(mode='verify',iso='ref.iso',started=10,updated=11,status='success',message='OK',unit='a',bilan='Bilan')
            atomic_text(job/'state.json',json.dumps(state))
            atomic_text(job/'io-summary.json',json.dumps(dict(schema=1,updated=12,text='Bloc',finished=True)))
            source=job/'io-samples.jsonl'
            atomic_text(source,''.join(json.dumps(dict(type='sample',elapsed=t,status='ok',phase='verify',paused=False,interval_phase='verify',values=dict(read_Bps=1024,write_Bps=0)))+'\n' for t in (0,1,2)))
            for i in range(2): path,status=engine_sync(job,root=self.root,index=self.index)
            self.assertEqual(status,'success');detail=read_json(path.with_suffix('.json'))['detail']
            self.assertEqual(detail['graph_archive']['samples'],3);self.assertFalse(detail['graph_archive']['partial'])
            graphs=list((self.root/'Graphiques').glob('*.png'));self.assertEqual(len(graphs),1)
            self.assertEqual(graphs[0].read_bytes()[:8],b'\x89PNG\r\n\x1a\n');self.assertIn(graphs[0].name,path.read_text())
            self.assertEqual(len(next((self.root/'Journaux').glob('*.log')).read_text().splitlines()),1)
        def test_graph_error_does_not_change_operation(self):
            job=Path(self.temp.name)/('c'*32);job.mkdir()
            atomic_text(job/'state.json',json.dumps(dict(mode='verify',iso='ref.iso',started=10,updated=11,status='success',message='OK',unit='a')))
            atomic_text(job/'io-samples.jsonl','bad journal\n')
            path,status=engine_sync(job,root=self.root,index=self.index)
            self.assertEqual(status,'success');detail=read_json(path.with_suffix('.json'))['detail']
            self.assertIn('graph_archive_error',detail);self.assertIn('io_journal',detail)
        def test_no_duplicates_engine(self):
            job = Path(self.temp.name) / ('b'*32); job.mkdir()
            atomic_text(job/'state.json', json.dumps(dict(mode='verify', iso='a.iso', started=10,
                updated=11, status='success', message='OK', unit='a')))
            for i in range(2): engine_sync(job, root=self.root, index=self.index)
            log = next((self.root/'Journaux').glob('*.log'))
            self.assertEqual(len(log.read_text().splitlines()),1)
        def test_sanitized_multibyte(self):
            self.assertLessEqual(len(safe('é'*100,48).encode()),48)
            self.assertEqual(safe('.../../'), 'inconnu')
        def test_no_overwrite_same_second(self):
            a=self.op(started=1); b=self.op(started=1)
            a.event('a'); b.event('b'); self.assertNotEqual(a.report,b.report)
        def test_stale_engine_update_not_overwriting_final(self):
            op=self.op()
            op.event('fini', 'success', engine=True, key='2', source_updated=2)
            op.event('ancien', 'running', engine=True, key='1', source_updated=1)
            self.assertEqual(read_json(op.json)['status'], 'success')
        def test_watcher_exports_terminal_state(self):
            store=Path(self.temp.name)/'store'
            job=store/str(os.getuid())/('d'*32); job.mkdir(parents=True)
            atomic_text(job/'state.json', json.dumps(dict(mode='create', model='USB', iso='ref.iso', started=10,
                updated=11, status='success', message='OK', unit='a')))
            with patch.object(sys.modules[__name__], 'STORE', store),                     patch.object(sys.modules[__name__], 'documents_root', return_value=self.root),                     patch.object(sys.modules[__name__], 'state_root', return_value=self.index),                     patch.object(time, 'sleep'):
                self.assertEqual(watch_job(job), 0)
            self.assertEqual(read_json(next((self.root/'Rapports').glob('*.json')))['status'],'success')
        def test_watcher_refuses_other_user(self):
            with self.assertRaisesRegex(ValueError, 'hors du dossier'):
                watch_job(Path('/tmp')/('a'*32))
        def test_root_refusal(self):
            with patch.object(sys.modules[__name__], 'require_user', side_effect=RuntimeError('root')):
                with self.assertRaises(RuntimeError): self.op()
        def test_reconciliation_engine_terminal(self):
            job = Path(self.temp.name)/'store'/'1000'/('c'*32); job.mkdir(parents=True)
            atomic_text(job/'state.json', json.dumps(dict(mode='resume', iso='a.iso', started=10,
                updated=11, status='error', message='Erreur', unit='a')))
            self.assertEqual(reconcile_engine(1000, lambda u:'failed', self.root, self.index, job.parent.parent), [])
            self.assertEqual(read_json(next((self.root/'Rapports').glob('*.json')))['status'],'error')
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        sys.exit(self_test())
    if sys.argv[1:] == ['--check-storage']:
        try:
            require_storage()
        except (OSError,ValueError,RuntimeError) as exc:
            print(str(exc),file=sys.stderr);sys.exit(1)
        print('Stockage local des rapports confirmé.');sys.exit(0)
    if len(sys.argv) == 3 and sys.argv[1] == '--watch-job':
        sys.exit(watch_job(Path(sys.argv[2])))
    sys.exit('Arguments invalides.')

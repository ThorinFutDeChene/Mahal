"""Mahal targeted file diagnostic (GPL-3.0-only).

Read-only file tests, distinct from full verification and repair. The engine
owns device admission, protected records, mounting and cleanup. No shell is
used here and no target file is created, replaced or deleted.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

MAX_FAT_FILE = 2**32 - 1
MAX_JOURNAL = 128 * 1024 * 1024
MAX_CANDIDATES = 100000
CHUNK = 4 * 1024 * 1024
HASH = re.compile(r'[0-9a-f]{64}\Z')
FILE_KINDS = {'missing', 'divergent', 'unreadable', 'unstable', 'unconfirmed', 'conflict'}


def relative(value):
    if not isinstance(value, str) or not value or len(value.encode('utf-8')) > 4096:
        raise ValueError('Chemin relatif invalide.')
    p = Path(value)
    if (p.is_absolute() or p == Path('.') or '..' in p.parts or p.as_posix() != value
            or any(ord(c) < 32 or c == '\\' for c in value)):
        raise ValueError('Chemin relatif invalide.')
    return p


def valid_hash(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def check_size(value):
    if type(value) is not int or not 0 <= value <= MAX_FAT_FILE:
        raise ValueError('Taille de fichier FAT32 invalide.')
    return value


def check_job(job, owner=0):
    st = job.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
        raise ValueError('Dossier historique non protégé.')


def protected_open(path, owner=0):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError('Journal historique non protégé.')
        if st.st_size > MAX_JOURNAL:
            raise ValueError('Journal trop volumineux pour ce diagnostic.')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def protected_json(path, owner=0):
    with protected_open(path, owner) as f:
        return json.load(f)


def candidates(job, state, *, owner=0):
    """Use complete protected observations; never trust a duplicated first read.

    DEV4 stored a preview; DEV5+ also journals every final-verification defect.
    An incomplete trailing record (e.g. power loss) disqualifies cached hashes.
    Contradictory source observations force recomputation from the original ISO.
    """
    check_job(job, owner)
    rows = {}
    incomplete = False
    journal_events = 0

    def row(path, size):
        rel = relative(path).as_posix()
        size = check_size(size)
        if rel not in rows:
            if len(rows) >= MAX_CANDIDATES:
                raise ValueError('Nombre de fichiers à diagnostiquer trop élevé.')
            rows[rel] = dict(path=rel, expected_bytes=size, source_hashes=set(),
                             paired=False, source_conflict=False, observations=set())
        r = rows[rel]
        if r['expected_bytes'] != size:
            raise ValueError('Tailles attendues contradictoires dans le journal.')
        return r

    def incident(item):
        if not isinstance(item, dict):
            raise ValueError('Diagnostic historique invalide.')
        if item.get('phase') not in ('verify', 'resume_check'):
            return
        r = row(item['path'], item['expected_bytes'])
        kind = str(item.get('classification') or 'inconnue')
        r['observations'].add(kind)
        if kind == 'unstable_source':
            r['source_conflict'] = True
        readings = {}
        for a in item.get('attempts') or []:
            h = a.get('source_sha256')
            if a.get('error_side') != 'source' and a.get('source_bytes_read') == r['expected_bytes'] and valid_hash(h):
                n = a.get('number')
                if type(n) is int and n in (1, 2):
                    if n in readings and readings[n] != h:
                        r['source_conflict'] = True
                    readings[n] = h
                    r['source_hashes'].add(h)
        if set(readings) == {1, 2} and readings[1] == readings[2]:
            r['paired'] = True

    for item in state.get('hash_incidents') or []:
        incident(item)
    try:
        with protected_open(job / 'verification-issues.jsonl', owner) as f:
            while line := f.readline(65537):
                if len(line) > 65536:
                    raise ValueError('Ligne du journal de vérification trop longue.')
                if not line.endswith(b'\n'):
                    incomplete = True
                    break
                event = json.loads(line)
                if event.get('schema') != 1:
                    raise ValueError('Version du journal de vérification inconnue.')
                kind = event.get('kind')
                if kind == 'hash_diagnostic' or kind in FILE_KINDS or kind in ('missing_dir', 'extra', 'tree_conflict', 'tree_error'):
                    journal_events += 1
                if kind == 'hash_diagnostic':
                    incident(event['diagnostic'])
                elif kind in FILE_KINDS:
                    row(event['path'], event['expected_bytes'])['observations'].add(kind)
    except FileNotFoundError:
        if (state.get('verification_audit') or {}).get('issue_records'):
            incomplete = True
    recorded = (state.get('verification_audit') or {}).get('issue_records', 0)
    if type(recorded) is not int or recorded < 0 or recorded > journal_events:
        incomplete = True
    result = []
    for r in rows.values():
        hashes = r.pop('source_hashes')
        paired, conflict = r.pop('paired'), r.pop('source_conflict')
        reliable = not incomplete and paired and not conflict and len(hashes) == 1
        r['expected_sha256'] = next(iter(hashes)) if reliable else None
        r['reference_method'] = 'two_archived_source_reads' if reliable else 'original_iso_required'
        r['observations'] = sorted(r['observations'])
        r['journal_incomplete'] = incomplete
        result.append(r)
    return sorted(result, key=lambda x: x['path'].casefold())


def reference(job, state, cp, candidate):
    """A portable description, never an authorization or executable command."""
    if not re.fullmatch(r'[0-9a-f]{32}', job.name) or not valid_hash(cp.get('iso_sha256')):
        raise ValueError('Origine de la référence non validée.')
    disk, target = cp['disk'], cp['target']
    support = ((state.get('metrics') or {}).get('metadata') or {}).get('support') or {}
    return dict(schema=1, source_job=job.name, path=relative(candidate['path']).as_posix(),
                expected_bytes=check_size(candidate['expected_bytes']),
                expected_sha256=candidate.get('expected_sha256'), reference_method=candidate['reference_method'],
                observations=candidate['observations'], journal_incomplete=candidate['journal_incomplete'],
                iso_sha256=cp['iso_sha256'], iso_name=Path(cp['iso']).name,
                support=dict(model=disk.get('model'), serial=disk.get('serial'), capacity_bytes=disk['size'],
                             usb_serial=support.get('usb_serial'), vid=support.get('usb_vendor_id'),
                             pid=support.get('usb_product_id')),
                volume=dict(uuid=target['uuid'], partuuid=target['partuuid'], label=target.get('label')))


def validate_reference(ref):
    if (not isinstance(ref, dict) or ref.get('schema') != 1 or
            not isinstance(ref.get('source_job'), str) or not re.fullmatch(r'[0-9a-f]{32}', ref['source_job']) or
            not valid_hash(ref.get('iso_sha256'))):
        raise ValueError('Référence de diagnostic invalide.')
    relative(ref['path']); check_size(ref['expected_bytes'])
    if ref.get('expected_sha256') is not None and not valid_hash(ref['expected_sha256']):
        raise ValueError('SHA-256 de référence invalide.')
    for key in ('uuid', 'partuuid'):
        if not isinstance(ref['volume'].get(key), str) or not ref['volume'][key]:
            raise ValueError('Identité du volume absente.')
    if type(ref['support'].get('capacity_bytes')) is not int or ref['support']['capacity_bytes'] <= 0:
        raise ValueError('Capacité annoncée invalide.')
    return ref


def reference_text(ref):
    validate_reference(ref)
    return ('MAHAL — RÉFÉRENCE DE DIAGNOSTIC (données, pas une commande)\n\n' +
            json.dumps(ref, ensure_ascii=False, indent=2) +
            '\n\nSur un autre poste Linux :\n'
            '1. Identifier physiquement le support avec lsblk (modèle, série, capacité, UUID et PARTUUID), '\
            'comparer les identifiants ; refuser toute ambiguïté. Ne pas utiliser un ancien nom /dev/sdX.\n'
            '2. Démonter normalement les volumes de cette clé. Vérifier l’absence de montage et de SWAP. '\
            'Contrôle FAT32 sans réparation (fsck.fat -n) si nécessaire ; arrêter si le résultat n’est pas concluant ou signale une anomalie.\n'
            '3. Sur la partition démontée et réidentifiée, purger uniquement ses buffers bloc '\
            '(blockdev --flushbufs), monter avec les options ro,nosuid,nodev,noexec. Confirmer le montage RO.\n'
            '4. Lire le fichier relatif indiqué, vérifier sa taille en octets et calculer SHA-256 '\
            '(stat, sha256sum -- sur le chemin exact). Noter empreinte, durée, hôte, port et liaison.\n'
            '5. Démonter, réidentifier, purger les buffers ciblés, remonter RO et répéter la lecture. '\
            'Comparer entre lectures et à expected_sha256 ; si absent, recalculer la référence depuis l’ISO originale.\n'
            'Arrêter si erreur E/S, identité incertaine ou lectures instables. Éjecter correctement avant retrait. '\
            'Aucune écriture ni réparation. Le cache interne du support n’est pas garanti invalidé. '\
            'Un fichier conforme ne qualifie ni la clé entière ni son démarrage.\n')


class SampleError(RuntimeError):
    def __init__(self, sample, cause):
        super().__init__(str(cause))
        self.sample = sample


def sample_file(root, rel, check, tick=lambda n: None):
    """Descriptor-relative traversal; no symlinks, no device crossings, no writes.

    Hash the actual size even if it differs from the original expected size.
    Only missing components are classified as absent; other failures propagate.
    """
    rel = relative(rel)
    started = time.monotonic()
    sample = dict(timestamp=time.time(), bytes_read=0, actual_bytes=None, sha256=None, status='reading')
    fds = []
    try:
        check()
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        fds.append(root_fd)
        device = os.fstat(root_fd).st_dev
        parent = root_fd
        for name in rel.parts[:-1]:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            fds.append(fd)
            if os.fstat(fd).st_dev != device:
                raise OSError('Franchissement de montage refusé.')
            parent = fd
        fd = os.open(rel.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        fds.append(fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_dev != device:
            raise OSError('Fichier spécial, lien ou montage inattendu.')
        sample['actual_bytes'] = check_size(st.st_size)
        digest = hashlib.sha256()
        while data := os.read(fd, CHUNK):
            sample['bytes_read'] += len(data)
            if sample['bytes_read'] > st.st_size:
                raise OSError('Taille modifiée pendant la lecture.')
            digest.update(data)
            tick(len(data))
            check()
        end = os.fstat(fd)
        if (sample['bytes_read'] != st.st_size or (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) !=
                (end.st_dev, end.st_ino, end.st_size, end.st_mtime_ns)):
            raise OSError('Fichier modifié ou lecture incomplète.')
        if hasattr(os, 'posix_fadvise'):
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
        check()
        sample.update(sha256=digest.hexdigest(), status='read')
    except FileNotFoundError as exc:
        # ENOENT on the root or after a successful open is not evidence that
        # the file itself is missing. Confirm the mount before classifying it.
        if not fds or sample['actual_bytes'] is not None:
            sample.update(status='read_error', error=str(exc), errno=exc.errno)
            raise SampleError(sample, exc) from exc
        check()
        sample['status'] = 'missing'
    except (OSError, ValueError) as exc:
        sample.update(status='read_error', error=str(exc), errno=getattr(exc, 'errno', None))
        raise SampleError(sample, exc) from exc
    except BaseException as exc:
        sample.update(status='interrupted', error=str(exc))
        exc.file_diagnostic_sample = sample
        raise
    finally:
        sample['seconds'] = max(0.0, time.monotonic() - started)
        for fd in reversed(fds):
            os.close(fd)
    return sample


def classify(ref, samples):
    validate_reference(ref)
    if len(samples) != 2 or not valid_hash(ref.get('expected_sha256')):
        return 'inconclusive'
    if any(s['status'] not in ('read', 'missing') for s in samples):
        return 'inconclusive'
    if all(s['status'] == 'missing' for s in samples):
        return 'missing'
    signatures = [(s['status'], s.get('actual_bytes'), s.get('sha256')) for s in samples]
    expected = ('read', ref['expected_bytes'], ref['expected_sha256'])
    if signatures[0] != signatures[1]:
        return 'transient_match' if expected in signatures else 'unstable_target'
    return 'conforming' if signatures[0] == expected else 'stable_mismatch'


def read_twice(root, ref, check, reopen, tick, save):
    """Persist each observation before any next pass; stop on first E/S error."""
    validate_reference(ref)
    if not valid_hash(ref.get('expected_sha256')):
        raise ValueError('Référence SHA-256 non établie.')
    samples = []
    for number in (1, 2):
        if number == 2:
            reopen()
        check()
        try:
            observation = sample_file(root, ref['path'], check, lambda n: tick(number, n))
        except SampleError as exc:
            observation = dict(exc.sample, number=number)
            samples.append(observation)
            save(list(samples))
            raise
        except BaseException as exc:
            if hasattr(exc, 'file_diagnostic_sample'):
                samples.append(dict(exc.file_diagnostic_sample, number=number))
                save(list(samples))
            raise
        observation['number'] = number
        samples.append(observation)
        save(list(samples))
    return classify(ref, samples), samples


LABELS = {'conforming': 'Deux lectures conformes à la référence',
          'stable_mismatch': 'Divergence stable lors des deux lectures',
          'missing': 'Fichier absent lors des deux lectures',
          'unstable_target': 'Lectures incohérentes : support non fiable pour un déploiement',
          'transient_match': 'Anomalie transitoire : une seule lecture conforme',
          'inconclusive': 'Diagnostic non concluant', 'read_error': 'Erreur de lecture',
          'interrupted': 'Diagnostic interrompu', 'unavailable': 'Diagnostic impossible'}


def summary(result):
    ref = result.get('reference') or {}
    lines = ['DIAGNOSTIC CIBLÉ — LECTURE SEULE', 'Tâche d’origine : ' + str(ref.get('source_job')),
             'Fichier : ' + str(ref.get('path')), 'Taille attendue : ' + str(ref.get('expected_bytes')) + ' octets',
             'SHA-256 attendu : ' + str(ref.get('expected_sha256') or 'non établi'),
             'Provenance : ' + str(ref.get('reference_method')), 'Résultat : ' + LABELS.get(result.get('verdict'), str(result.get('status')))]
    for row in result.get('samples') or []:
        lines += [f"Lecture {row.get('number')} : {row.get('status')} ; {row.get('bytes_read')} octets lus ; {row.get('seconds',0):.2f} s",
                  '  SHA-256 : ' + str(row.get('sha256') or 'non disponible')]
        if row.get('error'):
            lines += ['  Erreur : ' + row['error']]
    if result.get('error'):
        lines += ['Erreur : ' + str(result['error'])]
    if result.get('finalization_error'):
        lines += ['Finalisation : ' + str(result['finalization_error'])]
    lines += ['Périmètre : un fichier seulement. Aucune réhabilitation automatique, aucun verdict d’intégrité globale.',
              'Démontage normal, purge ciblée des buffers bloc et remontage RO entre lectures ; cache interne non garanti.']
    return '\n'.join(lines)


def archived_refs(engine, job, *, owner=0):
    """An archive may be consulted without the device or the source ISO."""
    check_job(job, owner)
    state = protected_json(job / 'state.json', owner)
    if engine.unit_state(state['unit']) not in engine.INACTIVE_UNITS:
        raise RuntimeError('Le service de cette tâche est encore actif ou indéterminé.')
    if state.get('file_diagnostic'):
        ref = state['file_diagnostic'].get('reference')
        return [validate_reference(ref)] if ref else []
    cp = protected_json(job / 'recovery.json', owner)
    if not engine.recovery_mode(cp) or state.get('status') == 'success':
        return []
    return [reference(job, state, cp, c) for c in candidates(job, state, owner=owner)]


def match_support(engine, disk, ref):
    current = engine.support_metadata(disk)
    original = ref['support']
    for key, actual in (('model', disk.get('model')), ('serial', disk.get('serial')),
                        ('capacity_bytes', disk.get('size')), ('usb_serial', current.get('usb_serial')),
                        ('vid', current.get('usb_vendor_id')), ('pid', current.get('usb_product_id'))):
        wanted = original.get(key)
        if wanted is not None and wanted != '' and wanted != actual:
            raise RuntimeError('Identité du support différente ou non vérifiable : ' + key)
    return current


def validate_selection(engine, config):
    ref = validate_reference(config['file_diagnostic'])
    expected = config['disk']
    if config['mode'] != 'verify' or config.get('repair_plan') is not None or not expected.get('diskseq'):
        raise RuntimeError('Configuration du diagnostic non autorisée.')
    user = engine.pwd.getpwuid(config['uid']).pw_name
    disk = engine.current_disk(expected, user)
    p = engine.partition(disk)
    if (engine.volume_identity(p) != config['selected_volume'] or p.get('fstype') != 'vfat' or
            str(p.get('uuid') or '').upper() != ref['volume']['uuid'].upper() or
            str(p.get('partuuid') or '').lower() != ref['volume']['partuuid'].lower()):
        raise RuntimeError('Identité de partition FAT32 différente.')
    match_support(engine, disk, ref)
    engine.no_active_swap(disk)
    if not ref.get('expected_sha256'):
        iso = Path(config['iso'])
        engine.source_not_on_target(iso, disk)
        if engine.source_identity(iso) != config['iso_identity']:
            raise RuntimeError('ISO de référence modifiée.')
    return disk, p, user


def linked_alert(engine, uid, ident):
    """Diagnostics are not recovery successors, but their warnings must carry
    to the associated chain. The global support history is a later lot.
    """
    states, _ = engine.attempt_inventory(engine.user_jobs(uid, recent=None))
    related = {ident}
    # Walk only explicit root-written previous_job edges, never model names.
    parents = {k: v.get('previous_job') for k, v in states.items()}
    children = {}
    for child, parent in parents.items():
        if isinstance(parent, str):
            children.setdefault(parent, []).append(child)
    todo = [ident]
    while todo:
        k = todo.pop()
        parent = parents.get(k)
        neighbors = children.get(k, []) + ([parent] if isinstance(parent, str) else [])
        for neighbor in neighbors:
            if neighbor not in related:
                related.add(neighbor)
                todo.append(neighbor)
    alerts = []
    for state in states.values():
        if state.get('file_diagnostic') and state.get('diagnostic_of') in related:
            alert = engine.unresolved_read_alert(state)
            if alert:
                alerts.append(alert)
    return next((a for a in alerts if a.get('classification') in ('unstable_target', 'transient_match')),
                alerts[0] if alerts else None)


def build_config(engine, uid, gid, job, path):
    """Only a protected archive may select a device and authorize a file read."""
    relative(path)
    check_job(job)
    state = protected_json(job / 'state.json')
    old = protected_json(job / 'config.json')
    if old.get('uid') != uid or engine.unit_state(old['unit']) not in engine.INACTIVE_UNITS:
        raise RuntimeError('Tâche non accessible ou encore active.')
    refs = [r for r in archived_refs(engine, job) if r['path'] == path]
    if len(refs) != 1:
        raise RuntimeError('Fichier absent ou ambigu dans les anomalies archivées.')
    ref = validate_reference(refs[0])
    # A previous standalone diagnostic may have established a new reference.
    # Its origin must still exist in the protected store; never trust an export.
    origin = engine.job_by_id(uid, ref['source_job'])
    check_job(origin)
    origin_config = protected_json(origin / 'config.json')
    origin_state = protected_json(origin / 'state.json')
    cp = protected_json(origin / 'recovery.json')
    if (origin_config.get('uid') != uid or engine.unit_state(origin_config['unit']) not in engine.INACTIVE_UNITS
            or not engine.recovery_mode(cp) or cp['iso_sha256'] != ref['iso_sha256']):
        raise RuntimeError('Tâche d’origine non validée.')
    # Refuse residual engine mounts rather than cleaning or changing another job.
    for j in {job, origin}:
        if any(engine.mount_entries(j / name) for name in ('iso', 'usb')):
            raise RuntimeError('Montages résiduels d’une ancienne tâche ; utilisez Nettoyer cette tâche avant le diagnostic.')
    disk, part = engine.locate_recovery_disk(cp)
    user = engine.pwd.getpwuid(uid).pw_name
    engine.check_disk(disk, user)
    engine.no_active_swap(disk)
    match_support(engine, disk, ref)
    iso, iso_identity = cp['iso'], cp['iso_identity']
    if not ref.get('expected_sha256'):
        source = Path(iso).resolve(strict=True)
        if source.suffix.lower() != '.iso' or source.stat().st_size != iso_identity[2]:
            raise RuntimeError('ISO d’origine nécessaire pour établir le SHA-256 attendu.')
        engine.source_not_on_target(source, disk)
        iso, iso_identity = str(source), engine.source_identity(source)
    config = dict(uid=uid, gid=gid, mode='verify', iso=iso, iso_identity=iso_identity,
                  disk=engine.identity(disk), selected_major=part['maj:min'], selected_uuid=part['uuid'],
                  selected_partuuid=part['partuuid'], selected_volume=engine.volume_identity(part),
                  allow_unmounted=True, expected_sha256=cp['iso_sha256'], file_diagnostic=ref,
                  diagnostic_of=origin.name)
    alert = linked_alert(engine, uid, origin.name) or engine.unresolved_read_alert(origin_state) or engine.unresolved_read_alert(state)
    if alert:
        config['prior_read_alert'] = alert
    return config


def calculate_reference(engine, job, config, ref, report, guard, disk):
    """Fallback only: authenticate original ISO, read the reference file twice."""
    iso = Path(config['iso'])
    engine.source_not_on_target(iso, disk)
    if engine.source_identity(iso) != config['iso_identity']:
        raise RuntimeError('ISO de référence modifiée.')
    report.metrics.switch('iso_hash')
    report.emit(1, 0, 'Référence SHA-256 absente : contrôle de l’ISO d’origine.', force=True)
    if engine.digest_file(iso, config['iso_identity'][2], guard).hex() != ref['iso_sha256']:
        raise RuntimeError('Empreinte de l’ISO différente de l’original ; référence refusée.')
    if engine.source_identity(iso) != config['iso_identity']:
        raise RuntimeError('ISO modifiée pendant le calcul.')
    src = job / 'iso'
    src.mkdir(mode=0o700)
    # No other Mahal task admitted; use the existing loop ownership journal.
    resources = engine.record_loop_before(job, config['iso_identity'])
    engine.cmd('mount', '-o', 'loop,ro,nosuid,nodev,noexec', iso, src)
    engine.record_loop_after(job, resources)
    def source_check():
        if (not os.path.ismount(src) or not os.statvfs(src).f_flag & os.ST_RDONLY or
                len(engine.mount_entries(src)) != 1):
            raise RuntimeError('Montage ISO RO non confirmé.')
        guard.check()
    hashes = []
    for number in (1, 2):
        report.emit(1, 20 * number, f'Référence ISO : lecture {number}/2 du fichier.', force=True)
        row = sample_file(src, ref['path'], source_check)
        if row['status'] != 'read' or row['actual_bytes'] != ref['expected_bytes']:
            raise RuntimeError('Fichier de référence absent ou taille incohérente dans l’ISO.')
        hashes.append(row['sha256'])
    if hashes[0] != hashes[1] or engine.source_identity(iso) != config['iso_identity']:
        report.state['read_alert'] = dict(classification='unstable_source', path=ref['path'], error_side='source',
                                          message='Source instable ; référence non établie.', timestamp=time.time())
        raise RuntimeError('Source instable ; référence non établie.')
    engine.cmd('umount', '--', src)
    ref = dict(ref, expected_sha256=hashes[0], reference_method='authenticated_iso_two_file_reads')
    report.state['file_diagnostic']['reference'] = ref
    report.emit(1, 50, 'Référence SHA-256 établie depuis l’ISO authentifiée par son empreinte archivée.', force=True)
    return ref


def perform(engine, job, config, report, guard):
    """All device transitions reuse the privileged engine's checked boundaries."""
    ref = dict(validate_reference(config['file_diagnostic']))
    result = report.state['file_diagnostic']
    result.update(status='running', verdict='inconclusive', samples=[], started_at=time.time())
    report.state['write_inhibited'] = True
    report.state['integrity'] = 'contrôle ciblé en cours — intégrité globale non évaluée'
    try:
        guard.check(force=True)
        disk, p, user = validate_selection(engine, config)
        expected = config['disk']
        selected = engine.volume_identity(p)
        report.metrics.metadata['support'] = match_support(engine, disk, ref)
        report.metrics.metadata.update(filesystem='FAT32', diagnostic_scope='one_file',
                                       diagnostic_expected_bytes=ref['expected_bytes'])
        if not ref.get('expected_sha256'):
            result['phase'] = 'reference'
            ref = calculate_reference(engine, job, config, ref, report, guard, disk)
            disk, p, user = validate_selection(engine, config)
        result['phase'] = 'target'
        dst = job / 'usb'
        dst.mkdir(mode=0o700)
        # A normal unmount can flush pre-existing writes by the desktop.
        # The diagnostic itself never mounts RW or writes USB data.
        report.emit(1, 60, 'Démontage normal des volumes de session avant diagnostic RO.', force=True)
        engine.unmount_user_volumes(disk)
        part = p['path']
        numbers = {n['maj:min'] for n in engine.walk(disk)}
        seq = Path('/sys/class/block') / disk['kname'] / 'diskseq'
        def boundary():
            fresh = engine.destructive_boundary(expected, user, selected)
            fp = engine.partition(fresh, part)
            if engine.volume_identity(fp) != selected:
                raise RuntimeError('Partition modifiée avant montage RO.')
            match_support(engine, fresh, ref)
            return fp
        boundary()
        engine.fat_preflight(job, expected, user, selected, report, guard, config['gid'])
        def mount_check():
            st = os.stat(part)
            if (not stat.S_ISBLK(st.st_mode) or f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}' != selected['maj:min'] or
                    seq.read_text().strip() != expected['diskseq'] or not os.path.ismount(dst) or
                    dst.stat().st_dev != st.st_rdev or not os.statvfs(dst).f_flag & os.ST_RDONLY):
                raise RuntimeError('Identité ou montage RO de la clé non confirmé.')
            entries = engine.mount_entries(dst)
            if entries != [{'path': str(dst), 'device': selected['maj:min']}]:
                raise RuntimeError('Montage USB superposé ou inattendu.')
            # Detect any additional visible mounts on this device or siblings.
            lines = Path('/proc/self/mountinfo').read_text(errors='surrogateescape').splitlines()
            if sum(len(line.split()) >= 3 and line.split()[2] in numbers for line in lines) != 1:
                raise RuntimeError('Montage USB concurrent détecté.')
        def mount_ro():
            guard.cancel(force_power=True)
            boundary()
            engine.cmd('blockdev', '--flushbufs', part)
            boundary()
            guard.cancel(force_power=True)
            engine.cmd('mount', '-o', 'ro,nosuid,nodev,noexec,umask=077', part, dst)
            mount_check()
            guard.mount_check = mount_check
        def reopen():
            guard.cancel(force_power=True)
            mount_check()
            guard.mount_check = None
            engine.cmd('umount', '--', dst)
            mount_ro()
        mount_ro()
        report.metrics.switch('verify')
        report.emit(2, 100, 'Diagnostic ciblé : aucune copie, montage RO validé.', force=True)
        report.emit(3, 0, 'Deux lectures indépendantes du fichier ; aucun écrit sur la clé.', force=True)
        read_bytes = 0
        def check():
            guard.check(force=False)
        def tick(number, n):
            nonlocal read_bytes
            read_bytes += n
            report.metrics.counts['target_read_bytes'] += n
            report.emit(3, min(98, 100 * read_bytes / max(1, 2 * ref['expected_bytes'])),
                        f'Diagnostic ciblé : lecture {number}/2 ; {read_bytes} octets lus.')
        def save(samples):
            result['samples'] = samples
            report.emit(3, 49 if len(samples) == 1 else 98,
                        f'Lecture {len(samples)}/2 enregistrée dans le rapport.', force=True)
            if samples[-1]['status'] in ('read', 'missing'):
                mount_check()
        verdict, _ = read_twice(dst, ref, check, reopen, tick, save)
        result.update(status='completed', verdict=verdict, finished_at=time.time())
        if verdict in ('unstable_target', 'transient_match'):
            report.state['read_alert'] = dict(classification=verdict, path=ref['path'],
                                              message=LABELS[verdict], timestamp=time.time())
        report.state['integrity'] = ('contrôle ciblé conforme — intégrité globale non évaluée' if verdict == 'conforming' else
                                     'anomalie du fichier — intégrité globale non évaluée')
        report.emit(3, 98, LABELS[verdict] + ' ; aucune qualification globale.', force=True)
        guard.cancel(force_power=True)
        mount_check()
        guard.mount_check = None
        engine.cmd('umount', '--', dst)
        boundary()
        report.state['unmounted'] = True
        if verdict != 'conforming':
            raise RuntimeError(LABELS[verdict] + ' ; aucune écriture autorisée.')
    except BaseException as exc:
        if result['status'] != 'completed':
            kind = ('interrupted' if isinstance(exc, (engine.Cancelled, engine.BatteryStop)) else
                    'read_error' if isinstance(exc, SampleError) else 'unavailable')
            result.update(status=kind, verdict=kind, error=str(exc), finished_at=time.time())
            if kind == 'read_error':
                report.state['read_alert'] = dict(classification='read_error', path=ref['path'], error_side='source' if result.get('phase') == 'reference' else 'target',
                                                  message=str(exc), timestamp=time.time())
            report.state['integrity'] = 'diagnostic ciblé incomplet — intégrité globale non évaluée'
        else:
            result['finalization_error'] = str(exc)
        report.emit(report.state.get('phase', 1), report.state.get('percent', 0),
                    'Diagnostic arrêté : ' + str(exc), force=True)
        raise


def self_test():
    import tempfile
    import unittest
    from unittest.mock import Mock, patch

    class Tests(unittest.TestCase):
        def setUp(self):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            self.root = Path(tmp.name)
            self.job = self.root / ('a' * 32)
            self.job.mkdir(mode=0o700)
            self.dst = self.root / 'usb'
            self.dst.mkdir()
            self.file = self.dst / 'f.bin'
            self.file.write_bytes(b'abc')
            self.good = hashlib.sha256(b'abc').hexdigest()
            self.bad = hashlib.sha256(b'xyz').hexdigest()
            self.ref = dict(schema=1, source_job=self.job.name, path='f.bin', expected_bytes=3,
                            expected_sha256=self.good, reference_method='test', iso_sha256='a'*64,
                            support={'capacity_bytes': 12345}, volume={'uuid': 'a', 'partuuid': 'b'})
            self.saved = []
            self.reopen = Mock()
        def incident(self, kind='stable_mismatch', hashes=None):
            return dict(path='f.bin', expected_bytes=3, phase='verify', classification=kind,
                        attempts=[dict(number=i+1,source_sha256=h,source_bytes_read=3,
                                       target_sha256=self.bad,target_bytes_read=3) for i,h in enumerate(hashes or [self.good,self.good])])
        def journal(self, rows):
            (self.job/'verification-issues.jsonl').write_text(''.join(json.dumps(dict(schema=1,**row))+'\n' for row in rows))
        def candidates(self, state=None):
            return candidates(self.job,state or {},owner=os.getuid())
        def run_read(self, reopen=None):
            return read_twice(self.dst,self.ref,lambda:None,reopen or self.reopen,lambda *a:None,self.saved.append)
        def test_archived_pair_no_iso(self):
            self.journal([dict(kind='hash_diagnostic',diagnostic=self.incident())])
            r=self.candidates()[0]
            self.assertEqual(r['expected_sha256'],self.good)
            self.assertEqual(r['reference_method'],'two_archived_source_reads')
        def test_duplicate_pending_is_not_two_reads(self):
            a=self.incident('pending',[self.good])
            self.journal([dict(kind='hash_diagnostic',diagnostic=a)])
            self.assertIsNone(self.candidates({'hash_incidents':[a]})[0]['expected_sha256'])
        def test_unstable_source_forces_iso(self):
            self.journal([dict(kind='hash_diagnostic',diagnostic=self.incident('unstable_source',[self.good,self.bad]))])
            self.assertIsNone(self.candidates()[0]['expected_sha256'])
        def test_contradictory_later_source_forces_iso(self):
            self.journal([dict(kind='hash_diagnostic',diagnostic=self.incident()),
                          dict(kind='hash_diagnostic',diagnostic=self.incident(hashes=[self.bad,self.bad]))])
            self.assertIsNone(self.candidates()[0]['expected_sha256'])
        def test_incomplete_journal_forces_iso(self):
            self.journal([dict(kind='hash_diagnostic',diagnostic=self.incident())])
            with (self.job/'verification-issues.jsonl').open('a') as f: f.write('{unfinished')
            r=self.candidates()[0]
            self.assertTrue(r['journal_incomplete']); self.assertIsNone(r['expected_sha256'])
        def test_missing_journal_count_forces_iso(self):
            a=self.incident()
            self.assertIsNone(self.candidates(dict(hash_incidents=[a],verification_audit={'issue_records':1}))[0]['expected_sha256'])
        def test_missing_reference_fallback(self):
            self.journal([dict(kind='missing',path='f.bin',expected_bytes=3)])
            self.assertEqual(self.candidates()[0]['reference_method'],'original_iso_required')
        def test_journal_beyond_preview(self):
            self.journal([dict(kind='divergent',path=f'{i}.bin',expected_bytes=3) for i in range(50)])
            self.assertEqual(len(self.candidates()),50)
        def test_path_escape_refused(self):
            for x in ('/etc/passwd','../a','a/../b','a//b','./a','a\\b','a\x00b'):
                with self.assertRaises(ValueError): relative(x)
        def test_protected_symlink_refused(self):
            other=self.root/'external'; other.write_text('secret')
            (self.job/'verification-issues.jsonl').symlink_to(other)
            with self.assertRaises(OSError): self.candidates()
        def test_writable_journal_refused(self):
            self.journal([]); (self.job/'verification-issues.jsonl').chmod(0o666)
            with self.assertRaises(ValueError): self.candidates()
        def test_two_good_reads_no_write(self):
            before=self.file.stat().st_mtime_ns
            verdict,samples=self.run_read()
            self.assertEqual(verdict,'conforming'); self.reopen.assert_called_once_with()
            self.assertEqual([x['sha256'] for x in samples],[self.good,self.good])
            self.assertEqual([len(x) for x in self.saved],[1,2]); self.assertEqual(self.file.stat().st_mtime_ns,before)
        def test_stable_wrong_content(self):
            self.file.write_bytes(b'xyz')
            self.assertEqual(self.run_read()[0],'stable_mismatch')
        def test_wrong_size_still_hashed(self):
            self.file.write_bytes(b'x')
            v,s=self.run_read(); self.assertEqual(v,'stable_mismatch'); self.assertEqual(s[0]['actual_bytes'],1)
            self.assertEqual(s[0]['sha256'],hashlib.sha256(b'x').hexdigest())
        def test_instability(self):
            self.file.write_bytes(b'xyz')
            self.assertEqual(self.run_read(lambda:self.file.write_bytes(b'123'))[0],'unstable_target')
        def test_transient_match(self):
            self.file.write_bytes(b'xyz')
            self.assertEqual(self.run_read(lambda:self.file.write_bytes(b'abc'))[0],'transient_match')
        def test_missing_twice(self):
            self.file.unlink()
            self.assertEqual(self.run_read()[0],'missing')
        def test_symlink_refused_before_read(self):
            self.file.unlink(); self.file.symlink_to('/etc/passwd')
            with self.assertRaises(SampleError): self.run_read()
            self.reopen.assert_not_called(); self.assertEqual(self.saved[0][0]['status'],'read_error')
        def test_parent_symlink_refused(self):
            (self.dst/'nested').symlink_to(self.root)
            with self.assertRaises(SampleError): sample_file(self.dst,'nested/f.bin',lambda:None)
        def test_io_error_no_retry(self):
            with patch('os.read',side_effect=OSError(5,'EIO')):
                with self.assertRaises(SampleError): self.run_read()
            self.reopen.assert_not_called(); self.assertEqual(self.saved[0][0]['errno'],5)
        def test_remount_error_keeps_first_read(self):
            with self.assertRaisesRegex(RuntimeError,'remount'):
                self.run_read(Mock(side_effect=RuntimeError('remount')))
            self.assertEqual(len(self.saved),1); self.assertEqual(self.saved[0][0]['sha256'],self.good)
        def test_cancellation_keeps_partial(self):
            def cancel(): raise RuntimeError('annulation')
            calls=[0]
            def check():
                calls[0]+=1
                if calls[0]==3: cancel()
            with self.assertRaisesRegex(RuntimeError,'annulation'):
                read_twice(self.dst,self.ref,check,self.reopen,lambda *a:None,self.saved.append)
            self.assertEqual(self.saved[0][0]['status'],'interrupted'); self.reopen.assert_not_called()
        def test_unknown_reference_no_read(self):
            self.ref['expected_sha256']=None
            with self.assertRaisesRegex(ValueError,'non établie'): self.run_read()
            self.assertEqual(self.saved,[])
        def test_export_is_data_not_executable(self):
            text=reference_text(self.ref); self.assertIn(self.good,text); self.assertIn('PARTUUID',text)
            self.assertIn('cache interne',text); self.assertIn('pas une commande',text)
        def test_support_identity_requires_matching_fields(self):
            engine=Mock(); engine.support_metadata.return_value={'usb_vendor_id':'1234','usb_product_id':'5678'}
            self.ref['support'].update(model='USB',serial='X',vid='1234',pid='5678')
            disk=dict(model='USB',serial='X',size=12345)
            match_support(engine,disk,self.ref)
            with self.assertRaisesRegex(RuntimeError,'serial'): match_support(engine,dict(disk,serial='Y'),self.ref)
        def test_fat_limit_and_empty_file(self):
            self.file.write_bytes(b''); self.ref.update(expected_bytes=0,expected_sha256=hashlib.sha256(b'').hexdigest())
            self.assertEqual(self.run_read()[0],'conforming')
            with self.assertRaises(ValueError): check_size(2**32)
        def test_archive_consultation_without_key_or_iso(self):
            engine=Mock(); engine.INACTIVE_UNITS={'inactive'}; engine.unit_state.return_value='inactive'; engine.recovery_mode.return_value='verify'
            state=dict(status='error',unit='test',hash_incidents=[self.incident()])
            cp=dict(iso_sha256='a'*64,iso='/does/not/exist.iso',disk=dict(size=12345,serial='X',model='USB'),target=dict(uuid='a',partuuid='b'))
            (self.job/'state.json').write_text(json.dumps(state)); (self.job/'recovery.json').write_text(json.dumps(cp))
            refs=archived_refs(engine,self.job,owner=os.getuid())
            self.assertEqual(refs[0]['expected_sha256'],self.good)
            engine.current_disk.assert_not_called(); engine.source_identity.assert_not_called()
        def selection_fixture(self):
            engine=Mock(); engine.pwd.getpwuid.return_value=Mock(pw_name='test')
            disk=dict(model='USB',serial='X',size=12345)
            part=dict(fstype='vfat',uuid='a',partuuid='b')
            engine.current_disk.return_value=disk; engine.partition.return_value=part
            engine.volume_identity.side_effect=lambda x:dict(x)
            engine.support_metadata.return_value={}
            config=dict(mode='verify',disk={'diskseq':'1'},uid=1000,selected_volume=part.copy(),file_diagnostic=self.ref,
                        iso='/no-such.iso',iso_identity=[1,2,3,4])
            return engine,disk,part,config
        def test_known_reference_does_not_open_iso(self):
            engine,disk,part,config=self.selection_fixture()
            self.assertEqual(validate_selection(engine,config),(disk,part,'test'))
            engine.source_not_on_target.assert_not_called(); engine.source_identity.assert_not_called()
        def test_reference_fallback_checks_iso(self):
            engine,disk,part,config=self.selection_fixture()
            self.ref['expected_sha256']=None; engine.source_identity.return_value=config['iso_identity']
            validate_selection(engine,config); engine.source_identity.assert_called_once_with(Path(config['iso']))
            engine.source_not_on_target.assert_called_once_with(Path(config['iso']),disk)
        def test_changed_partition_refused(self):
            engine,disk,part,config=self.selection_fixture()
            part['uuid']='different'
            with self.assertRaisesRegex(RuntimeError,'partition'): validate_selection(engine,config)
        def test_linked_warning_only_exact_lineage(self):
            engine=Mock()
            engine.attempt_inventory.return_value=({'a':{}, 'b':{'previous_job':'a'},
                'c':{'diagnostic_of':'a','file_diagnostic':{'status':'completed'},'read_alert':{'classification':'unstable_target'}},
                'd':{'diagnostic_of':'elsewhere','file_diagnostic':{'status':'completed'},'read_alert':{'classification':'read_error'}}},set())
            engine.unresolved_read_alert.side_effect=lambda state:state.get('read_alert')
            self.assertEqual(linked_alert(engine,1000,'b')['classification'],'unstable_target')
            self.assertEqual(linked_alert(engine,1000,'a')['classification'],'unstable_target')
            self.assertIsNone(linked_alert(engine,1000,'unrelated'))
        def test_diagnostic_result_not_global_integrity(self):
            verdict,samples=self.run_read()
            text=summary(dict(reference=self.ref,verdict=verdict,samples=samples))
            self.assertIn('un fichier seulement',text); self.assertIn('aucun verdict',text)
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__ == '__main__':
    import sys
    sys.exit(self_test() if sys.argv[1:] == ['--self-test'] else 2)

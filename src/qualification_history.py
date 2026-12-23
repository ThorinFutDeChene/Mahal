"""Mahal local USB qualification history (GPL-3.0-only).

Read-only projection of user archives. Not a privileged authorization or a
certificate of hardware identity. No USB I/O, network, or archive mutation.
"""
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

MAX_REPORT = 32 * 2**20
MAX_REPORTS = 20000
MAX_TOTAL_BYTES = 512 * 2**20
AXES = ('capacity', 'filesystem', 'content', 'stability', 'qualification', 'boot')
AXIS_LABEL = dict(capacity='Capacité utilisable estimée', filesystem='Structure',
                  content='Intégrité du contenu', stability='Stabilité des lectures',
                  qualification='Qualification écriture / lecture', boot='Démarrage réel')
ACTIVE = {'running', 'queued', 'paused'}
TERMINAL = {'success', 'error', 'cancelled', 'interrupted'}
ENGINE_KINDS = {'creation', 'reprise', 'verification', 'file-diagnostic', 'file_diagnostic', 'diagnostic-fichier'}
LABELS = {'positive': 'Résultat positif limité', 'negative': 'Anomalie constatée',
          'warning': 'Alerte / non concluant', 'unknown': 'Non établi'}


def obj(v):
    return v if isinstance(v, dict) else {}


def txt(v):
    return v.strip()[:4096] if isinstance(v, str) and v.strip() else None


def integer(v):
    return v if type(v) is int and 0 <= v < 2**64 else None


def number(v):
    return v if type(v) in (float, int) and 0 <= v <= 1e15 and math.isfinite(v) else None


def first(*values):
    return next((v for v in values if v is not None), None)


def timestamp(v):
    if type(v) in (int, float):
        n = number(v)
        return n if n is not None and n <= 253402300799 else None
    if not isinstance(v, str):
        return None
    try:
        d = dt.datetime.fromisoformat(v.replace('Z', '+00:00'))
        return timestamp(d.timestamp()) if d.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def serial(v):
    s = txt(v)
    if not s or len(s) > 256 or s.casefold() in {'unknown','none','n/a','na','null','not specified','default','123456789','1234567890','0123456789','0000000000'}:
        return None
    if not s.strip('0 -_') or all(ord(c) < 33 for c in s):
        return None
    return s


def hexid(v):
    v = txt(v)
    return v.lower() if v and re.fullmatch(r'[0-9a-fA-F]{4}', v) else None


def identity_fields(support=None, disk=None, usb=None):
    s, d, u = obj(support), obj(disk), obj(usb)
    # Metadata from different generations uses different field names. Keep
    # block serial and USB descriptor serial distinct; never infer one from the other.
    return dict(model=txt(s.get('model')) or txt(d.get('model')),
                capacity_bytes=integer(s.get('capacity_bytes')) or integer(d.get('size')),
                serial=serial(s.get('serial')) or serial(d.get('serial')),
                usb_serial=serial(s.get('usb_serial')) or serial(u.get('serial')) or serial(d.get('usb_serial')),
                vid=hexid(s.get('usb_vendor_id')) or hexid(s.get('vid')) or hexid(u.get('vendor_id')),
                pid=hexid(s.get('usb_product_id')) or hexid(s.get('pid')) or hexid(u.get('product_id')))


def identity_key(i):
    """Strict complete observed tuple; an absent field is not a wildcard.

    UUID, port, device name and diskseq are not durable hardware identity.
    Even the exact tuple can be cloned; do not treat it as proof of uniqueness.
    """
    if not (i['model'] and i['capacity_bytes'] and i['vid'] and i['pid'] and (i['serial'] or i['usb_serial'])):
        return None
    return hashlib.sha256(json.dumps(i, sort_keys=True, ensure_ascii=True).encode('ascii')).hexdigest()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def observation(row, axis, outcome, text, **fields):
    row['observations'].append(dict(axis=axis, outcome=outcome, text=text, **fields))


def engine_observations(row, state):
    audit, counts = obj(state.get('verification_audit')), obj(obj(state.get('metrics')).get('counts'))
    cats = obj(audit.get('categories'))
    fat = obj(state.get('fat_check')).get('status')
    if fat == 'clean':
        observation(row, 'filesystem', 'positive', 'Aucune anomalie détectée par fsck.fat ; structure uniquement.')
    elif fat == 'anomaly':
        observation(row, 'filesystem', 'negative', 'Anomalie structurelle FAT32 signalée.')
    elif fat in ('interrupted','unavailable'):
        observation(row, 'filesystem', 'warning', 'Contrôle structurel non abouti.')
    bad = sum(integer(obj(cats.get(k)).get('files')) or 0 for k in ('divergent','missing','conflict','unreadable','unstable','unconfirmed'))
    tree_bad = any((integer(audit.get(k)) or 0) > 0 for k in ('missing_dirs','extra_entries','conflict_entries','tree_errors'))
    legacy_bad = any((integer(counts.get(k)) or 0) > 0 for k in ('divergent_files_observed','missing_files_observed','missing_dirs_observed','extra_entries_observed'))
    diag = obj(state.get('file_diagnostic'))
    if diag:
        v = diag.get('verdict')
        ref = obj(diag.get('reference'))
        row['scope'] = 'un fichier — ' + (txt(ref.get('path')) or 'chemin non renseigné')
        row['expected_bytes'] = integer(ref.get('expected_bytes'))
        samples = diag.get('samples')
        row['samples'] = [{k: obj(x).get(k) for k in ('number','status','bytes_read','sha256','seconds','error')}
                          for x in samples[:16]] if isinstance(samples,list) else []
        if v == 'conforming' and diag.get('status') == 'completed' and row['status'] == 'success':
            observation(row, 'content', 'positive', 'Contrôle ciblé conforme ; pas de validation globale.')
        elif v in ('stable_mismatch','missing'):
            observation(row, 'content', 'negative', 'Fichier divergent ou absent lors du diagnostic ciblé.')
        elif v in ('unstable_target','transient_match'):
            observation(row, 'stability', 'negative', 'Lectures cibles variables ou anomalie transitoire.')
        elif v in ('read_error','unavailable','inconclusive','interrupted'):
            observation(row, 'stability', 'warning', 'Diagnostic ciblé non concluant : ' + str(v))
    else:
        row['scope'] = ('octets de l’image ISO sur le disque (RAW)' if state.get('raw_verification') or state.get('raw_creation') else 'fichiers attendus de l’ISO')
        row['expected_bytes'] = first(integer(audit.get('expected_bytes')), integer(obj(obj(state.get('metrics')).get('metadata')).get('logical_bytes')))
        row['tested_bytes'] = integer(counts.get('verified_bytes'))
        integrity = txt(state.get('integrity')) or ''
        if bad or tree_bad or legacy_bad or integrity.startswith('échec'):
            observation(row, 'content', 'negative', 'Écarts de contenu ou d’arborescence enregistrés ; cause matérielle non isolée.')
        elif integrity == 'verified' and row['status'] == 'success':
            observation(row, 'content', 'positive', 'Intégrité conforme selon le rapport de vérification ; démarrage non testé.')
        elif integrity.startswith('contrôle conforme'):
            observation(row, 'content', 'positive', 'Contrôle courant conforme, alerte antérieure non levée.')
        elif row['status'] in ('error','interrupted','cancelled'):
            observation(row, 'content', 'warning', 'Intégrité globale non démontrée.')
    alerts = [obj(state.get(k)) for k in ('prior_read_alert','read_alert','pending_hash_alert','usb_incident')]
    hi = state.get('hash_incidents')
    if isinstance(hi,list):
        alerts += [obj(x) for x in hi[:64]]
    kinds = {txt(x.get('classification')) for x in alerts if x}
    if kinds & {'unstable_target','transient_match'}:
        observation(row, 'stability', 'negative', 'Alerte historique de lecture cible incohérente, non effacée.')
    if kinds & {'usb_instance_lost','usb_instance_changed','target_tree_io_error','target_raw_read_error','target_raw_write_error'}:
        observation(row, 'stability', 'negative', 'Incident d’accès à l’instance USB ou erreur E/S cible observée ; cause non isolée, pas de réhabilitation automatique.')
    if 'unstable_source' in kinds:
        observation(row, 'stability', 'warning', 'Instabilité de la source ; cause non isolée, pas de diagnostic matériel de la clé.')
    if kinds - {None,'unstable_target','transient_match','unstable_source','stable_mismatch','usb_instance_lost','usb_instance_changed','target_tree_io_error','target_raw_read_error','target_raw_write_error'}:
        observation(row, 'stability', 'warning', 'Erreur ou confirmation non résolue : ' + ', '.join(sorted(kinds - {None,'stable_mismatch'})))
    row['alert_codes'] = sorted(k for k in kinds if k)
    row['creation_status'] = txt(state.get('creation_status'))
    row['origin_job'] = txt(obj(diag.get('reference')).get('source_job')) or txt(state.get('previous_job'))
    row['boot_status'] = 'non testé par Mahal'


def f3_archive_evidence(data, total):
    """Reparse the original F3 counters for every profile, not only cold F3."""
    try:
        values = load_reconnect().parse_f3_counters(data.get('f3read_output_tail'), total)
    except (ValueError, TypeError, RuntimeError, KeyError, OverflowError):
        return None, False
    exact = all(type(data.get(k)) is int and data[k] == v for k,v in values.items())
    # Before DEV14 this boolean was set only after synchronize() returned.
    # False meant the cache hint was unavailable, not that fsync failed.
    sync = (data.get('sync_confirmed') is True if 'sync_confirmed' in data
            else type(data.get('cache_drop_requested')) is bool)
    valid = (exact and sync and data.get('profile') == 'f3-free-space' and
             type(data.get('f3write_exit')) is int and data['f3write_exit'] == 0 and
             type(data.get('f3read_exit')) is int and data['f3read_exit'] == 0 and
             data.get('verdict') == 'no_anomaly_in_tested_space' and not data.get('error'))
    return values, valid


def raw_archive_evidence(data, total):
    sector = data.get('sector_bytes')
    return (type(total) is int and total > 0 and type(sector) is int and
            sector in (512,4096) and total % sector == 0 and
            type(data.get('ok_bytes')) is int and data['ok_bytes'] == total and
            type(data.get('mismatched_sectors')) is int and data['mismatched_sectors'] == 0 and
            data.get('profile') == 'raw-full' and data.get('verdict') == 'no_anomaly' and
            not data.get('error'))


def test_observations(row, data, kind):
    row['scope'] = ('disque entier annoncé' if kind == 'integrite-bloc' else
                    'espace libre du volume' if kind == 'integrite-f3' else 'fichiers temporaires du benchmark')
    row['expected_bytes'] = integer(data.get('bytes'))
    row['tested_bytes'] = integer(data.get('verified_bytes'))
    row['written_bytes'] = integer(data.get('written_bytes'))
    row['lost_bytes'] = integer(data.get('lost_bytes'))
    row['method'] = txt(data.get('method')) or txt(data.get('profile'))
    if data.get('protocol')=='f3-cold-v1':
        row['protocol']='f3-cold-v1'
        t=obj(data.get('cold_transition'))
        if t.get('unmounted') is True and type(t.get('fsck_exit')) is int and t['fsck_exit']==0:
            observation(row,'filesystem','positive','FSCK sans réparation : aucune anomalie signalée ; structure seulement.')
        elif t.get('unmounted') is True and type(t.get('fsck_exit')) is int and t['fsck_exit']==1 and obj(data.get('volume')).get('filesystem')=='vfat':
            observation(row,'filesystem','negative','FSCK FAT : anomalie structurelle signalée ; aucune réparation.')
        elif row['status'] in TERMINAL:
            observation(row,'filesystem','warning','Contrôle structurel à froid non confirmé.')
    row['write_seconds'] = first(number(data.get('write_seconds')), number(obj(data.get('write')).get('seconds')))
    row['read_seconds'] = first(number(data.get('read_seconds')), number(obj(data.get('read')).get('seconds')))
    row['write_mib_s'] = number(obj(data.get('write')).get('mib_s'))
    row['read_mib_s'] = number(obj(data.get('read')).get('mib_s'))
    row['coverage_fraction'] = number(data.get('coverage_fraction'))
    integrity = data.get('integrity')
    f3_values, f3_valid = (f3_archive_evidence(data, row['expected_bytes']) if kind=='integrite-f3' else (None,False))
    if f3_values is not None:
        row['f3_reparsed_counters'] = f3_values
    if f3_values is not None and f3_values['lost_bytes'] > 0:
        # Never turn a valid loss counter into a positive observation even if
        # the outer archive says zero losses or reports success.
        observation(row, 'qualification', 'negative', 'Pertes signalées dans les compteurs F3 originaux ; verdict ou compteurs archivés éventuellement contradictoires.')
    elif integrity is False or (row['lost_bytes'] or 0) > 0 or data.get('verdict') == 'corruption_detected':
        observation(row, 'qualification', 'negative', 'Divergence ou perte de données détectée sur le périmètre testé.')
    elif integrity is True and row['status'] == 'success' and data.get('status') == 'success':
        full = kind not in ('integrite-f3','integrite-bloc') or (
            row['expected_bytes'] is not None and row['expected_bytes'] > 0 and
            row['tested_bytes'] == row['expected_bytes'] == row['written_bytes'] and row['lost_bytes'] == 0)
        if kind == 'integrite-bloc':
            full = full and data.get('sync_ok') is True and row['expected_bytes'] == row['identity']['capacity_bytes'] and raw_archive_evidence(data,row['expected_bytes'])
        elif kind == 'integrite-f3':
            free, tolerance, remaining = (integer(data.get(k)) for k in ('free_before_bytes','coverage_tolerance_bytes','free_after_write_bytes'))
            full = (full and f3_valid and free is not None and free > 0 and tolerance is not None and remaining is not None and
                    row['expected_bytes'] <= free and free-row['expected_bytes'] <= tolerance and remaining <= tolerance and
                    row['expected_bytes']*100 >= free*99)
            if data.get('protocol')=='f3-cold-v1':
                t=obj(data.get('cold_transition'))
                full=full and t.get('ok') is True and t.get('unmounted') is True and t.get('flush_confirmed') is True and t.get('mounted_ro') is True and type(t.get('fsck_exit')) is int and t['fsck_exit']==0 and isinstance(t.get('initial_mount'),str) and isinstance(t.get('final_mount'),str) and bool(t['initial_mount']) and bool(t['final_mount']) and t['initial_mount']!=t['final_mount'] and obj(data.get('reconnect_manifest')).get('sync_confirmed') is True
                try:
                    values=load_reconnect().parse_f3_counters(data.get('f3read_output_tail'),row['expected_bytes'])
                    full=full and all(data.get(k)==v for k,v in values.items())
                except (ValueError,TypeError,RuntimeError,KeyError): full=False
            row['free_before_bytes'] = free
            row['coverage_tolerance_bytes'] = tolerance
            row['free_after_write_bytes'] = remaining
        if full:
            observation(row, 'qualification', 'positive', 'Aucune anomalie signalée sur le périmètre testé ; ne certifie pas la fiabilité future.')
        else:
            observation(row, 'qualification', 'warning', 'Résultat positif annoncé, couverture ou synchronisation non démontrée par les compteurs.')
    elif row['status'] in TERMINAL:
        observation(row, 'qualification', 'warning', 'Test non concluant, interrompu ou échoué sans perte confirmée.')
    if data.get('cleanup') == 'failed' or data.get('sync_ok') is False:
        observation(row, 'qualification', 'warning', 'Nettoyage ou synchronisation non confirmé.')


def load_probe():
    import importlib.util
    import sys
    name='mahal_f3probe_capacity'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('f3probe_capacity.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None);raise
    return sys.modules[name]


def probe_observations(row,data):
    # Reparse native evidence, never trust a bare status or a claimed verdict.
    # User archives remain advisory data, not privileged evidence.
    row['scope']='échantillonnage algorithmique F3probe du disque entier — non exhaustif'
    row['expected_bytes']=row['identity']['capacity_bytes']
    row['method']='F3probe rapide, sans reset USB'
    if row['status'] in ACTIVE:
        return
    try:
        if (data.get('profile')!='f3probe' or data.get('status')!=row['status'] or
                row['status'] not in ('success','error') or data.get('announced_bytes')!=row['expected_bytes'] or
                not all(data.get(k) is True for k in ('probe_started','descriptor_bound','output_complete','sync_ok')) or
                type(data.get('returncode')) is not int or data.get('sector_bytes') not in (512,4096) or data.get('error')):
            raise ValueError('Fin du test ou descripteur non confirmé.')
        p=load_probe().parse_output(data['raw_output'],row['expected_bytes'],sector=data['sector_bytes'],
              returncode=data['returncode'],expected_version=data['tool_version'],target=load_probe().MAGIC)
        if p!=data.get('capacity_result') or p['verdict']!=data.get('verdict') or (row['status']=='success')!=(p['verdict']=='no_capacity_deficit'):
            raise ValueError('Verdict archivé contradictoire.')
        row['capacity_result']=p
        row['written_bytes']=p['operations']['write']['cumulative_bytes']
        row['read_cumulative_bytes']=p['operations']['read']['cumulative_bytes']
        row['duration_seconds']=number(data.get('elapsed_probe_seconds'))
        row['tool_version']=p['tool_version']
        if p['verdict']=='no_capacity_deficit':
            observation(row,'capacity','positive','Aucune capacité falsifiée détectée par F3probe ; estimation seulement, aucun verdict de fiabilité.')
        else:
            observation(row,'capacity','negative',load_probe().LABELS[p['verdict']]+' ; pas de déploiement recommandé.')
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as exc:
        observation(row,'capacity','warning','F3probe non concluant : '+str(exc))


def load_reconnect():
    import importlib.util
    import sys
    name='mahal_reconnect_check'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('reconnect_check.py'))
        module=importlib.util.module_from_spec(spec)
        sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None)
            raise
    return sys.modules[name]


def normalize(record, source, legacy=False):
    if not isinstance(record,dict):
        raise ValueError('Objet JSON attendu.')
    kind = txt(record.get('kind'))
    data = obj(record.get('detail'))
    state = obj(data.get('state'))
    if legacy and not kind:
        data = record
        if obj(data.get('identity')) and 'volumes' in data:
            kind = 'diagnostic'
        elif obj(data.get('disk')) and 'bytes' in data and data.get('status') in TERMINAL:
            kind = {'f3-free-space':'integrite-f3','raw-full':'integrite-bloc','f3probe':'capacite-f3probe'}.get(data.get('profile'), 'benchmark-ancien')
        else:
            return None
        ident = 'ancien-' + digest(data)
        status = data.get('status') or 'success'
    elif kind and (kind in ENGINE_KINDS or kind == 'diagnostic' or kind.startswith('benchmark') or kind in ('integrite-f3','integrite-bloc','capacite-f3probe','relecture-brute','relecture-f3','nettoyage-f3') or (state and state.get('file_diagnostic'))):
        ident = txt(record.get('id'))
        if not ident or not re.fullmatch(r'[0-9a-f]{32}', ident):
            raise ValueError('Identifiant de rapport invalide.')
        status = record.get('status')
    else:
        return None
    if status not in ACTIVE | TERMINAL:
        raise ValueError('État de rapport inconnu.')
    m = obj(state.get('metrics')); meta = obj(m.get('metadata'))
    support, usb = obj(meta.get('support')) or obj(state.get('initial_support')) or obj(data.get('support')), obj(data.get('usb'))
    disk = obj(data.get('identity')) if kind == 'diagnostic' else obj(data.get('disk'))
    env = obj(data.get('environment')) or obj(state.get('initial_environment'))
    ident_fields = identity_fields(support, disk, usb)
    row = dict(id=ident, kind=kind, status=status, date=first(timestamp(record.get('started')), timestamp(data.get('timestamp'))),
               updated=timestamp(record.get('updated')), identity=ident_fields, group=identity_key(ident_fields),
               model_label=ident_fields['model'] or txt(record.get('model')) or 'Support non identifié',
               machine=txt(meta.get('machine')) or txt(env.get('machine')), kernel=txt(meta.get('kernel')) or txt(env.get('kernel')),
               version=txt(state.get('version')) or txt(data.get('mahal_version')),
               port=txt(support.get('usb_port')) or txt(usb.get('port')),
               link_mbps=number(support.get('negotiated_mbps')) or number(obj(usb.get('speed')).get('mbps')),
               filesystem=txt(meta.get('filesystem')) or txt(obj(data.get('volume')).get('filesystem')),
               iso=txt(record.get('iso')) or txt(state.get('iso')), observations=[], sources=[str(source)],
               provenance='archive locale utilisateur', message=txt(record.get('message')) or txt(data.get('error')),
               scope='métadonnées uniquement', expected_bytes=None, tested_bytes=None,
               identity_basis=txt(data.get('identity_basis')) or ('sélection initiale' if not meta.get('support') and state.get('initial_support') else 'identifiants consignés dans le rapport'))
    if kind == 'diagnostic':
        row['volumes'] = [{k: obj(v).get(k) for k in ('uuid','partuuid','fstype','size','label')} for v in data.get('volumes',[])[:64]] if isinstance(data.get('volumes'),list) else []
    if state:
        engine_observations(row,state)
        row['kernel_events'] = integer(obj(obj(data.get('io_monitor')).get('total')).get('kernel_events'))
    elif kind in ('relecture-brute','relecture-f3'):
        import sys
        load_reconnect().history_result(row,data,sys.modules[__name__])
    elif kind=='nettoyage-f3':
        row['scope']='suppression ciblée des fichiers de test, aucune qualification'
        row['origin_job']=txt(data.get('origin_report'))
        row['removed_files']=integer(data.get('removed_files')); row['removed_bytes']=integer(data.get('removed_bytes'))
    elif kind=='capacite-f3probe':
        probe_observations(row,data)
    elif kind.startswith('benchmark') or kind in ('integrite-f3','integrite-bloc'):
        test_observations(row,data,kind)
    row['operation_warning'] = status in ('error','cancelled','interrupted') and not row['observations']
    row['journals'] = {k: txt(data.get(k)) for k in ('io_journal','verification_journal') if txt(data.get(k))}
    if txt(record.get('name')):
        row['journals']['operation'] = txt(record['name']) + '.log'
    # Deduplicate exact copied reports and raw legacy copies of the same test.
    # No guessing based on model or date alone.
    row['payload_fingerprint'] = digest(data) if data else None
    row['fingerprint'] = digest({k:v for k,v in row.items() if k != 'sources'})
    return row


class ArchiveScanLimit(RuntimeError):
    pass


def reserve_reader(limit):
    used = 0
    def reserve(size):
        nonlocal used
        if size > limit-used:
            raise ArchiveScanLimit('Budget global de lecture atteint ; historique partiel.')
        used += size
    return reserve


def unique_archive_fields(pairs):
    obj = {}
    for key,value in pairs:
        if key in obj:
            raise ValueError('Champ JSON dupliqué : '+key[:100])
        obj[key]=value
    return obj


def read_archive(path, *, reserve=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_REPORT:
            raise ValueError('Archive non ordinaire ou supérieure à 32 Mio.')
        # Reserve even when the subsequent read or JSON/normalization fails.
        if reserve is not None: reserve(st.st_size+1)
        data = f.read(st.st_size+1)
        after = os.fstat(f.fileno())
    if len(data) != st.st_size or (after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(st.st_size,st.st_mtime_ns,st.st_ctime_ns):
        raise ValueError('Archive modifiée pendant la lecture.')
    return json.loads(data, parse_constant=lambda v: None, object_pairs_hook=unique_archive_fields), len(data)


def group_rows(rows):
    groups, unassigned = {}, []
    # Same serial namespace with contradictory complete hardware tuples is
    # visible as ambiguous, never merged. Missing metadata stays unassigned.
    serial_groups = {}
    for row in rows:
        key = row['group']
        if key is None:
            unassigned.append(row)
            continue
        i = row['identity']
        for field in ('serial','usb_serial'):
            if i[field]:
                serial_groups.setdefault((field,i[field]),set()).add(key)
        g = groups.setdefault(key,dict(id=key,identity=i,records=[],ambiguous_identity=False))
        g['records'].append(row)
    for keys in serial_groups.values():
        if len(keys)>1:
            for k in keys:
                groups[k]['ambiguous_identity'] = True
    for g in groups.values():
        rows = g['records']
        g['record_count'] = len(rows)
        g['negative_records'] = sum(any(o['outcome']=='negative' for o in r['observations']) for r in rows)
        g['warning_records'] = sum(bool(r.get('operation_warning')) or any(o['outcome']=='warning' for o in r['observations']) for r in rows)
        g['archive_conflict'] = any(r.get('archive_conflict') for r in rows)
        g['last_by_axis'] = {}
        g['history_by_axis'] = {}
        severity = {'negative': 3, 'warning': 2, 'positive': 1, 'unknown': 0}
        for a in AXES:
            evidence = [(r, max((o for o in r['observations'] if o['axis']==a),
                                key=lambda o: severity[o['outcome']]))
                        for r in rows if any(o['axis']==a for o in r['observations'])]
            g['last_by_axis'][a] = next((dict(o,date=r['date'],record_id=r['id']) for r,o in evidence if r['date'] is not None),None)
            g['history_by_axis'][a] = {k:sum(any(o['axis']==a and o['outcome']==k for o in r['observations']) for r,_ in evidence)
                                      for k in ('negative','warning','positive')}
        g['assessment'] = ('Anomalies historiques — aucun feu vert global' if g['negative_records'] else
                           'Alertes / identité ambiguë — qualification non démontrée' if g['warning_records'] or g['ambiguous_identity'] or g['archive_conflict'] else
                           'Aucune anomalie archivée dans les rapports consultés — support non certifié')
    return sorted(groups.values(),key=lambda g:(g['identity']['model'].casefold(),g['id'])), unassigned


def load_exchange():
    # Only the unprivileged archive/import code uses this module. The root
    # protected_history() path never reads, loads or interprets external data.
    import importlib.util
    import sys
    name='mahal_diagnostic_exchange'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('diagnostic_exchange.py'))
        module=importlib.util.module_from_spec(spec)
        sys.modules[name]=module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None)
            raise
    return sys.modules[name]


def normalize_import(value,source):
    exchange=load_exchange()
    if isinstance(value,dict) and value.get('type')==exchange.QUALIFICATION_TYPE:
        import sys
        return exchange.load_qualification_exchange().normalize(value,source,sys.modules[__name__])
    if isinstance(value,dict) and value.get('type')==exchange.NOTE_TYPE:
        note=exchange.validate_note(value)
        i=identity_fields(note['support'])
        if identity_key(i) is None or i!=note['support']:
            raise ValueError('Identité du relevé externe non vérifiable.')
        row=dict(id=value['sha256'][:32],kind='f3probe-externe',status='importé — non interprété',date=note['observed_at'],
                 updated=None,identity=i,group=identity_key(i),model_label=i['model'],machine=note['machine'],kernel=None,
                 version=None,port=None,link_mbps=None,filesystem=None,iso=None,observations=[],sources=[str(source)],
                 provenance='relevé externe déclaré — non authentifié',message='Sortie F3probe conservée sans interprétation ; aucun verdict de capacité.',
                 scope='sortie texte F3probe externe',expected_bytes=None,tested_bytes=None,
                 identity_basis='association manuelle à une identité archivée',operation_warning=False,journals={},
                 external_output=note['output'],exchange_sha256=value['sha256'])
        # A manually associated text log has no authenticated exit code,
        # descriptor binding or sync result. Parse exact counters, but never
        # promote it to a native verified verdict or erase earlier warnings.
        try:
            p=load_probe().parse_output(note['output'],i['capacity_bytes'])
            row.update(status='importé — estimation déclarée',capacity_result=p,tool_version=p['tool_version'],
                       message=load_probe().LABELS[p['verdict']]+' — résultat externe déclaré, code retour non vérifié.')
            observation(row,'capacity','warning',row['message'])
        except (ValueError,TypeError,KeyError,OverflowError) as exc:
            observation(row,'capacity','warning','Relevé F3probe externe non interprétable : '+str(exc))
    else:
        r,verdict=exchange.validate_result(value); ref=r['reference']; samples=r['samples']; i=identity_fields(ref['support'])
        if identity_key(i) is None or i!=ref['support']:
            raise ValueError('Identité du diagnostic externe non vérifiable.')
        # Keep a partial pass separate; incompatible final records of the
        # same session retain the same id so the history detects a conflict.
        ident=digest([r['session'],len(samples)])[:32]
        row=dict(id=ident,kind='diagnostic-externe',status='success' if verdict=='conforming' else
                 'interrupted' if verdict in ('interrupted','inconclusive') else 'error',date=samples[-1]['date'],
                 updated=None,identity=i,group=identity_key(i),model_label=i['model'],machine=r['machine'],kernel=r['kernel'],
                 version=r['reader_version'],port=samples[-1]['port'],link_mbps=samples[-1]['link_mbps'],filesystem='FAT32 (déclaré)',iso=None,
                 observations=[],sources=[str(source)],provenance='diagnostic externe déclaré — non authentifié',
                 message=exchange.LABELS[verdict],scope='un fichier — '+ref['path'],expected_bytes=ref['expected_bytes'],
                 tested_bytes=sum(x['bytes_read'] for x in samples),identity_basis='identifiants déclarés dans le fichier d’échange',
                 origin_job=ref['source_job'],samples=samples,reference=ref,exchange_sha256=value['sha256'],
                 session=r['session'],protocol=r['protocol'],operation_warning=False,journals={})
        if verdict=='conforming':
            observation(row,'content','positive','Deux lectures externes déclarées conformes ; un fichier seulement, aucun verdict global.')
        elif verdict in ('unstable_target','transient_match'):
            observation(row,'stability','negative','Lectures cibles variables dans un diagnostic externe déclaré ; résultat non authentifié.')
        elif verdict in ('stable_mismatch','missing'):
            observation(row,'content','negative','Fichier divergent ou absent selon les lectures externes déclarées.')
        else:
            observation(row,'stability','warning','Diagnostic externe non concluant : '+exchange.LABELS[verdict])
    row['payload_fingerprint']=value['sha256']
    row['fingerprint']=digest({k:v for k,v in row.items() if k!='sources'})
    return row


def load_history(root, legacy_benchmark=None, legacy_diagnostic=None):
    root = Path(root)
    folders = [(root/'Rapports',False),(root/'Benchmarks',False)]
    folders += [(Path(p),True) for p in (legacy_benchmark,legacy_diagnostic) if p is not None]
    folders.append((root/'Imports USB','external'))
    rows, errors, n = [], [], 0
    reserve = reserve_reader(MAX_TOTAL_BYTES)
    by_id, payloads = {}, {}
    limited = False
    for folder, legacy in folders:
        try:
            entries = sorted(folder.iterdir())
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(str(folder)+': '+str(exc)); continue
        for path in entries:
            if path.suffix.lower() != '.json':
                continue
            n += 1
            if n > MAX_REPORTS:
                limited = True; break
            try:
                if legacy == 'external':
                    # No path from the incoming JSON is opened. Revalidate on
                    # every scan, including copies manually placed in Imports.
                    rec,size=load_exchange().read_json(path,with_size=True,reserve=reserve)
                    row=normalize_import(rec,path)
                else:
                    rec, size = read_archive(path,reserve=reserve)
                    row = normalize(rec,path,legacy)
                if row is None:
                    continue
                if legacy is True and row['payload_fingerprint'] and row['payload_fingerprint'] in payloads:
                    payloads[row['payload_fingerprint']]['sources'].extend(row['sources']); continue
                candidates = by_id.setdefault(row['id'],[])
                exact = next((r for r in candidates if r['fingerprint']==row['fingerprint']),None)
                if exact is not None:
                    exact['sources'].extend(row['sources']); continue
                if candidates:
                    for prev in candidates:
                        prev['archive_conflict'] = True
                    row['archive_conflict'] = True
                    errors.append('Versions contradictoires du rapport '+row['id']+' ; conservées séparément.')
                candidates.append(row); rows.append(row)
                if row['payload_fingerprint']:
                    payloads.setdefault(row['payload_fingerprint'],row)
            except ArchiveScanLimit:
                limited = True; break
            except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as exc:
                errors.append(str(path)+': '+str(exc))
        if limited:
            break
    if limited:
        errors.append('Limite de consultation atteinte (20 000 archives / 512 Mio lus) ; historique partiel.')
    rows.sort(key=lambda r:(r['date'] is not None,r['date'] or 0,r['id']),reverse=True)
    groups, unassigned = group_rows(rows)
    return dict(schema=1, groups=groups, unassigned=unassigned, errors=errors,
                archive_count=n, partial=bool(errors),
                limitations=['Historique dérivé des archives locales disponibles, non autorité privilégiée.',
                  'Identité déclarée par le périphérique, non garantie unique ; métadonnées incomplètes non regroupées.',
                  'Aucune absence d’incident ne certifie la fiabilité future. Aucun résultat positif n’efface un incident.'])


def legacy_paths():
    base = Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')/'mahal'
    return base/'benchmarks', base/'diagnostics'


def format_date(n):
    try:
        return dt.datetime.fromtimestamp(n).strftime('%d/%m/%Y %H:%M') if n is not None else 'Date non disponible'
    except (OSError,ValueError,OverflowError):
        return 'Date non disponible'


def support_label(i):
    cap = i['capacity_bytes']
    return f"{i['model']} | {i['serial'] or i['usb_serial']} | {cap/2**30:.2f} Gio | {i['vid']}:{i['pid']}"


def row_text(row):
    lines = [row['kind']+' — '+row['status'], 'Date : '+format_date(row['date']),
             'Périmètre : '+row['scope'], 'Origine : '+row['provenance'],
             'Machine : '+str(row['machine'] or 'non renseignée'), 'Version : '+str(row['version'] or 'non renseignée'),
             'Port : '+str(row['port'] or 'non renseigné')+' | Liaison : '+str(row['link_mbps'] or 'inconnue')+' Mbit/s']
    for axis in AXES:
        obs = [o['text'] for o in row['observations'] if o['axis']==axis]
        lines.append(AXIS_LABEL[axis]+' : '+(' ; '.join(obs) if obs else 'non évalué dans cette opération'))
    if row.get('archive_conflict'):
        lines.append('Archives contradictoires pour cet identifiant ; ne pas trancher automatiquement.')
    if row.get('message'):
        lines.append(row['message'])
    lines += ['','Données détaillées (JSON) :',json.dumps(row,ensure_ascii=False,indent=2,allow_nan=False)]
    return '\n'.join(lines)


def load_cold():
    import importlib.util
    import sys
    name='mahal_f3_cold'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('f3_cold.py'))
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None); raise
    return sys.modules[name]


def show_dialog(parent, root, legacy_benchmark=None, legacy_diagnostic=None, *, storage_check=lambda:None):
    import threading
    from gi.repository import Gtk, GLib
    if os.geteuid()==0:
        raise RuntimeError('Consulter l’historique sans sudo.')
    d=Gtk.Dialog(title='Mahal — Historique de qualification USB',transient_for=parent,modal=True)
    d.set_default_size(1100,650); d.add_button('Fermer',Gtk.ResponseType.CLOSE)
    import_button=d.add_button('Importer diagnostic / qualification',1)
    note_button=d.add_button('Importer F3probe (texte)',2)
    export_button=d.add_button('Exporter qualification',3)
    import_button.set_sensitive(False); note_button.set_sensitive(False); export_button.set_sensitive(False)
    d.set_default_response(Gtk.ResponseType.CLOSE)
    box=d.get_content_area(); box.set_spacing(8); box.set_border_width(10)
    note=Gtk.Label(label='Archives locales et imports externes déclarés : résultats indépendants, aucune certification du support.',xalign=0); note.set_line_wrap(True); box.pack_start(note,False,False,0)
    combo=Gtk.ComboBoxText(); combo.append('all','Tous les supports'); combo.set_active(0)
    search=Gtk.SearchEntry(); search.set_placeholder_text('Filtrer : modèle, série, machine, port, test…')
    line=Gtk.Box(spacing=8); line.pack_start(combo,True,True,0); line.pack_start(search,True,True,0); box.pack_start(line,False,False,0)
    store=Gtk.ListStore(str,str,str,str,str,int)
    tree=Gtk.TreeView(model=store)
    for index,title in enumerate(('Date','Support / série','Opération','Résultat','Incidents / alertes')):
        col=Gtk.TreeViewColumn(title,Gtk.CellRendererText(),text=index); col.set_resizable(True); tree.append_column(col)
    left=Gtk.ScrolledWindow(); left.add(tree)
    right=Gtk.ScrolledWindow(); view=Gtk.TextView(editable=False,cursor_visible=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR); right.add(view)
    split=Gtk.Paned(orientation=Gtk.Orientation.VERTICAL); split.pack1(left,True,False); split.pack2(right,True,False); split.set_position(300); box.pack_start(split,True,True,0)
    status=Gtk.Label(label='Lecture des rapports…',xalign=0); status.set_line_wrap(True); box.pack_start(status,False,False,0)
    data={'alive':True,'history':None,'shown':[]}
    def refill(*_):
        h=data['history']; store.clear(); data['shown']=[]; export_button.set_sensitive(False)
        if not h:
            note_button.set_sensitive(False); return
        gid=combo.get_active_id(); q=search.get_text().casefold(); selected=next((g for g in h['groups'] if g['id']==gid),None)
        note_button.set_sensitive(bool(selected) and import_button.get_sensitive())
        rows=(selected['records'] if selected else h['unassigned'] if gid=='unknown' else [r for g in h['groups'] for r in g['records']]+h['unassigned'])
        rows=sorted(rows,key=lambda r:(r['date'] or 0,r['id']),reverse=True)
        matches=[r for r in rows if q in ' '.join(str(r.get(k) or '') for k in ('identity','model_label','machine','port','kind','status','message','id')).casefold()]
        for r in matches[:2000]:
            i=r['identity']; obs=r['observations']; flags='Anomalie' if any(o['outcome']=='negative' for o in obs) else 'Alerte' if r.get('operation_warning') or any(o['outcome']=='warning' for o in obs) else 'Voir périmètre'
            if r.get('archive_conflict'): flags += ' / conflit archive'
            store.append([format_date(r['date']),r['model_label']+' / '+str(i['serial'] or i['usb_serial'] or '?'),r['kind'],r['status'],flags,len(data['shown'])]); data['shown'].append(r)
        assessment=selected['assessment'] if selected else 'Sélectionner un support pour son bilan historique.'
        status.set_text(f"{len(matches)} enregistrement(s), {len(data['shown'])} affichés. {assessment}"+(' Historique partiel : '+str(len(h['errors']))+' avertissement(s).' if h['errors'] else ''))
        detail = assessment
        if selected:
            detail += f"\n{selected['negative_records']} rapport(s) avec anomalie ; {selected['warning_records']} avec alerte."
            if selected['ambiguous_identity']: detail += '\nNuméro de série partagé entre des identités différentes ; association prudente.'
            detail += '\n\nSynthèse des essais de qualification :\n'+load_cold().cold_summary(selected)
            detail += '\n\nDernier résultat enregistré / historique par axe :'
            for axis in AXES:
                latest=selected['last_by_axis'][axis]; counts=selected['history_by_axis'][axis]
                detail += '\n'+AXIS_LABEL[axis]+' : '+(format_date(latest['date'])+' — '+latest['text'] if latest else 'non évalué')
                detail += f" | historique : {counts['negative']} anomalie(s), {counts['warning']} alerte(s), {counts['positive']} positif(s)."
        if h['errors']: detail += '\n\nAvertissements de lecture :\n'+'\n'.join(h['errors'][:50])
        view.get_buffer().set_text(detail)
    def chosen(sel):
        export_button.set_sensitive(False)
        model,it=sel.get_selected()
        if it is not None:
            n=model.get_value(it,5)
            if 0<=n<len(data['shown']):
                row=data['shown'][n]
                view.get_buffer().set_text(row_text(row))
                try:
                    load_exchange().load_qualification_exchange().make(row)
                except (ValueError,TypeError,KeyError,AttributeError,RuntimeError,OverflowError):
                    pass
                else:
                    export_button.set_sensitive(import_button.get_sensitive())
    tree.get_selection().connect('changed',chosen); combo.connect('changed',refill); search.connect('search-changed',refill)
    def done(h,error):
        if not data['alive']: return False
        import_button.set_sensitive(True)
        if error: status.set_text('Historique indisponible : '+error); return False
        data['history']=h
        previous=combo.get_active_id()
        combo.remove_all(); combo.append('all','Tous les supports')
        for g in h['groups']:
            combo.append(g['id'],support_label(g['identity'])+(' — identité ambiguë' if g['ambiguous_identity'] else ''))
        combo.append('unknown','Identité insuffisante / non regroupée')
        if not previous or not combo.set_active_id(previous): combo.set_active_id('all')
        refill(); return False
    def work():
        try: GLib.idle_add(done,load_history(root,legacy_benchmark,legacy_diagnostic),None)
        except Exception as exc: GLib.idle_add(done,None,str(exc))
    d.show_all(); threading.Thread(target=work,daemon=True).start()
    try:
        while True:
            response=d.run()
            if response not in (1,2,3): break
            try: storage_check()
            except (OSError,ValueError,RuntimeError) as exc:
                status.set_text(str(exc));continue
            if response==3:
                model,it=tree.get_selection().get_selected()
                if it is not None:
                    n=model.get_value(it,5)
                    if 0<=n<len(data['shown']):
                        exchange=load_exchange()
                        exchange.load_qualification_exchange().export_dialog(d,root,data['shown'][n],exchange)
                continue
            if response==2:
                h=data['history'] or {}; gid=combo.get_active_id()
                selected=next((g for g in h.get('groups',[]) if g['id']==gid),None)
                if selected is None: continue
                accepted=load_exchange().import_dialog(d,root,note_support=selected['identity'])
            else:
                accepted=load_exchange().import_dialog(d,root)
            if accepted:
                data['history']=None; store.clear(); data['shown']=[]
                import_button.set_sensitive(False); note_button.set_sensitive(False); export_button.set_sensitive(False)
                status.set_text('Actualisation des rapports après import…')
                threading.Thread(target=work,daemon=True).start()
    finally: data['alive']=False; d.destroy()


# Selection policy: the history is evidence, not proof of hardware identity.
WRITE_DEPLOYMENT = frozenset(('create', 'resume', 'repair'))
SEVERE_AXES = frozenset(('stability', 'qualification', 'capacity'))


def selection_assessment(history, support, action):
    """Strict match only. An incomplete/contradictory identity is not merged.

    Negative stability or qualification evidence is a reason to refuse a
    deployment write, not to diagnose a particular internal component.
    """
    if action not in WRITE_DEPLOYMENT | {'verify', 'benchmark', 'raw', 'diagnostic', 'file-diagnostic'}:
        raise ValueError('Opération de sélection inconnue.')
    i = identity_fields(support)
    key = identity_key(i)
    groups = history.get('groups') or []
    exact = next((g for g in groups if key and g.get('id') == key and g.get('identity') == i), None)
    related = 0
    def shares_serial(other):
        return any(i.get(field) and i[field] == other.get(field) for field in ('serial','usb_serial'))
    for g in groups:
        if g is not exact and shares_serial(obj(g.get('identity'))):
            related += 1
    for r in history.get('unassigned') or []:
        if shares_serial(obj(r.get('identity'))):
            related += 1
    counts = {a: {k: 0 for k in ('negative','warning','positive')} for a in AXES}
    evidence = []
    severe = False
    warning_records = 0
    if exact:
        for row in exact.get('records') or []:
            negative = [o for o in row['observations'] if o['outcome'] == 'negative']
            warning = [o for o in row['observations'] if o['outcome'] == 'warning']
            if warning or row.get('operation_warning'):
                warning_records += 1
            for a in AXES:
                for outcome in counts[a]:
                    counts[a][outcome] += any(o['axis'] == a and o['outcome'] == outcome for o in row['observations'])
            if any(o['axis'] in SEVERE_AXES for o in negative):
                severe = True
            if negative or warning or row.get('operation_warning'):
                # Preserve actual negative evidence even when many later tests pass.
                for o in negative + warning or [dict(axis=None,outcome='warning',text='Opération non aboutie.')]:
                    if len(evidence) < 12:
                        evidence.append(dict(axis=o['axis'],outcome=o['outcome'],text=o['text'],
                                             date=row.get('date'),record_id=row['id'],kind=row['kind']))
    ambiguous = bool(exact and (exact.get('ambiguous_identity') or exact.get('archive_conflict')))
    protected_partial = bool(history.get('protected_partial') or history.get('incident_partial'))
    partial = bool(history.get('partial') or history.get('errors') or protected_partial)
    anomaly = any(v['negative'] for v in counts.values())
    level = ('severe' if severe else 'anomaly' if anomaly else 'caution' if
             warning_records or partial or ambiguous or related or key is None else 'none')
    return dict(schema=1, identity=i, group=key, matched=exact is not None,
                records=len(exact.get('records',[])) if exact else 0,
                related_unassigned=related, ambiguous=ambiguous, partial=partial,
                counts=counts, warning_records=warning_records, level=level,
                incident_partial=bool(history.get('incident_partial')), protected_partial=protected_partial,
                blocked=bool((exact and severe or protected_partial) and action in WRITE_DEPLOYMENT),
                evidence=evidence, errors_count=len(history.get('errors') or []), action=action)


def selection_text(a):
    lines = []
    if a['matched']:
        lines += ['Identifiants matériels déclarés concordants : ' + str(a['records']) + ' rapport(s).']
    elif a['group'] is None:
        lines += ['Identité matérielle insuffisante : aucune association certaine.']
    else:
        lines += ['Aucun historique exactement concordant dans les archives consultées.']
    if a['ambiguous'] or a['related_unassigned']:
        lines += ['Identités ou archives ambiguës : les autres tuples ne sont pas fusionnés. Une série peut être clonée.']
    if a['partial']:
        lines += ['Historique partiel / inaccessible : ' + str(a['errors_count']) + ' erreur(s). Absence d’alerte non démontrée.']
    for axis in AXES:
        c=a['counts'][axis]
        if c['negative'] or c['warning']:
            lines += [f"{AXIS_LABEL[axis]} : {c['negative']} anomalie(s), {c['warning']} alerte(s) dans les rapports."]
    for e in a['evidence'][:6]:
        lines += [f"{format_date(e['date'])} — {e['kind']} — {e['text']} (rapport {e['record_id'][:12]})"]
    if a['level'] == 'severe':
        lines += ['Support suspect : ne pas utiliser pour un déploiement. Remplacement ou diagnostic croisé conseillé.']
    if a.get('incident_partial'):
        lines += ['Registre système des incidents partiel : aucun déploiement en écriture autorisé avant rétablissement de sa lecture.']
    elif a.get('protected_partial'):
        lines += ['Historique des tâches système partiel : aucun déploiement en écriture autorisé avant rétablissement de sa lecture.']
    elif a['blocked']:
        lines += ['Création, reprise et réparation de déploiement refusées pour ce support déclaré. Vérification RO et qualification séparée possibles.']
    lines += ['Un résultat ultérieur conforme ne supprime pas les anomalies historiques. Aucun historique ne certifie la fiabilité future.']
    return '\n'.join(lines)


def load_requalification():
    import importlib.util
    import sys
    name='mahal_requalification'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('requalification.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]


def load_incidents():
    import importlib.util
    import sys
    name='mahal_qualification_incidents'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('qualification_incidents.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]


MAX_PROTECTED_ENTRIES = 50000
PROTECTED_READ_ATTEMPTS = 3


def bounded_protected_names(dfd):
    """Bound the directory enumeration, including entries not recognized as jobs."""
    names = []
    with os.scandir(dfd) as entries:
        for entry in entries:
            if len(names) >= MAX_PROTECTED_ENTRIES:
                raise ArchiveScanLimit('Limite d’énumération du registre système atteinte.')
            names.append(entry.name)
    return sorted(names)


def read_protected_state(job_fd, owner, reserve):
    """Retry only unstable snapshots; count every read against the shared budget."""
    def signature(st):
        return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    for _ in range(PROTECTED_READ_ATTEMPTS):
        fd = os.open('state.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=job_fd)
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or
                    st.st_nlink not in (0, 1) or st.st_size > MAX_REPORT):
                raise ValueError('État de tâche non protégé ou trop volumineux.')
            if st.st_nlink == 0:
                continue  # atomic replacement unlinked the opened inode
            reserve(st.st_size+1)
            raw = f.read(st.st_size+1)
            after = os.fstat(f.fileno())
            current = os.stat('state.json', dir_fd=job_fd, follow_symlinks=False)
        if len(raw) != st.st_size or signature(st) != signature(after) or signature(after) != signature(current):
            continue
        def invalid_constant(value):
            raise ValueError('Constante JSON non finie : '+value)
        state = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_archive_fields)
        if not isinstance(state,dict):
            raise ValueError('État de tâche invalide.')
        return state
    raise ValueError('État de tâche modifié pendant les lectures ; aucune version stable confirmée.')


def protected_history(root, *, owner=0):
    """Read only root-owned immutable-by-user job records, never Documents.

    Safe to call from the privileged launcher or the unprivileged GUI. Limit
    work and report missing evidence; do not treat unreadable history as clean.
    """
    rows, errors, n = [], [], 0
    incident_errors=[]
    reserve = reserve_reader(MAX_TOTAL_BYTES)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_fd = None
    try:
        root_fd = os.open(root, flags)
        st = os.fstat(root_fd)
        if st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError('Répertoire des tâches non protégé.')
        import sys
        uid=int(Path(root).name) if Path(root).name.isdigit() else None
        incident_rows,incident_errors,incident_count=load_incidents().read_rows(sys.modules[__name__],root_fd,owner,uid,reserve,MAX_REPORTS)
        rows.extend(incident_rows);errors.extend(incident_errors);n+=incident_count
        read_rows,read_errors,read_count=load_requalification().read_rows(sys.modules[__name__],root_fd,owner,uid,reserve,max(0,MAX_REPORTS-n))
        rows.extend(read_rows);errors.extend(read_errors);n+=read_count
        rq=load_requalification()
        write_rows,write_errors,write_count=rq.load_write().read_rows(rq,sys.modules[__name__],root_fd,owner,uid,reserve,max(0,MAX_REPORTS-n))
        rows.extend(write_rows);errors.extend(write_errors);n+=write_count
        retention_rows,retention_errors,retention_count=rq.load_persistence().read_rows(rq,sys.modules[__name__],root_fd,owner,uid,reserve,max(0,MAX_REPORTS-n),write_rows)
        rows.extend(retention_rows);errors.extend(retention_errors);n+=retention_count
        decision_rows,decision_errors,decision_count=rq.load_decision().read_rows(rq,sys.modules[__name__],root_fd,owner,uid,reserve,max(0,MAX_REPORTS-n),read_rows+write_rows+retention_rows)
        rows.extend(decision_rows);errors.extend(decision_errors);n+=decision_count
        for name in bounded_protected_names(root_fd):
            if not re.fullmatch(r'[0-9a-f]{32}', name):
                continue
            n += 1
            if n > MAX_REPORTS:
                errors.append('Limite de lecture des tâches protégées atteinte.'); break
            job_fd = None
            try:
                job_fd = os.open(name, flags, dir_fd=root_fd)
                st = os.fstat(job_fd)
                if st.st_uid != owner or st.st_mode & 0o022:
                    raise ValueError('Dossier de tâche non protégé.')
                state = read_protected_state(job_fd, owner, reserve)
                mode = state.get('mode')
                kind = {'create':'creation','resume':'reprise','verify':'verification',
                        'file-diagnostic':'file-diagnostic'}.get(mode)
                if not kind:
                    raise ValueError('Mode de tâche protégée inconnu ; historique non confirmé.')
                if state.get('file_diagnostic'):
                    kind='file-diagnostic'
                record=dict(id=name,kind=kind,status=state.get('status'),started=state.get('started'),
                            updated=state.get('updated'),detail=dict(state=state))
                row=normalize(record, 'tâche protégée '+name)
                if not row:
                    raise ValueError('État de tâche protégée non interprétable.')
                row['provenance']='journal système protégé'; rows.append(row)
            except ArchiveScanLimit:
                errors.append('Limite de lecture des tâches protégées atteinte ; historique partiel.'); break
            except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as exc:
                errors.append(name+': '+str(exc))
            finally:
                if job_fd is not None:
                    os.close(job_fd)
    except FileNotFoundError as exc:
        # Only absence of the root at open time is normal on first use.
        if root_fd is not None:
            errors.append(str(exc))
    except (OSError,ValueError,ArchiveScanLimit) as exc:
        errors.append(str(exc))
    finally:
        if root_fd is not None:
            os.close(root_fd)
    rows.sort(key=lambda r:(r['date'] is not None,r['date'] or 0,r['id']),reverse=True)
    groups, unassigned=group_rows(rows)
    return dict(schema=1, groups=groups, unassigned=unassigned, partial=bool(errors), errors=errors, archive_count=n,
                incident_partial=bool(incident_errors), protected_partial=bool(errors))


def protected_launch_guard(config, support, root, *, owner=0):
    """Gate deployment writes using protected states only, not user archives.

    On a verified same declared tuple, a known target-instability alert also
    follows independent RO checks. No global proof of reliability or identity.
    """
    mode = 'repair' if config.get('repair_plan') is not None else config['mode']
    history=protected_history(root,owner=owner)
    a=selection_assessment(history,support,mode)
    if a['blocked']:
        if a.get('incident_partial'):
            raise RuntimeError('Déploiement refusé : registre système des incidents partiel ou illisible. Vérification RO possible. Aucun formatage.')
        if a.get('protected_partial'):
            raise RuntimeError('Déploiement refusé : historique des tâches système partiel ou illisible. Consulter mahal --qualification-system-history-json. Aucun formatage.')
        raise RuntimeError('Déploiement refusé : anomalie grave dans l’historique système du support. Utilise Vérifier ou un diagnostic RO. Aucun formatage.')
    # Save only a bounded summary to the immutable task configuration, never
    # feed user-editable archives to this function.
    if a['level'] != 'none':
        config['historical_assessment']=a
    if mode == 'verify' and a['level']=='severe' and a['matched']:
        group=next(g for g in history['groups'] if g['id']==a['group'])
        for row in group['records']:
            codes=set(row.get('alert_codes') or [])
            kind=next((k for k in ('unstable_target','transient_match','usb_instance_lost','usb_instance_changed','target_tree_io_error','target_raw_read_error','target_raw_write_error') if k in codes),None)
            if kind is not None:
                prior=obj(config.get('prior_read_alert'))
                if prior.get('classification') not in ('unstable_target','transient_match'):
                    config['prior_read_alert']=dict(classification=kind, source_job=row['id'], timestamp=row['date'],
                        message='Alerte historique de lecture cible non levée, tâche protégée '+row['id']+'.')
                break
    return a


def show_selection_warning(parent, reports, support, action, jobs_root):
    """Cancellable local read, off the GTK main thread; never run as root."""
    reports.require_user()
    import threading
    from gi.repository import Gtk, GLib
    d=Gtk.Dialog(title='Consultation de l’historique USB',transient_for=parent,modal=True)
    d.add_button('Annuler',Gtk.ResponseType.CANCEL)
    d.set_default_response(Gtk.ResponseType.CANCEL)
    area=d.get_content_area(); area.set_border_width(12)
    label=Gtk.Label(label='Recherche des incidents et qualifications du support sélectionné…',xalign=0)
    area.pack_start(label,False,False,6)
    spinner=Gtk.Spinner(); area.pack_start(spinner,False,False,6)
    result={'alive':True,'value':None}
    def done(value):
        if result['alive']:
            result['value']=value; d.response(Gtk.ResponseType.OK)
        return False
    def work():
        answers=[]
        for name,loader in [('Archives utilisateur',lambda:load_history(reports.documents_root(),*legacy_paths())),
                            ('Historique système protégé',lambda:protected_history(jobs_root))]:
            try:
                h=loader()
                a=selection_assessment(h,support,action)
            except Exception as exc:
                a=selection_assessment(dict(partial=True,errors=[str(exc)],
                    protected_partial=name=='Historique système protégé'),support,action)
            answers.append((name,a))
        GLib.idle_add(done,answers)
    d.show_all(); spinner.start()
    threading.Thread(target=work,daemon=True).start()
    try:
        response=d.run()
    finally:
        result['alive']=False; d.destroy()
    if response != Gtk.ResponseType.OK or result['value'] is None:
        return False
    answers=result['value']
    blocked=any(a['blocked'] for _,a in answers)
    if not any(a['level']!='none' for _,a in answers):
        return True
    text='\n\n'.join(name+'\n'+selection_text(a) for name,a in answers if a['level']!='none')
    if not blocked and action in ('benchmark','raw'):
        text+='\n\nTest de qualification uniquement sur support sauvegardé ; les écritures peuvent dégrader un support suspect. La confirmation destructive habituelle reste obligatoire.'
    message=Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.ERROR if blocked else Gtk.MessageType.WARNING,
                              buttons=Gtk.ButtonsType.OK if blocked else Gtk.ButtonsType.OK_CANCEL,
                              text='Déploiement refusé — historique USB' if blocked else 'Attention — historique USB')
    summary = ('Le déploiement normal est refusé pour ce support.' if blocked else
               'Le support présente un historique à consulter. Le contrôle sélectionné reste autorisé.')
    if any(a['level']=='severe' for _,a in answers):
        summary += '\nSupport suspect : ne pas utiliser pour un déploiement.'
    if any(a['partial'] or a['ambiguous'] for _,a in answers):
        summary += '\nHistorique partiel ou ambigu : prudence.'
    if blocked and action == 'create':
        summary += '\nUne recette exceptionnelle distincte peut être proposée par Qualification, si éligible.'
    if not blocked and action in ('benchmark','raw'):
        summary += '\nQualification uniquement ; sauvegarde et confirmation habituelles obligatoires.'
    summary += '\nUne annulation volontaire n’est pas à elle seule une panne matérielle. Un contrôle conforme ne supprime pas les incidents antérieurs.'
    message.format_secondary_text(summary)
    expander = Gtk.Expander(label='Détails des deux historiques (archives et registre protégé)')
    scroll = Gtk.ScrolledWindow()
    scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
    scroll.set_min_content_width(480)
    scroll.set_min_content_height(220)
    detail = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
    detail.get_buffer().set_text(text)
    scroll.add(detail); expander.add(scroll)
    message.get_message_area().pack_start(expander, False, False, 6)
    expander.show_all()
    message.set_default_response(Gtk.ResponseType.OK if blocked else Gtk.ResponseType.CANCEL)
    try:
        response=message.run()
    finally:
        message.destroy()
    return not blocked and response==Gtk.ResponseType.OK


def self_test():
    import tempfile
    import unittest
    from unittest.mock import patch

    class Tests(unittest.TestCase):
        def setUp(self):
            t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
            self.root=Path(t.name); (self.root/'Rapports').mkdir(); (self.root/'Benchmarks').mkdir()
            self.legacy=self.root/'legacy'; self.legacy.mkdir()
            self.support=dict(model='Test USB',capacity_bytes=1024**3,serial='SERIAL-A',usb_serial='USB-A',
                              usb_vendor_id='1234',usb_product_id='abcd',usb_port='1-1',negotiated_mbps=5000)
        def engine(self, ident='a'*32, status='success', date=100, **state):
            value=dict(mode='verify',status=status,integrity='verified',version='2.0.0-rc4-dev7',
                       metrics=dict(metadata=dict(support=dict(self.support),machine='f'*64,logical_bytes=12),
                                    counts=dict(verified_bytes=12)))
            value.update(state)
            return dict(id=ident,kind='verification',status=status,started=date,detail=dict(state=value))
        def benchmark(self, ident='b'*32, kind='benchmark-sequentiel', **data):
            d=dict(schema=2,profile='sequential',status='success',integrity=True,bytes=12,
                   disk=dict(model='Test USB',size=1024**3,serial='SERIAL-A'),
                   usb=dict(serial='USB-A',vendor_id='1234',product_id='abcd',port='1-2',speed=dict(mbps=480)),
                   volume=dict(filesystem='vfat',uuid='A1'),timestamp='2026-01-01T10:00:00+00:00')
            d.update(data)
            return dict(id=ident,kind=kind,status=d['status'],started=200,detail=d)
        def save(self, data, name, folder='Rapports'):
            p=self.root/folder/(name+'.json'); p.write_text(json.dumps(data)); return p
        def load(self): return load_history(self.root,self.legacy)
        def test_same_support_different_port_machine_filesystem_and_uuid(self):
            self.save(self.engine(),'one'); self.save(self.benchmark(),'two','Benchmarks')
            h=self.load(); self.assertEqual(len(h['groups']),1)
            g=h['groups'][0]; self.assertEqual(g['record_count'],2)
            self.assertEqual({r['port'] for r in g['records']},{'1-1','1-2'})
        def test_new_format_does_not_clear_alert(self):
            self.save(self.engine(status='error',integrity='échec — vérification incomplète',read_alert={'classification':'unstable_target'}),'bad')
            self.save(self.engine('b'*32,date=300),'later'); g=self.load()['groups'][0]
            self.assertEqual(g['negative_records'],1); self.assertIn('Anomalies historiques',g['assessment'])
            self.assertEqual(g['last_by_axis']['content']['outcome'],'positive')
            self.assertEqual(g['history_by_axis']['stability']['negative'],1)
        def test_identical_model_capacity_not_enough(self):
            self.support.update(serial=None,usb_serial=None)
            self.save(self.engine(),'one'); h=self.load(); self.assertFalse(h['groups']); self.assertEqual(len(h['unassigned']),1)
        def test_missing_vid_no_group(self):
            self.support['usb_vendor_id']=None; self.save(self.engine(),'one'); self.assertEqual(len(self.load()['unassigned']),1)
        def test_placeholder_serial_no_group(self):
            self.support.update(serial='0000000000',usb_serial='unknown'); self.save(self.engine(),'one'); self.assertFalse(self.load()['groups'])
        def test_same_serial_conflicting_capacity_not_merged(self):
            self.save(self.engine(),'one'); self.support['capacity_bytes']+=512; self.save(self.engine('c'*32),'two')
            h=self.load(); self.assertEqual(len(h['groups']),2); self.assertTrue(all(g['ambiguous_identity'] for g in h['groups']))
        def test_missing_serial_is_not_wildcard(self):
            self.save(self.engine(),'one'); self.support['usb_serial']=None; self.save(self.engine('c'*32),'two')
            self.assertEqual(len(self.load()['groups']),2)
        def test_two_different_serials_not_merged(self):
            self.save(self.engine(),'one'); self.support.update(serial='SERIAL-B',usb_serial='USB-B'); self.save(self.engine('c'*32),'two')
            h=self.load(); self.assertEqual(len(h['groups']),2); self.assertFalse(any(g['ambiguous_identity'] for g in h['groups']))
        def test_fat_success_not_content_success(self):
            r=normalize(self.engine(status='error',integrity='non contrôlée',fat_check={'status':'clean'}),'x')
            self.assertTrue(any(o['axis']=='filesystem' and o['outcome']=='positive' for o in r['observations']))
            self.assertFalse(any(o['axis']=='content' and o['outcome']=='positive' for o in r['observations']))
        def test_source_instability_not_target_defect(self):
            r=normalize(self.engine(status='error',integrity='non contrôlée',read_alert={'classification':'unstable_source'}),'x')
            self.assertFalse(any(o['axis']=='stability' and o['outcome']=='negative' for o in r['observations']))
            self.assertIn('unstable_source',r['alert_codes'])
        def test_targeted_success_not_global(self):
            r=normalize(self.engine(integrity='contrôle ciblé conforme',file_diagnostic=dict(status='completed',verdict='conforming',reference=dict(path='test.dat',expected_bytes=8))),'x')
            self.assertIn('un fichier',r['scope']); self.assertIn('pas de validation globale',r['observations'][0]['text'])
            self.assertFalse(any(o['axis']=='boot' for o in r['observations']))
        def test_benchmark_loss_with_success_code(self):
            r=normalize(self.benchmark(integrity=False),'x'); self.assertEqual(r['observations'][0]['outcome'],'negative')
        def test_f3_loss_even_if_return_success(self):
            r=normalize(self.benchmark(kind='integrite-f3',profile='f3-free-space',integrity=True,lost_bytes=512),'x')
            self.assertEqual(r['observations'][0]['outcome'],'negative')
        def test_raw_partial_not_positive(self):
            r=normalize(self.benchmark(kind='integrite-bloc',profile='raw-full',verified_bytes=1,written_bytes=12,lost_bytes=0,sync_ok=True),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_raw_full_scope_not_capacity(self):
            r=normalize(self.benchmark(kind='integrite-bloc',profile='raw-full',bytes=1024**3,verified_bytes=1024**3,written_bytes=1024**3,lost_bytes=0,sync_ok=True,ok_bytes=1024**3,sector_bytes=512,mismatched_sectors=0,verdict='no_anomaly'),'x')
            self.assertEqual(r['observations'][0]['outcome'],'positive'); self.assertFalse(any(o['axis']=='capacity' for o in r['observations']))
        def test_f3_incomplete_coverage_not_positive(self):
            r=normalize(self.benchmark(kind='integrite-f3',profile='f3-free-space',bytes=512,verified_bytes=512,written_bytes=512,lost_bytes=0,free_before_bytes=1024,coverage_tolerance_bytes=16,free_after_write_bytes=512),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_f3_complete_coverage_positive_limited(self):
            r=normalize(self.f3_evidence_fixture(),'x')
            self.assertEqual(r['observations'][0]['outcome'],'positive'); self.assertEqual(r['scope'],'espace libre du volume')
        def f3_evidence_fixture(self, **kw):
            output='\n'.join(f'{key}: test ({n} sectors)' for key,n in zip(('Data OK','Data LOST','Corrupted','Slightly changed','Overwritten'),(2,0,0,0,0)))+'\n'
            data=dict(profile='f3-free-space',bytes=1024,verified_bytes=1024,written_bytes=1024,lost_bytes=0,ok_bytes=1024,corrupted_bytes=0,changed_bytes=0,overwritten_bytes=0,free_before_bytes=1024,coverage_tolerance_bytes=16,free_after_write_bytes=0,cache_drop_requested=False,f3write_exit=0,f3read_exit=0,verdict='no_anomaly_in_tested_space',f3read_output_tail=output)
            data.update(kw)
            return self.benchmark(kind='integrite-f3',**data)
        def test_f3_no_original_counters_not_positive(self):
            r=normalize(self.f3_evidence_fixture(f3read_output_tail=''),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_f3_original_loss_overrides_claimed_success(self):
            output='Data OK: test (1 sectors)\nData LOST: test (1 sectors)\nCorrupted: test (1 sectors)\nSlightly changed: test (0 sectors)\nOverwritten: test (0 sectors)\n'
            r=normalize(self.f3_evidence_fixture(f3read_output_tail=output),'x')
            self.assertEqual(r['observations'][0]['outcome'],'negative')
            self.assertEqual(r['f3_reparsed_counters']['lost_bytes'],512)
        def test_f3_wrong_archived_counters_not_positive(self):
            r=normalize(self.f3_evidence_fixture(ok_bytes=512),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_f3_nonzero_or_false_exit_not_positive(self):
            for kw in (dict(f3read_exit=2),dict(f3write_exit=1),dict(f3read_exit=False)):
                r=normalize(self.f3_evidence_fixture(**kw),'x')
                self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_f3_explicit_sync_failure_overrides_cache_hint(self):
            r=normalize(self.f3_evidence_fixture(sync_confirmed=False,cache_drop_requested=True),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_f3_cold_requires_complete_transition(self):
            t=dict(ok=True,unmounted=True,flush_confirmed=True,mounted_ro=True,fsck_exit=0,initial_mount='1',final_mount='2')
            data=dict(protocol='f3-cold-v1',cold_transition=t,reconnect_manifest=dict(sync_confirmed=True),sync_confirmed=True)
            good=normalize(self.f3_evidence_fixture(**data),'x')
            self.assertTrue(any(o['axis']=='qualification' and o['outcome']=='positive' for o in good['observations']))
            for bad in (dict(t,ok=False),dict(t,final_mount='1'),dict(t,mounted_ro=False)):
                r=normalize(self.f3_evidence_fixture(**dict(data,cold_transition=bad)),'x')
                self.assertFalse(any(o['axis']=='qualification' and o['outcome']=='positive' for o in r['observations']))
        def test_raw_inconsistent_counters_not_positive(self):
            r=normalize(self.benchmark(kind='integrite-bloc',profile='raw-full',bytes=1024**3,verified_bytes=1024**3,written_bytes=1024**3,lost_bytes=0,sync_ok=True,ok_bytes=1024**3-512,sector_bytes=512,mismatched_sectors=1,verdict='no_anomaly'),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_raw_claim_smaller_than_capacity_not_positive(self):
            r=normalize(self.benchmark(kind='integrite-bloc',profile='raw-full',verified_bytes=12,written_bytes=12,lost_bytes=0,sync_ok=True),'x')
            self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_copied_archive_dedup(self):
            a=self.engine(); self.save(a,'one'); self.save(a,'copy','Benchmarks')
            g=self.load()['groups'][0]; self.assertEqual(g['record_count'],1); self.assertEqual(len(g['records'][0]['sources']),2)
        def test_contradictory_same_id_preserves_negative(self):
            self.save(self.engine(),'one'); self.save(self.engine(status='error',integrity='échec — vérification complète'),'two')
            h=self.load(); g=h['groups'][0]; self.assertTrue(h['partial']); self.assertTrue(g['archive_conflict']); self.assertEqual(g['negative_records'],1)
        def test_legacy_raw_duplicate(self):
            b=self.benchmark(); self.save(b,'wrapped','Benchmarks'); (self.legacy/'raw.json').write_text(json.dumps(b['detail']))
            g=self.load()['groups'][0]; self.assertEqual(g['record_count'],1); self.assertEqual(len(g['records'][0]['sources']),2)
        def test_legacy_raw_unwrapped(self):
            (self.legacy/'raw.json').write_text(json.dumps(self.benchmark()['detail'])); h=self.load()
            self.assertEqual(h['groups'][0]['record_count'],1); self.assertTrue(h['groups'][0]['records'][0]['id'].startswith('ancien-'))
        def test_bad_archive_and_symlink_not_read(self):
            self.save(self.engine(),'ok'); (self.root/'Rapports'/'bad.json').write_text('{'); (self.root/'Rapports'/'link.json').symlink_to(self.root/'Rapports'/'ok.json')
            h=self.load(); self.assertEqual(len(h['errors']),2); self.assertEqual(h['groups'][0]['record_count'],1)
        def test_fifo_refused_without_blocking(self):
            os.mkfifo(self.root/'Rapports'/'fifo.json'); self.assertTrue(self.load()['partial'])
        def test_limit_reported(self):
            self.save(self.engine(),'a'); self.save(self.engine('c'*32),'b')
            with patch.dict(globals(),MAX_REPORTS=1): self.assertTrue(self.load()['partial'])
        def test_partial_bytes_budget_reported(self):
            self.save(self.engine(),'a'); self.save(self.engine('c'*32),'b')
            with patch.dict(globals(),MAX_TOTAL_BYTES=1): self.assertTrue(self.load()['partial'])
        def test_invalid_archive_consumes_budget(self):
            folder=self.root/'Rapports'
            (folder/'a.json').write_bytes(b'{' + b' '*40)
            self.save(self.engine(),'z')
            with patch.dict(globals(),MAX_TOTAL_BYTES=42):
                h=self.load()
            self.assertTrue(h['partial']); self.assertFalse(h['groups'])
            self.assertEqual(len(h['errors']),2)
        def test_invalid_import_consumes_budget(self):
            folder=self.root/'Imports USB'; folder.mkdir(exist_ok=True)
            (folder/'a.json').write_bytes(b'{' + b' '*40)
            (folder/'b.json').write_bytes(b'{}')
            with patch.dict(globals(),MAX_TOTAL_BYTES=42):
                h=self.load()
            self.assertTrue(h['partial']); self.assertEqual(len(h['errors']),2)
        def test_invalid_normalization_consumes_budget(self):
            folder=self.root/'Rapports'
            bad=b'{"kind":"creation","status":"success","id":"invalid"}'
            (folder/'a.json').write_bytes(bad)
            self.save(self.engine(),'z')
            with patch.dict(globals(),MAX_TOTAL_BYTES=len(bad)+1):
                h=self.load()
            self.assertTrue(h['partial']); self.assertFalse(h['groups'])
            self.assertEqual(len(h['errors']),2)
        def test_duplicate_archive_field_refused(self):
            p=self.root/'Rapports'/'bad.json'
            p.write_bytes(b'{"status":"error","status":"success"}')
            with self.assertRaisesRegex(ValueError,'dupliqué'): read_archive(p)
            self.assertTrue(self.load()['partial'])
        def test_protected_read_budget_no_partial_success_claim(self):
            root,job=self.protected_fixture(read_alert={'classification':'unstable_target'})
            with patch.dict(globals(),MAX_TOTAL_BYTES=1):
                h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['partial']); self.assertFalse(h['groups'])
            self.assertIn('Limite de lecture',h['errors'][0])
        def test_read_only_archives(self):
            p=self.save(self.engine(),'one'); before=p.read_bytes(),p.stat().st_mtime_ns
            self.load(); self.assertEqual((p.read_bytes(),p.stat().st_mtime_ns),before)
        def test_interruption_without_identity_not_invented(self):
            r=normalize(dict(id='a'*32,kind='benchmark-sequentiel',status='interrupted',model='Test USB',detail={}), 'x')
            self.assertIsNone(r['group']); self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_metadata_diagnostic_no_health_verdict(self):
            d=self.benchmark()['detail']; d['identity']=d.pop('disk'); d['volumes']=[]
            r=normalize(dict(id='a'*32,kind='diagnostic',status='success',detail=d),'x')
            self.assertEqual(r['observations'],[]); self.assertIsNotNone(r['group'])
        def test_prior_alert_retained_in_conforming_report(self):
            r=normalize(self.engine(prior_read_alert={'classification':'transient_match'}),'x')
            self.assertTrue(any(o['outcome']=='negative' for o in r['observations']))
        def test_unknown_date_no_claim_latest(self):
            e=self.engine(date=None); self.save(e,'one'); self.assertIsNone(self.load()['groups'][0]['last_by_axis']['content'])
        def test_json_serializable_and_unicode(self):
            self.support['model']='Clé de test'; self.save(self.engine(),'one'); json.dumps(self.load(),ensure_ascii=False,allow_nan=False)
        def test_state_initial_support_retained(self):
            r=normalize(self.engine(status='interrupted',integrity='non contrôlée',metrics={},initial_support=self.support),'x')
            self.assertIsNotNone(r['group']); self.assertEqual(r['identity_basis'],'sélection initiale')
        def test_benchmark_selection_support_retained(self):
            r=normalize(self.benchmark(status='interrupted',integrity=None,disk={},usb={},support=self.support,identity_basis='sélection initiale'),'x')
            self.assertIsNotNone(r['group']); self.assertEqual(r['observations'][0]['outcome'],'warning')
        def test_selection_clean_no_certificate(self):
            self.save(self.engine(),'one')
            a=selection_assessment(self.load(),self.support,'create')
            self.assertEqual(a['level'],'none'); self.assertFalse(a['blocked']); self.assertTrue(a['matched'])
            self.assertIn('ne certifie',selection_text(a))
        def test_selection_stability_survives_later_success(self):
            self.save(self.engine(status='error',integrity='échec',read_alert={'classification':'unstable_target'}),'bad')
            self.save(self.engine('b'*32,date=300),'ok')
            a=selection_assessment(self.load(),dict(self.support,usb_port='2-3'),'resume')
            self.assertTrue(a['blocked']); self.assertEqual(a['counts']['stability']['negative'],1)
        def test_selection_stable_content_only_warning(self):
            self.save(self.engine(status='error',integrity='échec — vérification complète'),'bad')
            a=selection_assessment(self.load(),self.support,'repair'); self.assertEqual(a['level'],'anomaly'); self.assertFalse(a['blocked'])
        def test_selection_fat_only_warning(self):
            self.save(self.engine(status='error',integrity='non contrôlée',fat_check={'status':'anomaly'}),'bad')
            a=selection_assessment(self.load(),self.support,'resume'); self.assertEqual(a['level'],'anomaly'); self.assertFalse(a['blocked'])
        def test_selection_source_not_target(self):
            self.save(self.engine(status='error',integrity='non contrôlée',read_alert={'classification':'unstable_source'}),'bad')
            a=selection_assessment(self.load(),self.support,'create'); self.assertEqual(a['level'],'caution'); self.assertFalse(a['blocked'])
        def test_selection_benchmark_corruption_blocks_deployment(self):
            self.save(self.benchmark(integrity=False),'bad')
            h=self.load()
            for action in ('create','resume','repair'):
                self.assertTrue(selection_assessment(h,self.support,action)['blocked'])
            for action in ('verify','diagnostic','file-diagnostic','benchmark','raw'):
                a=selection_assessment(h,self.support,action); self.assertFalse(a['blocked']); self.assertEqual(a['level'],'severe')
        def test_selection_different_serial_not_matched(self):
            self.save(self.benchmark(integrity=False),'bad')
            a=selection_assessment(self.load(),dict(self.support,serial='SERIAL-B',usb_serial='USB-B'),'create')
            self.assertFalse(a['matched']); self.assertFalse(a['blocked']); self.assertEqual(a['level'],'none')
        def test_selection_shared_serial_different_capacity(self):
            self.save(self.benchmark(integrity=False),'bad')
            a=selection_assessment(self.load(),dict(self.support,capacity_bytes=1024**3+512),'create')
            self.assertFalse(a['matched']); self.assertFalse(a['blocked']); self.assertEqual(a['level'],'caution')
        def test_selection_missing_identity_is_not_wildcard(self):
            self.save(self.benchmark(integrity=False),'bad')
            a=selection_assessment(self.load(),dict(self.support,usb_vendor_id=None),'create')
            self.assertIsNone(a['group']); self.assertFalse(a['blocked']); self.assertEqual(a['level'],'caution')
        def test_selection_partial_history(self):
            (self.root/'Rapports'/'bad.json').write_text('{')
            a=selection_assessment(self.load(),self.support,'create'); self.assertTrue(a['partial']); self.assertEqual(a['level'],'caution')
        def test_selection_cancelled_operation(self):
            self.save(self.engine(status='cancelled',integrity='non contrôlée'),'one')
            a=selection_assessment(self.load(),self.support,'resume'); self.assertEqual(a['level'],'caution'); self.assertFalse(a['blocked'])
        def protected_fixture(self, **state):
            root=self.root/'jobs'; root.mkdir(mode=0o700,exist_ok=True)
            job=root/('a'*32); job.mkdir(mode=0o700,exist_ok=True)
            s=self.engine(status='error',integrity='échec',**state)['detail']['state']
            (job/'state.json').write_text(json.dumps(s)); (job/'state.json').chmod(0o600)
            return root, job
        def test_requalification_protected_reads_no_lift_and_ro_inheritance(self):
            rq=load_requalification()
            root=self.root/'1000';root.mkdir(mode=0o700)
            folder=root/rq.FOLDER;folder.mkdir(mode=0o700)
            i=identity_fields(self.support)
            a=dict(schema=1,type=rq.TYPE,id='a'*32,uid=1000,identity=i,machine='b'*64,
                   boot_id='12345678-1234-1234-1234-123456789abc',port='2-1',diskseq='7',kernel='test',version='test',
                   capacity_bytes=i['capacity_bytes'],sector_bytes=512,started=10.,finished=11.,status='error',
                   read_bytes=0,sha256=None,code='read_io',message='test')
            rows=[a,dict(a,id='b'*32,started=20.,finished=21.,status='complete',code=None,
                         read_bytes=i['capacity_bytes'],sha256='c'*64,diskseq='8'),
                  dict(a,id='c'*32,started=30.,finished=31.,status='complete',code=None,
                       read_bytes=i['capacity_bytes'],sha256='c'*64,diskseq='9',port='2-2')]
            for record in rows:
                p=folder/(record['id']+'.json');p.write_bytes(rq.canonical(record));p.chmod(0o600)
            h=protected_history(root,owner=os.getuid())
            self.assertFalse(h['protected_partial']);self.assertEqual(h['archive_count'],3)
            result=rq.assessment(__import__('sys').modules[__name__],h,i)
            self.assertEqual(result['status'],'matching_two_reads');self.assertFalse(result['write_authorization'])
            for cfg in (dict(mode='create'),dict(mode='resume'),dict(mode='resume',repair_plan={})):
                with self.assertRaisesRegex(RuntimeError,'Déploiement refusé'):
                    protected_launch_guard(cfg,self.support,root,owner=os.getuid())
            cfg=dict(mode='verify');self.assertFalse(protected_launch_guard(cfg,self.support,root,owner=os.getuid())['blocked'])
            self.assertEqual(cfg['prior_read_alert']['classification'],'target_raw_read_error')
            self.assertFalse(protected_launch_guard(dict(mode='resume'),dict(self.support,serial='SERIAL-B',usb_serial='USB-B'),root,owner=os.getuid())['blocked'])
            p=folder/('c'*32+'.json');before=p.read_bytes();p.chmod(0o666)
            h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['protected_partial']);self.assertEqual(p.read_bytes(),before)
            self.assertEqual(rq.assessment(__import__('sys').modules[__name__],h,i)['status'],'history_partial')

        def test_usb_incident_protected_gate_and_ro_alert(self):
            for kind in ('usb_instance_lost','usb_instance_changed','target_tree_io_error'):
                with self.subTest(kind=kind):
                    root,_=self.protected_fixture(usb_incident=dict(schema=1,classification=kind,error_side='target'))
                    for cfg in (dict(mode='create'),dict(mode='resume'),dict(mode='resume',repair_plan={})):
                        with self.assertRaisesRegex(RuntimeError,'Déploiement refusé'):
                            protected_launch_guard(cfg,self.support,root,owner=os.getuid())
                    cfg=dict(mode='verify');a=protected_launch_guard(cfg,self.support,root,owner=os.getuid())
                    self.assertFalse(a['blocked']);self.assertEqual(cfg['prior_read_alert']['classification'],kind)
                    self.assertEqual(a['counts']['stability']['negative'],1)
                    other=dict(self.support,serial='SERIAL-B',usb_serial='USB-B')
                    self.assertFalse(protected_launch_guard(dict(mode='resume'),other,root,owner=os.getuid())['blocked'])

        def test_usb_incident_warning_not_false_content_conflict(self):
            r=normalize(self.engine(status='error',integrity='non contrôlée',
                usb_incident=dict(schema=1,classification='target_tree_unavailable')),'x')
            self.assertIn('target_tree_unavailable',r['alert_codes'])
            self.assertFalse(any(o['outcome']=='negative' for o in r['observations']))

        def test_usb_incident_negative_retained_after_success(self):
            self.save(self.engine(status='error',integrity='non contrôlée',
                usb_incident=dict(schema=1,classification='usb_instance_lost')),'bad')
            self.save(self.engine('b'*32,date=300),'later')
            a=selection_assessment(self.load(),self.support,'resume')
            self.assertTrue(a['blocked']);self.assertEqual(a['counts']['stability']['negative'],1)

        def test_protected_target_instability_refuses_deployment(self):
            root,_=self.protected_fixture(read_alert={'classification':'unstable_target'})
            for mode in ('create','resume'):
                with self.assertRaisesRegex(RuntimeError,'Déploiement refusé'):
                    protected_launch_guard(dict(mode=mode),self.support,root,owner=os.getuid())
        def test_protected_ro_preserves_alert(self):
            root,_=self.protected_fixture(read_alert={'classification':'transient_match'})
            cfg=dict(mode='verify'); a=protected_launch_guard(cfg,self.support,root,owner=os.getuid())
            self.assertFalse(a['blocked']); self.assertEqual(cfg['prior_read_alert']['classification'],'transient_match')
            self.assertEqual(cfg['prior_read_alert']['source_job'],'a'*32)
        def test_protected_prior_target_not_overwritten(self):
            root,_=self.protected_fixture(read_alert={'classification':'transient_match'})
            prior={'classification':'unstable_target','message':'old'}
            cfg=dict(mode='verify',prior_read_alert=prior.copy())
            protected_launch_guard(cfg,self.support,root,owner=os.getuid()); self.assertEqual(cfg['prior_read_alert'],prior)
        def test_protected_no_user_archive_authority(self):
            self.save(self.benchmark(integrity=False),'bad')
            root=self.root/'jobs'; root.mkdir(mode=0o700)
            cfg=dict(mode='create'); a=protected_launch_guard(cfg,self.support,root,owner=os.getuid())
            self.assertFalse(a['blocked']); self.assertNotIn('prior_read_alert',cfg)
        def test_protected_wrong_owner_or_writeable_rejected(self):
            root,job=self.protected_fixture(read_alert={'classification':'unstable_target'})
            (job/'state.json').chmod(0o666)
            h=protected_history(root,owner=os.getuid()); self.assertTrue(h['partial']); self.assertFalse(h['groups'])
        def test_protected_symlink_not_read(self):
            root,job=self.protected_fixture(read_alert={'classification':'unstable_target'})
            outside=self.root/'outside.json'; (job/'state.json').rename(outside); (job/'state.json').symlink_to(outside)
            h=protected_history(root,owner=os.getuid()); self.assertTrue(h['partial']); self.assertFalse(h['groups'])
        def test_protected_ambiguous_other_tuple_not_merged(self):
            root,_=self.protected_fixture(read_alert={'classification':'unstable_target'})
            cfg=dict(mode='create'); a=protected_launch_guard(cfg,dict(self.support,capacity_bytes=1024**3+512),root,owner=os.getuid())
            self.assertFalse(a['blocked']); self.assertFalse(a['matched']); self.assertEqual(a['level'],'caution')
        def test_protected_repair_refused(self):
            root,_=self.protected_fixture(read_alert={'classification':'unstable_target'})
            with self.assertRaisesRegex(RuntimeError,'Déploiement refusé'):
                protected_launch_guard(dict(mode='resume',repair_plan={}),self.support,root,owner=os.getuid())
        def test_system_partial_blocks_all_deployment_modes(self):
            root,job=self.protected_fixture()
            (job/'state.json').write_text('{')
            h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['protected_partial']);self.assertFalse(h['incident_partial'])
            for config in (dict(mode='create'),dict(mode='resume'),dict(mode='resume',repair_plan={})):
                with self.assertRaisesRegex(RuntimeError,'tâches système'):
                    protected_launch_guard(config,self.support,root,owner=os.getuid())
            for action in ('verify','file-diagnostic','diagnostic','benchmark','raw'):
                a=selection_assessment(h,self.support,action)
                self.assertFalse(a['blocked']);self.assertTrue(a['protected_partial'])
            cfg=dict(mode='verify');protected_launch_guard(cfg,self.support,root,owner=os.getuid())
            self.assertTrue(cfg['historical_assessment']['protected_partial'])

        def test_system_root_invalid_is_not_first_use(self):
            root=self.root/'jobs';root.mkdir();root.chmod(0o777)
            h=protected_history(root,owner=os.getuid());self.assertTrue(h['protected_partial'])
            self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])
            root.chmod(0o700)
            self.assertFalse(protected_history(root,owner=os.getuid())['protected_partial'])

        def test_system_root_access_error_blocks(self):
            root=self.root/'jobs';root.mkdir()
            with patch.object(os,'open',side_effect=PermissionError('denied')):
                h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['protected_partial'])
            self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])

        def test_system_missing_job_state_not_first_use(self):
            root,job=self.protected_fixture();(job/'state.json').unlink()
            h=protected_history(root,owner=os.getuid());self.assertTrue(h['protected_partial'])
            self.assertTrue(selection_assessment(h,self.support,'resume')['blocked'])

        def test_system_unknown_mode_not_silently_discarded(self):
            for mode in (None,'unknown'):
                root,_=self.protected_fixture(mode=mode)
                h=protected_history(root,owner=os.getuid());self.assertTrue(h['protected_partial'])
                self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])

        def test_system_budget_blocks_write(self):
            root,_=self.protected_fixture()
            with patch.dict(globals(),MAX_TOTAL_BYTES=1):
                h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['protected_partial']);self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])
            self.assertFalse(selection_assessment(h,self.support,'verify')['blocked'])

        def test_system_entry_limit_counts_non_job_names(self):
            root,_=self.protected_fixture()
            for i in range(3): (root/('ignore'+str(i))).touch()
            with patch.dict(globals(),MAX_PROTECTED_ENTRIES=2):
                h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['protected_partial']);self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])

        def test_system_incident_entry_limit_counts_non_receipts(self):
            root,_=self.protected_fixture();folder=root/'qualification-incidents';folder.mkdir(mode=0o700)
            for i in range(3): (folder/('ignore'+str(i))).touch()
            with patch.dict(globals(),MAX_PROTECTED_ENTRIES=2):
                h=protected_history(root,owner=os.getuid())
            self.assertTrue(h['incident_partial']);self.assertTrue(h['protected_partial'])
            self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])

        def test_system_stable_state_retry_after_atomic_replace(self):
            root,job=self.protected_fixture();p=job/'state.json';original=p.read_bytes();calls=[]
            replacement=dict(json.loads(original),read_alert={'classification':'unstable_target'})
            def reserve(size):
                calls.append(size)
                if len(calls)==1:
                    temp=job/'next';temp.write_text(json.dumps(replacement));temp.chmod(0o600);os.replace(temp,p)
            fd=os.open(job,os.O_RDONLY|os.O_DIRECTORY)
            try: state=read_protected_state(fd,os.getuid(),reserve)
            finally: os.close(fd)
            self.assertEqual(state,replacement);self.assertEqual(len(calls),2)
            self.assertEqual(calls[0],len(original)+1);self.assertEqual(calls[1],p.stat().st_size+1)

        def test_system_continuous_replacement_is_bounded(self):
            root,job=self.protected_fixture();p=job/'state.json';calls=[]
            def reserve(size):
                calls.append(size);temp=job/'next';temp.write_bytes(p.read_bytes());temp.chmod(0o600);os.replace(temp,p)
            fd=os.open(job,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with self.assertRaisesRegex(ValueError,'aucune version stable'): read_protected_state(fd,os.getuid(),reserve)
            finally: os.close(fd)
            self.assertEqual(len(calls),PROTECTED_READ_ATTEMPTS)

        def test_system_retry_consumes_shared_budget(self):
            root,job=self.protected_fixture();p=job/'state.json';budget=reserve_reader(p.stat().st_size+1)
            def reserve(size):
                budget(size);temp=job/'next';temp.write_bytes(p.read_bytes());temp.chmod(0o600);os.replace(temp,p)
            fd=os.open(job,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with self.assertRaises(ArchiveScanLimit): read_protected_state(fd,os.getuid(),reserve)
            finally: os.close(fd)

        def test_system_nonfinite_not_silently_normalized(self):
            root,job=self.protected_fixture();(job/'state.json').write_text('{"mode":"verify","status":"success","value":NaN}')
            h=protected_history(root,owner=os.getuid());self.assertTrue(h['protected_partial'])
            self.assertTrue(selection_assessment(h,self.support,'create')['blocked'])

        def test_system_partial_keeps_known_negative_and_does_not_change_archive(self):
            root,job=self.protected_fixture(read_alert={'classification':'unstable_target'})
            (root/('b'*32)).mkdir();p=job/'state.json';before=p.read_bytes(),p.stat().st_mtime_ns
            h=protected_history(root,owner=os.getuid());a=selection_assessment(h,self.support,'verify')
            self.assertEqual(a['level'],'severe');self.assertTrue(a['protected_partial']);self.assertFalse(a['blocked'])
            self.assertEqual((p.read_bytes(),p.stat().st_mtime_ns),before)

        def test_system_partial_policy_does_not_block_local_partial(self):
            a=selection_assessment(dict(partial=True,errors=['bad user archive']),self.support,'create')
            self.assertEqual(a['level'],'caution');self.assertFalse(a['blocked']);self.assertFalse(a['protected_partial'])
            b=selection_assessment(dict(partial=True,protected_partial=True,errors=['bad system archive']),self.support,'create')
            self.assertTrue(b['blocked']);self.assertIn('Historique des tâches système',selection_text(b))

        def test_protected_missing_history_is_normal_first_use(self):
            a=protected_launch_guard(dict(mode='create'),self.support,self.root/'absent',owner=os.getuid())
            self.assertEqual(a['level'],'none'); self.assertFalse(a['partial'])
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(self_test())

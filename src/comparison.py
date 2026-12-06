"""Read-only performance history for Mahal (GPL-3.0-only).
Archive reports are user data, never privileged instructions. No disk I/O
benchmark is started here. Missing, partial and incompatible data stay visible.
"""
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import threading

MIB = 2 ** 20
MAX_REPORT = 32 * MIB
MAX_FILES = 20000
MAX_TOTAL_BYTES = 512 * MIB
STATUS = {'success': 'Réussi', 'error': 'Échec', 'interrupted': 'Interrompu',
          'cancelled': 'Annulé', 'running': 'En cours', 'paused': 'En pause', 'queued': 'En attente'}
KINDS = {'sequential': 'Gros fichier', 'prolonged': 'Prolongé', 'small-files': 'Petits fichiers',
         'f3-free-space': 'Intégrité F3', 'raw-full': 'Intégrité disque entier', 'creation': 'Création', 'reprise': 'Reprise', 'verification': 'Vérification', 'benchmark': 'Benchmark'}
ENGINE_MODES = {'creation': 'create', 'reprise': 'resume', 'verification': 'verify'}


def obj(value):
    return value if isinstance(value, dict) else {}


def text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def number(value):
    if type(value) not in (int, float):
        return None
    try:
        x = float(value)
        return x if math.isfinite(x) and 0 <= x <= 1e30 else None
    except (ValueError, OverflowError):
        return None


def integer(value):
    return value if type(value) is int and 0 <= value <= 2**63-1 else None


def value_label(value):
    return str(value) if value is not None else '—'


def numeric(value, scale=1, unit=''):
    n = number(value)
    return '—' if n is None else f'{n/scale:.2f}{unit}'


def date_value(value):
    try:
        if isinstance(value, str):
            value = dt.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
        v = number(value)
        return v if v is not None and v < 253402214400 else None
    except (ValueError, OverflowError, OSError):
        return None


def date_label(value):
    try:
        return dt.datetime.fromtimestamp(value).strftime('%Y-%m-%d %H:%M:%S') if value is not None else '—'
    except (ValueError, OverflowError, OSError):
        return '—'


def sha(value):
    return value.lower() if isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{64}', value) else None


def base_row(record, source):
    return dict(id=record.get('id'), source=str(source), date=date_value(record.get('started')),
                status=text(record.get('status')) or 'inconnu', model=text(record.get('model')),
                kind=record.get('kind'), iso=text(record.get('iso')), serial=None,
                capacity=None, filesystem=None, port=None, controller=None, usb_mbps=None,
                version=None, kernel=None, machine=None, size=None, files=None,
                write=None, read=None, write_files_s=None, read_files_s=None, read_method=None,
                write_method=None, elapsed=None, integrity=None, cleanup=None, latencies={},
                note=text(record.get('message')), cohort=None, block=None, options=None,
                iso_sha256=None, written=None, retained=None, pause=None, archive_fingerprint=None)


def normalize_benchmark(record, data, source):
    row = base_row(record, source)
    disk, usb, vol = (obj(data.get(k)) for k in ('disk', 'usb', 'volume'))
    env, w, r = (obj(data.get(k)) for k in ('environment', 'write', 'read'))
    size = integer(data.get('bytes'))
    profile = text(data.get('profile'))
    if not profile and size is not None:
        # Old DEV4 reports had no profile field. Infer only the known legacy sizes.
        if size in (64*MIB, 256*MIB, 1024*MIB, 2048*MIB):
            profile = 'sequential'
    kind = profile if profile in ('sequential', 'prolonged', 'small-files') else 'benchmark'
    mode, method = text(r.get('mode')), text(w.get('mode'))
    wr, rd = number(w.get('mib_s')), number(r.get('mib_s'))
    integrity = data.get('integrity') if type(data.get('integrity')) is bool else None
    status = row['status']
    if status == 'success' and data.get('status') != 'success':
        status = 'inconnu'
    row.update(status=status, kind=kind, size=size, files=integer(data.get('files')),
               model=text(disk.get('model')) or row['model'] or text(usb.get('product')),
               serial=text(disk.get('serial')) or text(usb.get('serial')),
               capacity=integer(disk.get('size')), port=text(usb.get('port')),
               controller=text(usb.get('controller')), usb_mbps=number(obj(usb.get('speed')).get('mbps')),
               filesystem=text(vol.get('filesystem')), version=text(data.get('mahal_version')),
               kernel=text(env.get('kernel')), machine=sha(env.get('machine')),
               write=wr*MIB if wr is not None else None, read=rd*MIB if rd is not None else None,
               read_method=mode, write_method=method, integrity=integrity, cleanup=text(data.get('cleanup')),
               write_files_s=number(w.get('files_s')), read_files_s=number(r.get('files_s')),
               latencies={k: {p: number(obj(v).get(p)) for p in ('mean_ms','p50_ms','p95_ms','p99_ms','max_ms')}
                          for k,v in obj(data.get('latencies')).items() if k in ('write_file','fsync_file','read_verify_file')},
               options=[vol.get('mount_options'),vol.get('super_options')])
    ws, rs = number(w.get('seconds')), number(r.get('seconds'))
    if ws is not None and rs is not None:
        row['elapsed'] = ws + rs  # write + read, not whole job runtime
    if row['date'] is None:
        row['date'] = date_value(data.get('timestamp'))
    if text(data.get('timestamp')) and size and disk and integrity is True:
        row['archive_fingerprint'] = hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()
    # Match workload and protocol, not the tested variable (port, filesystem,
    # key). Unknown version or read/write method cannot form a ranked cohort.
    protocol = None
    if kind in ('sequential','prolonged') and method == 'buffered+fsync' and mode in ('direct','buffered'):
        window = integer(w.get('sync_window_bytes'))
        if window and size and sha(w.get('sha256')) and sha(w.get('sha256')) == sha(r.get('sha256')):
            protocol = (window, data.get('cache_drop_requested') if type(data.get('cache_drop_requested')) is bool else None)
    if kind == 'small-files' and method == 'per-file-fsync' and mode in ('direct','buffered'):
        sizes = data.get('sizes_bytes')
        repeat = integer(data.get('files_per_size'))
        if (isinstance(sizes,list) and 0 < len(sizes) <= 64 and all(integer(x) and x <= 2**30 for x in sizes)
                and repeat and size == sum(sizes)*repeat and row['files'] == len(sizes)*repeat
                and integer(data.get('files_written')) == integer(data.get('files_verified')) == row['files']
                and integer(data.get('written_bytes')) == integer(data.get('verified_bytes')) == size
                and integer(data.get('direct_files')) == (row['files'] if mode == 'direct' else 0)
                and integer(data.get('buffered_files')) == (row['files'] if mode == 'buffered' else 0)):
            protocol = (tuple(sizes), repeat, data.get('directory_sync') if type(data.get('directory_sync')) is bool else None, data.get('cache_drop_requested') if type(data.get('cache_drop_requested')) is bool else None)
    if (status == 'success' and integrity is True and row['version'] and protocol is not None
            and row['cleanup'] in ('deleted','deleted-directory-sync-unavailable') and ws and rs and wr and rd):
        row['cohort'] = ('benchmark',kind,size,method,mode,protocol,row['version'],row['kernel'],row['machine'])
    return row


def normalize_engine(record, detail, source):
    row = base_row(record, source)
    state = obj(detail.get('state'))
    m = obj(state.get('metrics'))
    meta, counts = obj(m.get('metadata')), obj(m.get('counts'))
    support = obj(meta.get('support'))
    w, r = number(m.get('copy_logical_bytes_per_second')), number(m.get('verified_logical_bytes_per_second'))
    if row['status'] == 'success' and state.get('status') != 'success':
        row['status'] = 'inconnu'
    row.update(model=text(support.get('model')) or row['model'], serial=text(support.get('serial')) or text(support.get('usb_serial')),
               capacity=integer(support.get('capacity_bytes')), port=text(support.get('usb_port')),
               usb_mbps=number(support.get('negotiated_mbps')), filesystem=text(meta.get('filesystem')),
               version=text(state.get('version')), kernel=text(meta.get('kernel')), machine=sha(meta.get('machine')),
               iso_sha256=sha(meta.get('iso_sha256')) or sha(state.get('iso_sha256')),
               size=integer(meta.get('logical_bytes')), files=integer(meta.get('file_count')),
               write=w, read=r, written=integer(counts.get('written_bytes')), retained=integer(counts.get('retained_bytes')),
               read_method=text(state.get('verification_method')), write_method='copie logique, synchronisations et pauses incluses',
               elapsed=number(m.get('elapsed_seconds')), pause=number(m.get('pause_seconds')),
               integrity=True if state.get('integrity') == 'verified' else None,
               cleanup=text(obj(state.get('removal')).get('status')))
    io = obj(detail.get('io_monitor'))
    total = obj(io.get('total'))
    if io.get('schema') == 1 and number(total.get('seconds')):
        row['block'] = dict(seconds=number(total.get('seconds')), elapsed=number(io.get('elapsed_seconds')),
                            read=number(total.get('mean_read_Bps')), write=number(total.get('mean_write_Bps')),
                            max_read=number(total.get('max_read_Bps')), max_write=number(total.get('max_write_Bps')),
                            events=integer(io.get('kernel_events')), gaps=integer(io.get('gaps')),
                            finished=io.get('finished') is True)
    # A resumed copy is a different workload even for the same ISO; keep it
    # visible without ranking against another resume with an unknown file set.
    complete = (row['status'] == 'success' and row['integrity'] is True and number(m.get('ended')) is not None
                and row['version'] and row['iso_sha256'] and row['size'] and row['files'] is not None
                and integer(counts.get('verified_bytes')) == row['size'] and integer(counts.get('verified_files')) == row['files']
                and state.get('mode') == ENGINE_MODES.get(row['kind']) and row['read_method'] and r)
    if row['kind'] == 'creation':
        complete = complete and w and row['written'] == row['size'] and m.get('final_sync_success') is True
    elif row['kind'] != 'verification':
        complete = False
    if complete:
        row['cohort'] = ('engine',row['kind'],row['iso_sha256'],row['size'],row['files'],row['read_method'],row['version'],row['kernel'],row['machine'])
    return row


def normalize_f3(record, data, source):
    row = base_row(record, source)
    disk, usb, vol, env = (obj(data.get(k)) for k in ('disk','usb','volume','environment'))
    status = row['status']
    if status == 'success' and data.get('status') != 'success':
        status = 'inconnu'
    row.update(kind='raw-full' if record.get('kind') == 'integrite-bloc' else 'f3-free-space',status=status,model=text(disk.get('model')) or row['model'],
               serial=text(disk.get('serial')),capacity=integer(disk.get('size')),
               filesystem=text(vol.get('filesystem')),port=text(usb.get('port')),
               controller=text(usb.get('controller')),usb_mbps=number(obj(usb.get('speed')).get('mbps')),
               version=text(data.get('mahal_version')),kernel=text(env.get('kernel')),machine=sha(env.get('machine')),
               size=integer(data.get('written_bytes')),files=integer(data.get('files')),
               elapsed=number(data.get('elapsed_seconds')),cleanup=text(data.get('cleanup')),
               integrity=data.get('integrity') if type(data.get('integrity')) is bool else None,
               written=integer(data.get('written_bytes')),read_method=text(data.get('method')),
               options=[vol.get('mount_options'),vol.get('super_options')])
    row['f3']={k:integer(data.get(k)) for k in ('free_before_bytes','written_bytes','verified_bytes','ok_bytes','lost_bytes','corrupted_bytes','changed_bytes','overwritten_bytes')}
    row['f3']['verdict']=text(data.get('verdict'))
    # Integrity tests are not throughput benchmarks; never enter a cohort.
    return row


def normalize(record, source):
    if not isinstance(record,dict):
        raise ValueError('Objet JSON attendu.')
    kind = record.get('kind')
    if isinstance(kind,str) and (kind.startswith('benchmark') or kind in ENGINE_MODES or kind in ('integrite-f3','integrite-bloc')):
        if not isinstance(record.get('id'),str) or not re.fullmatch(r'[0-9a-f]{32}',record['id']):
            raise ValueError('Identifiant de rapport absent ou invalide.')
        detail = obj(record.get('detail'))
        if kind in ('integrite-f3','integrite-bloc'):
            return normalize_f3(record,detail,source)
        return normalize_benchmark(record, detail, source) if kind.startswith('benchmark') else normalize_engine(record,detail,source)
    # DEV4 archives in the old XDG directory are raw benchmark reports.
    if not kind and record.get('schema') in (1,2) and 'disk' in record and 'bytes' in record and 'status' in record:
        stamp = text(record.get('timestamp'))
        if not stamp:
            raise ValueError('Ancien benchmark sans date.')
        ident = 'ancien-' + hashlib.sha256(json.dumps(record,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()
        return normalize_benchmark(dict(id=ident,kind='benchmark',status=record['status'],started=stamp),record,source)
    return None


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
    # Do not follow symlink files or block on special files in a user archive.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_REPORT:
            raise ValueError('Fichier non ordinaire ou rapport supérieur à 32 Mio.')
        if reserve is not None: reserve(st.st_size+1)
        raw = f.read(st.st_size+1)
        after = os.fstat(f.fileno())
    if len(raw)!=st.st_size or (after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(st.st_size,st.st_mtime_ns,st.st_ctime_ns):
        raise ValueError('Rapport modifié pendant la lecture.')
    return json.loads(raw.decode('utf-8'), parse_constant=lambda v: None, object_pairs_hook=unique_archive_fields)


def load_history(root, legacy=None):
    """Scan known document folders only, never paths mentioned inside JSON."""
    root = Path(root)
    folders = [root/'Rapports',root/'Benchmarks']
    if legacy is not None:
        folders.append(Path(legacy))
    rows, errors, conflicts = {}, [], set()
    reserve = reserve_reader(MAX_TOTAL_BYTES)
    files = 0
    for folder in folders:
        try:
            entries = sorted(folder.iterdir())
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f'{folder.name}: {exc}'); continue
        for path in entries:
            if path.suffix.lower() != '.json':
                continue
            files += 1
            if files > MAX_FILES:
                errors.append('Limite de 20 000 fichiers atteinte ; historique partiel.')
                return sorted_rows(rows), errors
            try:
                row = normalize(read_archive(path,reserve=reserve),path)
                if row is None:
                    continue
                ident = row['id']
                if ident in conflicts:
                    continue
                if ident in rows:
                    old = rows[ident]
                    if {k:v for k,v in old.items() if k != 'source'} != {k:v for k,v in row.items() if k != 'source'}:
                        errors.append(f'{path.name}: rapports contradictoires pour {ident}, exclus du comparatif.')
                        rows.pop(ident); conflicts.add(ident)
                    continue
                rows[ident] = row
            except ArchiveScanLimit as exc:
                errors.append(str(exc)); return sorted_rows(rows), errors
            except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
                errors.append(f'{path.name}: {exc}')
    return sorted_rows(rows), errors


def sorted_rows(rows):
    # A wrapped modern record takes precedence over an identical raw legacy
    # copy. Do not merge two distinct, explicitly identified operations.
    fingerprints={r['archive_fingerprint'] for r in rows.values() if not r['id'].startswith('ancien-') and r['archive_fingerprint']}
    return sorted((r for r in rows.values() if not (r['id'].startswith('ancien-') and r['archive_fingerprint'] in fingerprints)),
                  key=lambda r:(r['date'] is not None,r['date'] or 0,r['id']),reverse=True)


def filtered(rows, family='all', query=''):
    tokens = query.casefold().split()
    result = []
    for r in rows:
        if family != 'all' and r['kind'] != family:
            continue
        hay = ' '.join(str(r.get(k) or '') for k in ('model','serial','port','controller','filesystem','version','kernel','iso','iso_sha256','read_method','write_method','usb_mbps','id','status','machine')).casefold()
        if all(token in hay for token in tokens):
            result.append(r)
    return result


def compatible(reference, rows):
    key = reference.get('cohort')
    return [r for r in rows if key is not None and r.get('cohort') == key]


def detail_text(row):
    lines = [f'{KINDS.get(row["kind"],row["kind"])} — {STATUS.get(row["status"],row["status"])}',
             f'Date : {date_label(row["date"])} | Mahal : {value_label(row["version"])} | Noyau : {value_label(row["kernel"])}',
             f'Support : {value_label(row["model"])} | Série : {value_label(row["serial"])} | Capacité : {numeric(row["capacity"],2**30," Gio")}',
             f'Port logique : {value_label(row["port"])} | USB négocié : {numeric(row["usb_mbps"],1," Mbit/s")} | FS : {value_label(row["filesystem"])}',
             'Machine : ' + (row['machine'][:12] if row['machine'] else 'non enregistrée'),
             'Contrôleur : ' + value_label(row['controller']),
             f'Volume : {numeric(row["size"],MIB," Mio")} | Fichiers : {value_label(row["files"])} | Durée mesurée : {numeric(row["elapsed"],1," s")}',
             'Écriture logique/applicative : '+numeric(row['write'],MIB,' Mio/s'),
             ('Vérification logique : ' if row['kind'] in ENGINE_MODES else 'Lecture applicative : ')+numeric(row['read'],MIB,' Mio/s'),
             'Méthode d’écriture : '+value_label(row['write_method']), 'Méthode de lecture/vérification : '+value_label(row['read_method']),
             'Intégrité : '+({True:'Conforme',False:'Divergente'}.get(row['integrity'],'Non démontrée'))+' | Finalisation : '+value_label(row['cleanup'])]
    if row['iso']:
        lines += ['ISO : '+row['iso'], 'SHA-256 ISO : '+value_label(row['iso_sha256']),
                  f'Volume écrit : {numeric(row["written"],MIB," Mio")} | conservé : {numeric(row["retained"],MIB," Mio")} | pauses : {numeric(row["pause"],1," s")}']
    if row['options']:
        lines.append('Options de montage : '+str(row['options']))
    if row['latencies']:
        lines.append('Fichiers/s : écriture '+numeric(row['write_files_s'])+' ; relecture '+numeric(row['read_files_s']))
        for k, label in (('write_file','Écriture par fichier'),('fsync_file','fsync par fichier'),('read_verify_file','Lecture + SHA-256 par fichier')):
            if k in row['latencies']:
                lines.append(label+' : '+', '.join(p+' '+numeric(v,1,' ms') for p,v in row['latencies'][k].items()))
    if row.get('f3'):
        f3=row['f3']
        lines += [('Contrôle destructif du disque entier' if row['kind']=='raw-full' else 'Contrôle F3 de l’espace libre')+' — verdict : '+value_label(f3['verdict'])]
        for k,label in [('free_before_bytes','Espace libre initial'),('written_bytes','Écrit'),('verified_bytes','Vérifié'),('ok_bytes','Conforme'),('lost_bytes','Perdu'),('corrupted_bytes','Corrompu'),('changed_bytes','Modifié'),('overwritten_bytes','Écrasé')]:
            lines.append(label+' : '+numeric(f3[k],MIB,' Mio'))
    if row['block']:
        b=row['block']
        lines += ['E/S bloc (disque entier, distinctes des débits logiques) :',
                  'Moyennes R/W : '+numeric(b['read'],MIB,' Mio/s')+' / '+numeric(b['write'],MIB,' Mio/s'),
                  'Maxima R/W : '+numeric(b['max_read'],MIB,' Mio/s')+' / '+numeric(b['max_write'],MIB,' Mio/s'),
                  f'Couverture : {numeric(b["seconds"],1," s")} / {numeric(b["elapsed"],1," s")} ; événements noyau : {value_label(b["events"])} ; lacunes : {value_label(b["gaps"])}.']
    lines += ['Comparatif : '+('protocole compatible ; résultats observationnels' if row['cohort'] else 'non classé (mesure incomplète, méthode inconnue/mixte ou charge de reprise variable).'),
              'Rapport source : '+row['source']]
    if row['note']:
        lines += ['Message : '+row['note']]
    return '\n'.join(lines)


def chart_data(reference, rows, limit=20):
    group = compatible(reference, rows)
    # Keep reference visible when it is older than the display limit.
    chosen = group[:limit]
    if reference in group and reference not in chosen:
        chosen = chosen[:limit-1]+[reference]
    maximum = max((v for row in chosen for v in (row['write'],row['read']) if v is not None),default=0)
    return chosen, maximum, len(group)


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


def show_dialog(parent, root, legacy):
    if os.getuid() == 0 or os.geteuid() == 0:
        raise RuntimeError('Comparatif disponible uniquement dans la session utilisateur.')
    from gi.repository import Gtk, GLib, Pango
    dialog = Gtk.Dialog(title='Mahal — Historique comparatif des performances',transient_for=parent,modal=True)
    dialog.set_default_size(1200,690)
    dialog.add_button('Fermer',Gtk.ResponseType.CLOSE)
    box = dialog.get_content_area(); box.set_spacing(8); box.set_border_width(10)
    intro = Gtk.Label(label='Rapports locaux en lecture seule. Débits en Mio/s ; les créations mesurent une copie et une vérification logiques, pas un benchmark physique.',xalign=0)
    intro.set_line_wrap(True); box.pack_start(intro,False,False,0)
    bar = Gtk.Box(spacing=8); box.pack_start(bar,False,False,0)
    kinds = Gtk.ComboBoxText(); kinds.append('all','Tous les traitements')
    for key,label in KINDS.items(): kinds.append(key,label)
    kinds.set_active_id('all'); bar.pack_start(kinds,False,False,0)
    query = Gtk.SearchEntry(); query.set_placeholder_text('Clé, série, port, format, ISO, version, méthode…'); bar.pack_start(query,True,True,0)
    reload_button = Gtk.Button(label='Actualiser'); bar.pack_start(reload_button,False,False,0)
    chart_button = Gtk.Button(label='Comparer la mesure sélectionnée'); chart_button.set_sensitive(False); bar.pack_start(chart_button,False,False,0)
    session_button = Gtk.Button(label='Graphique de session'); session_button.set_sensitive(False); bar.pack_start(session_button,False,False,0)
    status = Gtk.Label(xalign=0); status.set_line_wrap(True); box.pack_start(status,False,False,0)
    # Visible strings + hidden numeric sort keys for read/write rates.
    store = Gtk.ListStore(int,*([str]*12),float,float)
    view = Gtk.TreeView(model=store); view.set_headers_clickable(True)
    headers = ('Date','Traitement / taille','État','Support / série','Port','USB Mbit/s','Format','Mahal','Écriture Mio/s','Lecture / vérif. Mio/s','Méthode','P95 fsync ms')
    for i,title in enumerate(headers,1):
        renderer=Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
        if i in (6,9,10,12): renderer.set_property('xalign',1.0)
        col=Gtk.TreeViewColumn(title,renderer,text=i); col.set_resizable(True)
        col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
        col.set_fixed_width((160,155,100,215,85,100,85,160,120,145,155,95)[i-1])
        col.set_sort_column_id(13 if i==9 else 14 if i==10 else i)
        view.append_column(col)
    scroll=Gtk.ScrolledWindow(); scroll.add(view); scroll.set_min_content_height(260); box.pack_start(scroll,True,True,0)
    details=Gtk.TextView(editable=False,cursor_visible=False,wrap_mode=Gtk.WrapMode.WORD_CHAR)
    lower=Gtk.ScrolledWindow(); lower.set_min_content_height(180); lower.add(details); box.pack_start(lower,True,True,0)
    copy=Gtk.Button(label='Copier le détail'); copy.set_sensitive(False); box.pack_start(copy,False,False,0)
    state=dict(rows=[],visible=[],errors=[],alive=True,loading=False)
    selection=view.get_selection()

    def selected():
        model,it=selection.get_selected()
        return state['rows'][model[it][0]] if it is not None else None

    def on_select(*_):
        row=selected()
        details.get_buffer().set_text(detail_text(row) if row else ('Sélectionnez une mesure pour consulter ses détails.\n'+'\n'.join(state['errors'][:20])))
        copy.set_sensitive(row is not None)
        chart_button.set_sensitive(bool(row and row['cohort']) and not state['loading'])
        session_button.set_sensitive(bool(row and row['kind'] in ENGINE_MODES) and not state['loading'])

    def redraw(*_):
        store.clear()
        state['visible']=filtered(state['rows'],kinds.get_active_id() or 'all',query.get_text())
        idx={r['id']:i for i,r in enumerate(state['rows'])}
        for r in state['visible']:
            size=numeric(r['size'],MIB,' Mio')
            p95=obj(r['latencies'].get('fsync_file')).get('p95_ms')
            store.append([idx[r['id']],date_label(r['date']),KINDS.get(r['kind'],r['kind'])+' / '+size,
                          STATUS.get(r['status'],r['status']),value_label(r['model'])+' / '+value_label(r['serial']),
                          value_label(r['port']),numeric(r['usb_mbps']),value_label(r['filesystem']),value_label(r['version']),
                          numeric(r['write'],MIB),numeric(r['read'],MIB),value_label(r['read_method']),numeric(p95),
                          r['write'] if r['write'] is not None else -1.,r['read'] if r['read'] is not None else -1.])
        status.set_text(f'{len(state["visible"])} / {len(state["rows"])} mesures ; {len(state["errors"])} archive(s) illisible(s) ou contradictoire(s).'+(' Analyse en cours…' if state['loading'] else ''))
        on_select()

    def finished(rows,errors):
        if not state['alive']:
            return False
        state.update(rows=rows,errors=errors,loading=False)
        reload_button.set_sensitive(True); redraw()
        return False

    def reload(*_):
        if state['loading']:
            return
        state['loading']=True; reload_button.set_sensitive(False); chart_button.set_sensitive(False); session_button.set_sensitive(False)
        status.set_text('Lecture des archives locales…')
        def work():
            try:
                rows,errors=load_history(root,legacy)
            except Exception as exc:
                rows,errors=[],[str(exc)]
            GLib.idle_add(finished,rows,errors)
        threading.Thread(target=work,daemon=True).start()

    def clipboard(*_):
        from gi.repository import Gdk
        buf=details.get_buffer()
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(buf.get_text(buf.get_start_iter(),buf.get_end_iter(),True),-1)

    def compare(*_):
        row=selected()
        if not row or not row['cohort']:
            return
        group,maximum,total=chart_data(row,state['visible'])
        d=Gtk.Dialog(title='Mesures compatibles — Mahal',transient_for=dialog,modal=True)
        d.set_default_size(850,580); d.add_button('Fermer',Gtk.ResponseType.CLOSE)
        area=d.get_content_area(); area.set_border_width(10); area.set_spacing(8)
        subtitle=Gtk.Label(label=f'{total} mesure(s) compatible(s) dans le filtre ; {len(group)} affichée(s). Même profil, taille, méthode et version ; ISO identique pour les créations/vérifications. Échelle commune lecture/écriture. Résultats observationnels : charge concurrente, état du support et caches peuvent varier.'+(' Machine non enregistrée dans ces archives.' if not row['machine'] else ''),xalign=0)
        subtitle.set_line_wrap(True); area.pack_start(subtitle,False,False,0)
        body=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=10)
        sc=Gtk.ScrolledWindow(); sc.add(body); area.pack_start(sc,True,True,0)
        for r in group:
            label=Gtk.Label(label=('Référence — ' if r['id']==row['id'] else '')+date_label(r['date'])+' | '+value_label(r['model'])+' | '+value_label(r['serial'])+' | '+value_label(r['port'])+' | '+value_label(r['filesystem']),xalign=0)
            label.set_line_wrap(True); body.pack_start(label,False,False,0)
            for k,title in (('write','Écriture'),('read','Vérification' if r['kind'] in ENGINE_MODES else 'Lecture')):
                if r[k] is None: continue
                line=Gtk.Box(spacing=8); lab=Gtk.Label(label=title,xalign=0); lab.set_width_chars(13); line.pack_start(lab,False,False,0)
                p=Gtk.ProgressBar(); p.set_show_text(True); p.set_fraction(r[k]/maximum if maximum else 0); p.set_text(numeric(r[k],MIB,' Mio/s')); line.pack_start(p,True,True,0)
                body.pack_start(line,False,False,0)
        export=Gtk.Button(label='Exporter le comparatif PNG')
        export_info=Gtk.Label(xalign=0,wrap=True,selectable=True)
        area.pack_start(export,False,False,0); area.pack_start(export_info,False,False,0)
        def save_chart(*_):
            try:
                printable=[dict(r,date_label=date_label(r['date'])) for r in group]
                path=load_graph_archive().comparison_png(root,row,printable,maximum,total)
                export_info.set_text('PNG enregistré : '+str(path))
            except Exception as exc: export_info.set_text('Export impossible : '+str(exc))
        export.connect('clicked',save_chart)
        d.show_all(); d.run(); d.destroy()

    def session(*_):
        row=selected()
        if not row or row['kind'] not in ENGINE_MODES: return
        try:
            module=load_graph_archive(); path=module.archive_path(root,row)
            module.show_graph(dialog,path,row['id'],value_label(row['model']),root,Gtk,GLib)
        except Exception as exc:
            msg=Gtk.MessageDialog(transient_for=dialog,modal=True,message_type=Gtk.MessageType.WARNING,buttons=Gtk.ButtonsType.OK,text='Graphique indisponible')
            msg.format_secondary_text(str(exc)); msg.run(); msg.destroy()

    session_button.connect('clicked',session)
    selection.connect('changed',on_select); kinds.connect('changed',redraw); query.connect('search-changed',redraw)
    reload_button.connect('clicked',reload); chart_button.connect('clicked',compare); copy.connect('clicked',clipboard)
    dialog.show_all(); reload(); dialog.run(); state['alive']=False; dialog.destroy()


def self_test():
    import tempfile
    import unittest
    from unittest.mock import patch

    def record(data=None, ident='a'*32, kind='benchmark-sequentiel', status='success'):
        return dict(schema=1,id=ident,kind=kind,status=status,started=1796216400,model='Test',iso=None,detail=data or {})

    def benchmark():
        return dict(schema=2,profile='sequential',status='success',integrity=True,cleanup='deleted',
                    mahal_version='2.0.0-rc3-dev20',timestamp='2026-12-02T12:00:00+00:00',bytes=256*MIB,
                    disk=dict(model='Test',serial='ABC',size=8*2**30),
                    usb=dict(port='2-1.3',controller='/sys/devices/pci0000:00',speed=dict(mbps=5000)),
                    volume=dict(filesystem='vfat',mount_options=['rw']),environment=dict(kernel='test',machine='b'*64),
                    cache_drop_requested=True,write=dict(seconds=10,mib_s=25.6,mode='buffered+fsync',sync_window_bytes=64*MIB,sha256='c'*64),
                    read=dict(seconds=4,mib_s=64,mode='direct',sha256='c'*64))

    def small():
        d=benchmark(); d.update(profile='small-files',bytes=500*sum((4096,16384,65536,262144)),files=2000,
                               sizes_bytes=[4096,16384,65536,262144],files_per_size=500,files_written=2000,files_verified=2000,
                               direct_files=2000,buffered_files=0,directory_sync=True)
        d.update(written_bytes=d['bytes'],verified_bytes=d['bytes'],latencies={'fsync_file':{'mean_ms':3,'p95_ms':7,'p99_ms':10}})
        d['write']['mode']='per-file-fsync'; d['write']['files_s']=200; d['read']['files_s']=500
        return d

    def engine(mode='create'):
        counts=dict(written_bytes=1000 if mode=='create' else 500 if mode=='resume' else 0,
                    retained_bytes=500 if mode=='resume' else 0,verified_bytes=1000,verified_files=10)
        return dict(state=dict(mode=mode,status='success',version='2.0.0-rc3-dev20',integrity='verified',
                               verification_method='démontage + SHA-256',removal={'status':'confirmed'},
                               metrics=dict(ended=1796216500,elapsed_seconds=100,pause_seconds=5,counts=counts,
                                            final_sync_success=True,copy_logical_bytes_per_second=10 if mode!='verify' else None,
                                            verified_logical_bytes_per_second=100,
                                            metadata=dict(iso_sha256='e'*64,logical_bytes=1000,file_count=10,filesystem='FAT32',kernel='test',machine='b'*64,
                                                          support=dict(model='Test',serial='ABC',usb_port='2-1.3',negotiated_mbps=5000,capacity_bytes=8*2**30)))))

    class Tests(unittest.TestCase):
        def test_raw_history_unranked(self):
            row=normalize(record(dict(status='success',profile='raw-full',verdict='no_anomaly',integrity=True,bytes=4096,written_bytes=4096,verified_bytes=4096,ok_bytes=4096,lost_bytes=0),kind='integrite-bloc'), 'raw.json')
            self.assertEqual(row['kind'],'raw-full')
            self.assertIsNone(row['cohort'])
            self.assertEqual(row['f3']['ok_bytes'],4096)
            self.assertIn('Contrôle destructif du disque entier',detail_text(row))
            self.assertEqual(filtered([row], 'raw-full'),[row])

        def test_f3_history_unranked(self):
            r=record(dict(status='error',profile='f3-free-space',verdict='corruption_detected',
                          integrity=False,bytes=1024,written_bytes=1024,verified_bytes=1024,
                          ok_bytes=512,lost_bytes=512,overwritten_bytes=512),kind='integrite-f3',status='error')
            row=normalize(r,'test.json')
            self.assertEqual(row['kind'],'f3-free-space')
            self.assertIsNone(row['cohort'])
            self.assertFalse(row['integrity'])
            self.assertEqual(row['f3']['lost_bytes'],512)
            self.assertIn('Contrôle F3',detail_text(row))
            self.assertEqual(filtered([row], 'f3-free-space'),[row])

        def setUp(self):
            self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
            for k in ('Rapports','Benchmarks','legacy'): (self.root/k).mkdir()
        def tearDown(self): self.tmp.cleanup()
        def bench(self,d=None,**kw): return normalize(record(d or benchmark(),**kw),'benchmark.json')
        def eng(self,mode='create',data=None,**kw):
            return normalize(record(data or engine(mode),kind={'create':'creation','verify':'verification','resume':'reprise'}[mode],**kw),'engine.json')
        def save(self,path,d): (self.root/path).write_text(json.dumps(d),encoding='utf-8')
        def test_sequential_normalization_and_units(self):
            row=self.bench(); self.assertEqual(row['write'],25.6*MIB); self.assertEqual(row['usb_mbps'],5000)
            self.assertEqual(row['port'],'2-1.3'); self.assertEqual(row['filesystem'],'vfat'); self.assertIsNotNone(row['cohort'])
        def test_same_profile_different_key_port_fs(self):
            a=self.bench(); d=benchmark(); d['usb']['port']='1-1'; d['disk']['serial']='XYZ'; d['volume']['filesystem']='exfat'
            b=self.bench(d,ident='b'*32); self.assertEqual(compatible(a,[a,b]),[a,b]); self.assertNotEqual(a['serial'],b['serial'])
        def test_separate_sizes_and_versions(self):
            a=self.bench(); d=benchmark(); d['bytes']=1024*MIB
            self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
            d=benchmark(); d['mahal_version']='2.0.0-rc3-dev17'; self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
        def test_separate_read_methods(self):
            a=self.bench(); d=benchmark(); d['read']['mode']='buffered'; self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
            d['read']['mode']='mixed'; self.assertIsNone(self.bench(d)['cohort'])
        def test_separate_sync_protocol(self):
            a=self.bench(); d=benchmark(); d['write']['sync_window_bytes']=4*MIB; self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
            d['write'].pop('sync_window_bytes'); self.assertIsNone(self.bench(d)['cohort'])
        def test_integrity_status_and_cleanup_gate(self):
            for field,value in [('integrity',False),('status','error'),('cleanup','failed')]:
                d=benchmark(); d[field]=value; self.assertIsNone(self.bench(d)['cohort'])
            self.assertIsNone(self.bench(status='interrupted')['cohort'])
            d=benchmark(); d['read']['sha256']='d'*64; self.assertIsNone(self.bench(d)['cohort'])
        def test_unknown_version_no_ranking(self):
            d=benchmark(); d.pop('mahal_version'); self.assertIsNone(self.bench(d)['cohort'])
        def test_machine_and_kernel_separation(self):
            a=self.bench(); d=benchmark(); d['environment']['machine']='f'*64; self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
            d=benchmark(); d['environment']['kernel']='other'; self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
            d=benchmark(); d.pop('environment'); self.assertNotEqual(a['cohort'],self.bench(d)['cohort'])
        def test_small_files_and_latencies(self):
            a=self.bench(small(),kind='benchmark-petits-fichiers'); self.assertIsNotNone(a['cohort'])
            self.assertEqual(a['files'],2000); self.assertEqual(a['latencies']['fsync_file']['p95_ms'],7)
            self.assertEqual(a['write_files_s'],200); self.assertNotEqual(a['cohort'],self.bench()['cohort'])
            self.assertIn('p95_ms 7.00 ms',detail_text(a))
        def test_small_files_partial_and_mixed_no_rank(self):
            d=small(); d['files_verified']=1999; self.assertIsNone(self.bench(d)['cohort'])
            d=small(); d['read']['mode']='mixed'; self.assertIsNone(self.bench(d)['cohort'])
            d=small(); d['written_bytes']-=4096; self.assertIsNone(self.bench(d)['cohort'])
        def test_engine_copy_and_verify_logical_not_block(self):
            d=engine(); d['io_monitor']=dict(schema=1,finished=True,total=dict(seconds=2,mean_write_Bps=250,mean_read_Bps=300))
            row=self.eng(data=d); self.assertEqual(row['write'],10); self.assertEqual(row['read'],100); self.assertEqual(row['block']['write'],250)
            self.assertIsNotNone(row['cohort']); self.assertIsNone(self.eng('verify')['write']); self.assertIsNotNone(self.eng('verify')['cohort'])
        def test_engine_iso_and_mode_separation(self):
            a=self.eng(); d=engine(); d['state']['metrics']['metadata']['iso_sha256']='f'*64
            self.assertNotEqual(a['cohort'],self.eng(data=d)['cohort']); self.assertNotEqual(a['cohort'],self.eng('verify')['cohort'])
            self.assertEqual(compatible(a,[self.bench(),self.eng('verify'),a]),[a])
        def test_resume_not_ranked_but_data_retained(self):
            a=self.eng('resume'); self.assertIsNone(a['cohort']); self.assertEqual(a['retained'],500); self.assertEqual(a['written'],500)
        def test_engine_partial_legacy_and_sync_failure(self):
            d=engine(); d['state']['metrics']['ended']=None; self.assertIsNone(self.eng(data=d)['cohort'])
            d=engine(); d['state']['metrics']['final_sync_success']=False; self.assertIsNone(self.eng(data=d)['cohort'])
            self.assertIsNone(self.eng(data={'state':{'status':'success'}})['cohort'])
            self.assertIsNone(self.eng(status='interrupted')['cohort'])
        def test_missing_and_invalid_are_not_zero(self):
            d=benchmark(); d['write']['mib_s']=float('nan'); d['read']['mib_s']=-1; d['usb']=None
            row=self.bench(d); self.assertIsNone(row['write']); self.assertIsNone(row['read']); self.assertIsNone(row['usb_mbps'])
            self.assertEqual(numeric(None),'—'); self.assertEqual(numeric(0),'0.00'); self.assertIsNone(number(True))
        def test_filters_case_insensitive_all_terms(self):
            a=self.bench(); b=self.eng(); self.assertEqual(filtered([a,b],'sequential','abc VFAT 2-1'),[a]); self.assertEqual(filtered([a,b],'creation','FAT32'),[b])
        def test_archive_legacy_and_report_read_only(self):
            self.save('Rapports/current.json',record(engine(),kind='creation')); old=benchmark(); old.pop('profile'); old.pop('mahal_version'); old['schema']=1
            self.save('legacy/old.json',old); self.save('Benchmarks/test.json',record(benchmark(),ident='d'*32))
            before={p:p.read_bytes() for p in self.root.rglob('*.json')}; rows,errors=load_history(self.root,self.root/'legacy')
            self.assertFalse(errors); self.assertEqual(len(rows),3); self.assertEqual(before,{p:p.read_bytes() for p in self.root.rglob('*.json')})
            self.assertTrue(any(r['id'].startswith('ancien-') and not r['cohort'] for r in rows))
        def test_archive_duplicates_and_conflicts(self):
            a=record(benchmark()); self.save('Rapports/a.json',a); self.save('Benchmarks/a.json',a)
            rows,errors=load_history(self.root); self.assertEqual(len(rows),1); self.assertFalse(errors)
            a['detail']['bytes']=64*MIB; self.save('Benchmarks/a.json',a); rows,errors=load_history(self.root); self.assertFalse(rows); self.assertEqual(len(errors),1)
        def test_archive_legacy_exact_copy_not_double_counted(self):
            d=benchmark(); self.save('Benchmarks/a.json',record(d)); self.save('legacy/raw.json',d)
            rows,errors=load_history(self.root,self.root/'legacy'); self.assertEqual(len(rows),1); self.assertFalse(errors); self.assertEqual(rows[0]['id'],'a'*32)
        def test_archive_malformed_symlink_fifo_ignored_safely(self):
            self.save('Benchmarks/good.json',record(benchmark())); (self.root/'Rapports/bad.json').write_text('{')
            (self.root/'Rapports/symlink.json').symlink_to(self.root/'Benchmarks/good.json'); os.mkfifo(self.root/'Rapports/pipe.json')
            rows,errors=load_history(self.root); self.assertEqual(len(rows),1); self.assertEqual(len(errors),3)
        def test_archive_size_bound_and_unknown_report(self):
            self.save('Rapports/diagnostic.json',record({},kind='diagnostic')); self.save('Benchmarks/test.json',record(benchmark()))
            rows,errors=load_history(self.root); self.assertEqual(len(rows),1); self.assertFalse(errors)
            with patch(__name__+'.MAX_REPORT',10):
                rows,errors=load_history(self.root); self.assertFalse(rows); self.assertEqual(len(errors),2)
        def test_comparison_invalid_archive_consumes_budget(self):
            self.save('Rapports/z.json',record(engine(),kind='creation'))
            (self.root/'Rapports'/'a.json').write_bytes(b'{' + b' '*40)
            with patch(__name__+'.MAX_TOTAL_BYTES',42): rows,errors=load_history(self.root)
            self.assertFalse(rows); self.assertEqual(len(errors),2)
            self.assertIn('Budget global',errors[-1])
        def test_comparison_duplicate_fields_refused(self):
            self.save('Rapports/a.json',record(engine(),kind='creation'))
            p=self.root/'Rapports'/'a.json'; p.write_bytes(b'{"kind":"verification","kind":"creation"}')
            rows,errors=load_history(self.root)
            self.assertFalse(rows); self.assertEqual(len(errors),1); self.assertIn('dupliqué',errors[0])
        def test_chart_reference_and_common_scale(self):
            rows=[self.bench(ident=f'{n:032x}') for n in range(24)]; rows[-1]['write']=100*MIB
            chosen,maximum,total=chart_data(rows[-1],rows); self.assertEqual(total,24); self.assertEqual(len(chosen),20)
            self.assertIn(rows[-1],chosen); self.assertEqual(maximum,100*MIB)
        def test_no_chart_for_incomplete(self):
            row=self.bench(status='error'); self.assertEqual(chart_data(row,[row]),([],0,0))
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

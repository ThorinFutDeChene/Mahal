"""Mahal USB diagnostics: read-only discovery, no root and no raw device access."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid

COLUMNS = ('NAME,KNAME,PATH,TYPE,TRAN,VENDOR,MODEL,SERIAL,SIZE,FSTYPE,LABEL,'
           'UUID,MOUNTPOINTS,MAJ:MIN,RO,PTTYPE,PARTUUID')
SCHEMA = 1
SYS_BLOCK = Path('/sys/class/block')
MOUNTINFO = Path('/proc/self/mountinfo')


def read_text(path):
    try:
        return path.read_text(encoding='utf-8', errors='replace').strip()
    except OSError:
        return None


def run(args, timeout=12):
    return subprocess.run(args, text=True, errors='replace', capture_output=True,
                          timeout=timeout, env={**os.environ, 'LC_ALL': 'C'}, check=False)


def block_devices():
    result = run(['lsblk', '--json', '--bytes', '--tree', '--output', COLUMNS])
    if result.returncode:
        raise RuntimeError('lsblk : ' + (result.stderr.strip() or 'echec'))
    return json.loads(result.stdout)['blockdevices']


def walk(node):
    yield node
    for child in node.get('children', []):
        yield from walk(child)


def speed_info(raw):
    try:
        mbps = float(raw)
    except (TypeError, ValueError):
        mbps = 0
    if not 0 < mbps < 1000000:
        return {'mbps': None, 'label': 'Inconnue', 'warning': None}
    if mbps <= 1.5:
        label = 'Low Speed'
    elif mbps <= 12:
        label = 'Full Speed'
    elif mbps <= 480:
        label = 'High Speed' if mbps == 480 else 'USB <= 480 Mbit/s'
    elif mbps == 5000:
        label = 'SuperSpeed 5 Gbit/s'
    elif mbps == 10000:
        label = 'SuperSpeed 10 Gbit/s'
    elif mbps == 20000:
        label = 'SuperSpeed 20 Gbit/s'
    else:
        label = f'{mbps:g} Mbit/s'
    warning = ('Liaison USB 2.0 ou inferieure : verifier le port, le cable, le hub et les capacites du support. '
               'La vitesse negociee ne prouve pas la generation maximale du port.' if mbps <= 480 else None)
    return {'mbps': mbps, 'label': label, 'warning': warning}


def block_sysfs(kname, sys_block=SYS_BLOCK):
    # kname is supplied by lsblk, not a path chosen by the user.
    if not kname or '/' in kname or kname in ('.', '..'):
        return None
    try:
        return (sys_block / kname).resolve(strict=True)
    except OSError:
        return None


def usb_details(block):
    if block is None:
        return None
    for ancestor in (block, *block.parents):
        # The nearest USB device path is authoritative, never use an upstream hub's speed.
        if not re.fullmatch(r'\d+-\d+(?:\.\d+)*', ancestor.name):
            continue
        vendor = read_text(ancestor / 'idVendor')
        product = read_text(ancestor / 'idProduct')
        if vendor is None or product is None:
            return None
        root_hub = next((p for p in (ancestor, *ancestor.parents)
                         if re.fullmatch(r'usb\d+', p.name)), None)
        controller = root_hub.parent if root_hub else None
        driver = None
        if controller:
            try:
                driver = (controller / 'driver').resolve(strict=True).name
            except OSError:
                pass
        return {'sysfs': str(ancestor), 'port': ancestor.name,
                'vendor_id': vendor, 'product_id': product,
                'manufacturer': read_text(ancestor / 'manufacturer'),
                'product': read_text(ancestor / 'product'),
                'serial': read_text(ancestor / 'serial'),
                'bus': read_text(ancestor / 'busnum'), 'device_number': read_text(ancestor / 'devnum'),
                'device_path': read_text(ancestor / 'devpath'),
                'usb_descriptor_version': read_text(ancestor / 'version'),
                'speed': speed_info(read_text(ancestor / 'speed')),
                'controller': str(controller) if controller else None,
                'controller_driver': driver,
                'controller_vendor': read_text(controller / 'vendor') if controller else None,
                'controller_device': read_text(controller / 'device') if controller else None}
    return None


def disk_identity(disk, block, usb):
    return {'path': disk.get('path'), 'major_minor': disk.get('maj:min'),
            'size': disk.get('size'), 'serial': disk.get('serial'),
            'model': disk.get('model'), 'sysfs': str(block) if block else None,
            'diskseq': read_text(block / 'diskseq') if block else None,
            'usb_sysfs': usb.get('sysfs') if usb else None,
            'usb_serial': usb.get('serial') if usb else None,
            'usb_device_number': usb.get('device_number') if usb else None}


def discover(devices=None, sys_block=SYS_BLOCK):
    """List physical USB block disks, including unmounted or read-only media."""
    found = []
    for disk in block_devices() if devices is None else devices:
        if disk.get('type') != 'disk':
            continue
        block = block_sysfs(disk.get('kname'), sys_block)
        usb = usb_details(block)
        if disk.get('tran') != 'usb' and not usb:
            continue
        found.append({'disk': disk, 'identity': disk_identity(disk, block, usb), 'usb': usb})
    return found


def unescape_mount(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), value)


def parse_mountinfo(text):
    mounts = {}
    for line in text.splitlines():
        left, sep, right = line.partition(' - ')
        if not sep:
            continue
        a, b = left.split(), right.split()
        if len(a) < 6 or len(b) < 3:
            continue
        mounts.setdefault(a[2], []).append({'mountpoint': unescape_mount(a[4]),
                'root': unescape_mount(a[3]), 'mount_options': a[5],
                'filesystem': b[0], 'source': unescape_mount(b[1]),
                'super_options': b[2]})
    return mounts


def volume_details(disk, mount_text):
    mounted = parse_mountinfo(mount_text or '')
    fields = ('path', 'kname', 'type', 'size', 'fstype', 'label', 'uuid', 'partuuid', 'ro', 'maj:min')
    return [{**{k: n.get(k) for k in fields}, 'lsblk_mountpoints': n.get('mountpoints') or [],
             'mounts': mounted.get(n.get('maj:min'), [])} for n in walk(disk)]


def queue_details(block):
    names = ('write_cache', 'fua', 'rotational', 'logical_block_size', 'physical_block_size',
             'read_ahead_kb', 'max_sectors_kb', 'discard_max_bytes', 'scheduler')
    return {name: read_text(block / 'queue' / name) if block else None for name in names}


def associated_events(text, names, port):
    # Association is best-effort: block names may have been reused since boot.
    names = [name for name in names if name]
    patterns = [r'(?<![\w.-])' + re.escape(name) + r'(?![\w.-])' for name in names]
    if port:
        patterns.append(r'\busb\s+' + re.escape(port) + r'(?![\w.-])')
    if not patterns:
        return []
    match = re.compile('|'.join(patterns), re.I)
    alert = re.compile(r'\b(?:error|failed|failure|reset|disconnect(?:ed)?|timeout|timed out|'
                       r'over-current|I/O|rejecting|offline|abort(?:ed)?|corrupt(?:ion)?)\b', re.I)
    return [{'message': line, 'possible_error': bool(alert.search(line))}
            for line in text.splitlines() if match.search(line)][-100:]


def connection_scopes(events, usb):
    """Keep every event; a matching enumeration only bounds a time window.

    /dev names may have been reused. Even within the current connection window
    association by a block name or port is not proof of hardware causality.
    """
    port = (usb or {}).get('port')
    number = (usb or {}).get('device_number')
    start = None
    if port and number and str(number).isdigit():
        pattern = re.compile(r'\busb\s+'+re.escape(port)+r':\s+new\s+.*?USB device number (\d+)\b',re.I)
        disconnect = re.compile(r'\busb\s+'+re.escape(port)+r':\s+USB disconnect, device number (\d+)\b',re.I)
        for index,event in enumerate(events):
            found = pattern.search(event['message'])
            gone = disconnect.search(event['message'])
            if found:
                start = index if int(found.group(1)) == int(number) else None
            elif gone and int(gone.group(1)) == int(number):
                start = None
    return [dict(event, connection_scope=('unknown' if start is None else 'earlier' if i < start else 'current_window'))
            for i,event in enumerate(events)]


def kernel_events(disk, usb):
    try:
        result = run(['journalctl', '-k', '-b', '--no-pager', '-n', '1000', '-o', 'short-iso'], timeout=8)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'status': 'unavailable', 'detail': str(exc), 'events': []}
    text = result.stdout.strip()
    if result.returncode or not text or text == '-- No entries --':
        return {'status': 'unavailable', 'detail': result.stderr.strip() or
                'Aucune entree noyau accessible. Droits insuffisants ou journal indisponible.', 'events': []}
    events = associated_events(text, [n.get('kname') for n in walk(disk)], usb.get('port') if usb else None)
    return {'status': 'partial' if result.stderr.strip() else 'sample',
            'detail': ('Echantillon : 1000 derniers messages noyau du demarrage courant ; '
                       'association indicative par nom de disque et port ; fenêtre de connexion actuelle si son énumération est retrouvée. Les événements antérieurs ne sont pas attribués à la clé actuelle. Absence de message != absence de panne. '
                       + result.stderr.strip()).strip(), 'events': connection_scopes(events,usb)}


def diagnostic(expected):
    # Resolve again before and after the read-only inspection; never silently change target.
    entries = [e for e in discover() if e['identity'] == expected]
    if len(entries) != 1:
        raise RuntimeError('Support deconnecte ou modifie. Actualise la liste.')
    entry = entries[0]
    disk, usb = entry['disk'], entry['usb']
    block = block_sysfs(disk.get('kname'))
    mounts = read_text(MOUNTINFO)
    report = {'schema': SCHEMA, 'timestamp': dt.datetime.now(dt.timezone.utc).isoformat(),
              'identity': expected, 'transport': disk.get('tran'), 'vendor': disk.get('vendor'),
              'read_only': disk.get('ro'), 'partition_table': disk.get('pttype'),
              'usb': usb, 'queue': queue_details(block), 'mountinfo_available': mounts is not None,
              'volumes': volume_details(disk, mounts), 'kernel': kernel_events(disk, usb),
              'limitations': ['Lecture seule des metadonnees ; aucun test de surface, de capacite ou de debit.',
                              'Les informations de capacite et de cache sont celles annoncees au systeme.']}
    if sum(e['identity'] == expected for e in discover()) != 1:
        raise RuntimeError('Support deconnecte ou modifie pendant le diagnostic. Actualise la liste.')
    return report


def gib(size):
    return f'{size / 2**30:.2f} Gio ({size} octets)' if isinstance(size, (int, float)) else 'Inconnue'


def display_label(entry):
    i = entry['identity']
    u = entry['usb'] or {}
    s = u.get('speed', {}).get('mbps')
    return (f'{i["path"]} | {i.get("model") or u.get("product") or "USB"} | '
            f'{gib(i.get("size"))} | {s:g} Mbit/s' if s is not None else
            f'{i["path"]} | {i.get("model") or u.get("product") or "USB"} | {gib(i.get("size"))} | vitesse inconnue')


def render(report):
    i = report['identity']
    u = report['usb'] or {}
    s = u.get('speed') or {}
    def val(value):
        return str(value) if value not in (None, '') else 'Non disponible'
    lines = ['MAHAL - DIAGNOSTIC USB (lecture seule)', '',
             f'Date UTC : {report["timestamp"]}', f'Peripherique : {val(i.get("path"))}',
             f'Fabricant : {val(u.get("manufacturer") or report.get("vendor"))}',
             f'Modele : {val(i.get("model") or u.get("product"))}',
             f'Serie bloc : {val(i.get("serial"))}', f'Serie USB : {val(u.get("serial"))}',
             f'Capacite annoncee : {gib(i.get("size"))}',
             f'Lecture seule : {val(report.get("read_only"))}',
             f'Table de partitions : {val(report.get("partition_table"))}', '',
             'LIAISON USB', f'VID:PID : {val(u.get("vendor_id"))}:{val(u.get("product_id"))}',
             f'Port / topologie : {val(u.get("port"))}', f'Bus : {val(u.get("bus"))}',
             f'Numero de connexion USB : {val(u.get("device_number"))} | diskseq : {val(i.get("diskseq"))}',
             f'Controleur : {val(u.get("controller"))}', f'Pilote : {val(u.get("controller_driver"))}',
             f'Version USB du descripteur : {val(u.get("usb_descriptor_version"))}',
             f'Vitesse negociee : {val(s.get("mbps"))} Mbit/s - {val(s.get("label"))}',
             'Cette vitesse de liaison n\'est pas un debit de lecture/ecriture mesure.']
    if s.get('warning'):
        lines += ['ATTENTION : ' + s['warning']]
    if not u:
        lines += ['Topologie USB non accessible dans sysfs ; aucune vitesse supposee.']
    lines += ['', 'FILESYSTEMES ET MONTAGES']
    for v in report['volumes']:
        lines += [f'{val(v.get("path"))} ({v.get("type")}) | {gib(v.get("size"))}',
                  f'  FS : {val(v.get("fstype"))} | Label : {val(v.get("label"))} | UUID : {val(v.get("uuid"))}']
        if not v['mounts']:
            points = [p for p in v['lsblk_mountpoints'] if p]
            lines += ['  Montage : ' + (', '.join(points) if points else 'aucun montage visible')]
        for m in v['mounts']:
            lines += [f'  {m["mountpoint"]} : {m["filesystem"]}',
                      f'  Options VFS : {m["mount_options"]}', f'  Options FS : {m["super_options"]}']
    if not report['mountinfo_available']:
        lines += ['Options de montage indisponibles.']
    lines += ['', 'CACHE ET FILE D\'ATTENTE BLOC']
    for k, v in report['queue'].items():
        lines.append(f'{k} : {val(v)}')
    lines += ['', 'JOURNAL NOYAU (indicatif)', report['kernel']['detail']]
    for event in report['kernel']['events']:
        scope = {'earlier':'historique antérieur — attribution non confirmée',
                 'current_window':'fenêtre actuelle — association indicative',
                 'unknown':'instance non déterminée'}.get(event.get('connection_scope'),'instance non déterminée')
        lines.append(('! ' if event['possible_error'] else '  ') + '['+scope+'] '+event['message'])
    if not report['kernel']['events']:
        lines += ['Aucun evenement associe dans les messages accessibles.']
    lines += ['', 'LIMITES'] + report['limitations']
    return '\n'.join(lines)


def save_report(report, base=None):
    if base is None:
        data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
        base = data / 'mahal' / 'diagnostics'
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = dt.datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:12] + '.json'
    path = base / name
    # Exclusive creation; no existing report is overwritten. No root operation.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def record_diagnostic(expected, reports, *, environment=None, mahal_version=None):
    op = reports.Operation('diagnostic', expected.get('model') or expected.get('path'))
    op.event('Collecte des informations USB, en lecture seule.',
             detail=dict(identity=expected, environment=environment or {}, mahal_version=mahal_version,
                         identity_basis='sélection initiale, collecte non confirmée'))
    try:
        result = diagnostic(expected)
    except Exception as exc:
        op.event(str(exc), 'error')
        raise
    result.update(environment=environment or {}, mahal_version=mahal_version)
    op.event('Diagnostic terminé ; aucune écriture USB.', 'success', result)
    return result


def show_dialog(parent, reports, *, environment=None, mahal_version=None, selection_warning=None):
    """GTK dialog. Expensive reads occur in a worker thread, never as root."""
    import threading
    import gi
    gi.require_version('Gtk', '3.0')
    from gi.repository import Gtk, GLib
    if os.geteuid() == 0:
        raise RuntimeError('Le diagnostic ne doit pas etre lance en root.')
    dialog = Gtk.Dialog(title='Mahal - Diagnostic USB', transient_for=parent, modal=True)
    dialog.set_default_size(850, 620)
    dialog.add_button('Fermer', Gtk.ResponseType.CLOSE)
    area = dialog.get_content_area()
    area.set_spacing(8)
    area.set_border_width(12)
    area.pack_start(Gtk.Label(label='Diagnostic en lecture seule : aucune ecriture sur la cle.', xalign=0), False, False, 0)
    row = Gtk.Box(spacing=8)
    combo = Gtk.ComboBoxText()
    refresh = Gtk.Button(label='Actualiser')
    start = Gtk.Button(label='Diagnostiquer')
    for button in (combo, refresh, start):
        row.pack_start(button, button is combo, button is combo, 0)
    area.pack_start(row, False, False, 0)
    status = Gtk.Label(xalign=0)
    status.set_line_wrap(True)
    area.pack_start(status, False, False, 0)
    scroll = Gtk.ScrolledWindow()
    view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
    scroll.add(view)
    area.pack_start(scroll, True, True, 0)
    state = {'entries': [], 'report': None, 'busy': False, 'closed': False}

    def sensitivity():
        idle = not state['busy']
        combo.set_sensitive(idle)
        refresh.set_sensitive(idle)
        start.set_sensitive(idle and combo.get_active() >= 0)

    def execute(fn, done, message):
        if state['busy'] or state['closed']:
            return
        state['busy'] = True
        status.set_text(message)
        sensitivity()
        def finish(result, error):
            if state['closed']:
                return False
            state['busy'] = False
            if error is not None:
                status.set_text('Diagnostic indisponible : ' + str(error))
            else:
                done(result)
            sensitivity()
            return False
        def worker():
            try:
                result = fn()
            except Exception as exc:
                GLib.idle_add(finish, None, exc)
            else:
                GLib.idle_add(finish, result, None)
        threading.Thread(target=worker, daemon=True).start()

    def changed(*_):
        state['report'] = None
        view.get_buffer().set_text('')
        sensitivity()

    def refresh_list(*_):
        state['entries'] = []
        combo.remove_all()
        changed()
        def done(entries):
            state['entries'] = entries
            for e in entries:
                combo.append_text(display_label(e))
            if entries:
                combo.set_active(0)
            status.set_text(f'{len(entries)} disque(s) USB detecte(s).')
        execute(discover, done, 'Recherche des disques USB...')

    def start_diagnostic(*_):
        index = combo.get_active()
        if not 0 <= index < len(state['entries']):
            return
        changed()
        selected = state['entries'][index]
        if selection_warning is not None and not selection_warning(dialog, selected):
            return
        expected = selected['identity']
        def done(report):
            state['report'] = report
            view.get_buffer().set_text(render(report))
            status.set_text('Diagnostic terminé. Rapport et journal enregistrés automatiquement dans Documents/Mahal.')
        execute(lambda: record_diagnostic(expected, reports, environment=environment, mahal_version=mahal_version), done, 'Collecte des informations...')

    combo.connect('changed', changed)
    refresh.connect('clicked', refresh_list)
    start.connect('clicked', start_diagnostic)
    dialog.show_all()
    refresh_list()
    dialog.run()
    state['closed'] = True
    dialog.destroy()


def self_test():
    import tempfile
    import unittest
    from unittest.mock import patch

    class DiagnosticTests(unittest.TestCase):
        def setUp(self):
            self.temp = tempfile.TemporaryDirectory(prefix='mahal-diagnostics-test-')
            self.addCleanup(self.temp.cleanup)
            self.root = Path(self.temp.name)
            self.sys_block = self.root / 'class/block'
            self.sys_block.mkdir(parents=True)
            self.controller = self.root / 'devices/pci0000:00/0000:00:14.0'
            self.usb = self.controller / 'usb2/2-1/2-1.3'
            self.block = self.usb / '2-1.3:1.0/host0/target0:0:0/0:0:0:0/block/sdb'
            self.block.mkdir(parents=True)
            (self.sys_block / 'sdb').symlink_to(self.block)
            for k, v in {'idVendor': '1234', 'idProduct': 'abcd', 'speed': '480', 'serial': 'USB-SERIAL',
                         'manufacturer': 'Test', 'product': 'Flash', 'busnum': '2', 'devnum': '4',
                         'devpath': '1.3', 'version': '3.20'}.items():
                (self.usb / k).write_text(v)
            (self.block / 'diskseq').write_text('12')
            (self.block / 'queue').mkdir()
            (self.block / 'queue/write_cache').write_text('write back')
            self.disk = {'type': 'disk', 'path': '/dev/sdb', 'kname': 'sdb', 'tran': 'usb',
                         'maj:min': '8:16', 'size': 32 * 2**30, 'model': 'Flash', 'serial': 'USB-SERIAL',
                         'ro': False, 'pttype': 'gpt', 'children': [{'type': 'part', 'path': '/dev/sdb1',
                         'kname': 'sdb1', 'maj:min': '8:17', 'fstype': 'vfat', 'size': 31 * 2**30,
                         'mountpoints': ['/media/test/My USB']}]}

        def test_negotiated_speed_480_not_descriptor(self):
            entry = discover([self.disk], self.sys_block)[0]
            self.assertEqual(entry['usb']['speed']['mbps'], 480)
            self.assertTrue(entry['usb']['speed']['warning'])
            self.assertEqual(entry['usb']['usb_descriptor_version'], '3.20')

        def test_super_speed(self):
            for speed in ('5000', '10000', '20000'):
                self.assertIsNone(speed_info(speed)['warning'])
                self.assertEqual(speed_info(speed)['mbps'], float(speed))

        def test_unknown_speed_not_guessed(self):
            for speed in (None, '', 'bad', 'NaN', '0', '-1', 'inf'):
                self.assertIsNone(speed_info(speed)['mbps'])
                self.assertIsNone(speed_info(speed)['warning'])

        def test_nearest_usb_device_and_controller(self):
            # Parent hub must not be used in place of the storage device.
            (self.usb.parent / 'idVendor').write_text('1111')
            (self.usb.parent / 'idProduct').write_text('2222')
            (self.usb.parent / 'speed').write_text('5000')
            report = usb_details(self.block)
            self.assertEqual(report['port'], '2-1.3')
            self.assertEqual(report['vendor_id'], '1234')
            self.assertEqual(report['controller'], str(self.controller))

        def test_disappearing_device_does_not_inherit_hub_speed(self):
            (self.usb.parent / 'idVendor').write_text('1111')
            (self.usb.parent / 'idProduct').write_text('2222')
            (self.usb.parent / 'speed').write_text('5000')
            (self.usb / 'idVendor').unlink()
            self.assertIsNone(usb_details(self.block))

        def test_usb_bridge_without_tran(self):
            disk = dict(self.disk, tran=None)
            self.assertEqual(len(discover([disk], self.sys_block)), 1)

        def test_non_usb_and_partition_ignored(self):
            disk = dict(self.disk, tran='nvme', kname='nvme0n1', path='/dev/nvme0n1')
            self.assertEqual(discover([disk, self.disk['children'][0]], self.sys_block), [])

        def test_missing_sysfs_no_speed_guess(self):
            disk = dict(self.disk, kname='missing')
            self.assertIsNone(discover([disk], self.sys_block)[0]['usb'])

        def test_mountinfo_escaped_names_and_options(self):
            text = r'21 1 8:17 / /media/test/My\040USB rw,nosuid,nodev - vfat /dev/sdb1 rw,flush,uid=1000'
            info = volume_details(self.disk, text)[1]['mounts'][0]
            self.assertEqual(info['mountpoint'], '/media/test/My USB')
            self.assertIn('nosuid', info['mount_options'])
            self.assertIn('flush', info['super_options'])

        def test_block_cache_unknown_fields(self):
            queue = queue_details(self.block)
            self.assertEqual(queue['write_cache'], 'write back')
            self.assertIsNone(queue['fua'])

        def test_event_association_avoids_prefix_matches(self):
            events = associated_events('usb 2-1.3: reset\nusb 2-1.30: error\n[sdb] I/O error\nsdb10: error\nsdb1: mounted',
                                       ['sdb', 'sdb1'], '2-1.3')
            self.assertEqual(len(events), 3)
            self.assertEqual(sum(e['possible_error'] for e in events), 2)

        def test_kernel_unavailable_not_no_errors(self):
            with patch(__name__ + '.run', return_value=subprocess.CompletedProcess([], 1, '', 'permission denied')):
                self.assertEqual(kernel_events(self.disk, None)['status'], 'unavailable')

        def test_target_changed_before_diagnostic(self):
            expected = discover([self.disk], self.sys_block)[0]['identity']
            with patch(__name__ + '.discover', return_value=[]):
                with self.assertRaisesRegex(RuntimeError, 'Actualise'):
                    diagnostic(expected)

        def test_target_changed_during_diagnostic(self):
            entries = discover([self.disk], self.sys_block)
            with patch(__name__ + '.discover', side_effect=[entries, []]), \
                    patch(__name__ + '.block_sysfs', return_value=self.block), \
                    patch(__name__ + '.kernel_events', return_value={'status': 'unavailable', 'events': [], 'detail': 'test'}):
                with self.assertRaisesRegex(RuntimeError, 'pendant le diagnostic'):
                    diagnostic(entries[0]['identity'])

        def test_report_and_private_history(self):
            entries = discover([self.disk], self.sys_block)
            with patch(__name__ + '.discover', return_value=entries), \
                    patch(__name__ + '.block_sysfs', return_value=self.block), \
                    patch(__name__ + '.kernel_events', return_value={'status': 'unavailable', 'events': [], 'detail': 'test'}):
                report = diagnostic(entries[0]['identity'])
            self.assertIn('ATTENTION', render(report))
            base = self.root / 'history'
            a = save_report(report, base)
            b = save_report(report, base)
            self.assertNotEqual(a, b)
            self.assertEqual(a.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(a.read_text()), report)

    return 0 if unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(DiagnosticTests)).wasSuccessful() else 1

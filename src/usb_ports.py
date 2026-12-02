"""Read-only USB port inventory and guided mapping (GPL-3.0-only).
No block device access, mounting, benchmark or sysfs writes.
"""
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile

SYS_USB = Path('/sys/bus/usb/devices')
ROOT = re.compile(r'usb\d+\Z')
DEVICE = re.compile(r'\d+-\d+(?:\.\d+)*\Z')
PORT = re.compile(r'.+-port([1-9]\d*)\Z')
MAX_HISTORY = 500


def read(path):
    try:
        return path.read_text(encoding='utf-8', errors='replace').strip()
    except OSError:
        return None


def speed(raw):
    try:
        value = float(raw)
    except (ValueError, TypeError):
        return None
    return value if math.isfinite(value) and 0 < value <= 1000000 else None


def link_text(value):
    if value is None:
        return 'vitesse inconnue'
    if value >= 1000:
        return f'{value/1000:g} Gbit/s'
    return f'{value:g} Mbit/s'


def resolved(path):
    try:
        return path.resolve(strict=True)
    except OSError:
        return None


def classify(value, port=None):
    """Evidence of a SuperSpeed link or topology, never infer USB2-only from fallback."""
    port = port or {}
    if value is not None and value >= 5000:
        return 'usb3-confirmed', 'USB 3 ou supérieur confirmé par la liaison'
    if port.get('superspeed_topology'):
        text = 'Chemin USB 3 indiqué par la topologie Linux'
        if value is not None and value <= 480:
            text += ' ; liaison actuelle USB 2 ou inférieure'
        return 'usb3-topology', text
    if value is not None and value <= 480:
        return 'usb2-link', 'Liaison USB 2 ou inférieure ; capacité maximale du connecteur non déterminée'
    return 'unknown', 'Capacité maximale du connecteur non déterminée'


def snapshot(root=SYS_USB):
    """Use kernel device and port directories; a missing peer is not negative evidence."""
    if not root.is_dir():
        raise RuntimeError('Topologie USB sysfs indisponible sur ce système.')
    hubs = {}
    leaves = []
    for link in sorted(root.iterdir()):
        if not (ROOT.fullmatch(link.name) or DEVICE.fullmatch(link.name)):
            continue
        path = resolved(link)
        if path is None:
            continue
        if ROOT.fullmatch(link.name) or read(path / 'bDeviceClass') == '09':
            hubs[path] = {'name': link.name, 'speed': speed(read(path / 'speed'))}
        else:
            leaves.append((link.name, path))
    by_path = {}
    for hub, data in hubs.items():
        try:
            interfaces = list(hub.glob('*:*'))
        except OSError:
            continue
        for interface in interfaces:
            # Hub interface directories contain the logical port devices.
            for path in interface.glob('*-port*'):
                match = PORT.fullmatch(path.name)
                actual = resolved(path)
                if not match or actual is None or actual.parent != interface:
                    continue
                number = int(match.group(1))
                by_path[actual] = {'path': str(actual), 'logical_port': f'{data["name"]}:{number}',
                    'hub_path': str(hub), 'number': number, 'hub_speed_mbps': data['speed'],
                    'connect_type': read(actual / 'connect_type') or 'unknown',
                    'location': read(actual / 'location'), 'peer_path': resolved(actual / 'peer')}
    # Only use a peer that is itself a discovered USB port on the same scan.
    for p in by_path.values():
        other = by_path.get(p['peer_path'])
        peer_speed = other['hub_speed_mbps'] if other else None
        p['peer_port'] = other['logical_port'] if other else None
        p['peer_speed_mbps'] = peer_speed
        p['superspeed_topology'] = any(v is not None and v >= 5000 for v in (p['hub_speed_mbps'], peer_speed))
    for p in by_path.values():
        p['peer_path'] = str(p['peer_path']) if p['peer_path'] in by_path else None
    lookup = {(p['hub_path'], p['number']): p for p in by_path.values()}
    devices = []
    for name, path in leaves:
        devnum = read(path / 'devnum')
        vendor, product = read(path / 'idVendor'), read(path / 'idProduct')
        if not devnum or not vendor or not product:
            continue
        route = name.split('-', 1)[1]
        port = lookup.get((str(path.parent), int(route.split('.')[-1])))
        root_hub = next((p for p in path.parents if ROOT.fullmatch(p.name)), None)
        value = speed(read(path / 'speed'))
        code, result = classify(value, port)
        item = {'path': str(path), 'logical_path': name, 'devnum': devnum,
                'vendor_id': vendor, 'product_id': product,
                'manufacturer': read(path / 'manufacturer'), 'product': read(path / 'product'),
                'serial': read(path / 'serial'), 'speed_mbps': value,
                'controller': str(root_hub.parent) if root_hub else None,
                'port_route': route, 'via_hub': '.' in route,
                'descriptor_version': read(path / 'version'), 'port': port,
                'classification': code, 'result': result}
        # Reject disappearing/replaced endpoints; topology alone cannot identify a device.
        if read(path / 'devnum') == devnum and resolved(root / name) == path:
            devices.append(item)
    return {'ports': sorted(by_path.values(), key=lambda p: p['logical_port']), 'devices': devices}


def device_key(device):
    return (device['path'], device['devnum'], device['vendor_id'], device['product_id'], device.get('serial'))


def device_name(device):
    return device.get('product') or f'{device["vendor_id"]}:{device["product_id"]}'


def reference_match(reference, device):
    if reference is None:
        return 'non définie'
    if any(reference[k] != device[k] for k in ('vendor_id', 'product_id')):
        return 'différente ou identifiants modifiés'
    a, b = reference.get('serial'), device.get('serial')
    if a and b:
        return 'identifiants concordants' if a == b else 'différente'
    return 'modèle concordant ; identité physique non vérifiable'


class Guided:
    """Wait for a unique new endpoint, stable over two scans, before selecting it."""
    def __init__(self):
        self.baseline = None
        self.pending = None

    def arm(self, devices):
        self.baseline = {device_key(d) for d in devices}
        self.pending = None

    def poll(self, devices):
        if self.baseline is None:
            return 'idle', None
        current = {device_key(d): d for d in devices}
        # A device removed after arming can be identified on its next appearance.
        self.baseline.intersection_update(current)
        new = set(current) - self.baseline
        if len(new) > 1:
            self.baseline = None
            self.pending = None
            return 'ambiguous', None
        if not new:
            self.pending = None
            return 'waiting', None
        key = next(iter(new))
        if key != self.pending:
            self.pending = key
            return 'waiting', None
        self.baseline = None
        self.pending = None
        return 'found', current[key]


def machine_file():
    ident = read(Path('/etc/machine-id'))
    if not ident or not re.fullmatch(r'[0-9a-fA-F]{32}', ident) or set(ident) == {'0'}:
        raise RuntimeError('Identifiant de machine indisponible ; cartographie non enregistrée.')
    digest = hashlib.sha256(('Mahal USB ports:' + ident.lower()).encode()).hexdigest()[:24]
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    return data / 'mahal' / 'usb-ports' / (digest + '.json')


def read_history(path):
    try:
        obj = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return []
    if not isinstance(obj, dict) or obj.get('schema') != 1 or not isinstance(obj.get('observations'), list):
        raise ValueError('Cartographie existante illisible ; fichier conservé.')
    rows = obj['observations']
    if any(not isinstance(row, dict) or not isinstance(row.get('name'), str) or not isinstance(row.get('device'), dict) for row in rows):
        raise ValueError('Cartographie existante invalide ; fichier conservé.')
    return rows


def save_observation(name, expected, reference=None, path=None, scanner=snapshot):
    name = name.strip()
    if not name or len(name) > 100 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError('Indique un nom de port (1 à 100 caractères, sans retour à la ligne).')
    matches = [d for d in scanner()['devices'] if device_key(d) == device_key(expected)]
    if len(matches) != 1:
        raise RuntimeError('Périphérique déconnecté ou remplacé ; recommence le test.')
    device = matches[0]
    row = {'name': name, 'timestamp': dt.datetime.now(dt.timezone.utc).isoformat(),
           'boot_id': read(Path('/proc/sys/kernel/random/boot_id')),
           'device': device, 'reference_match': reference_match(reference, device)}
    path = path or machine_file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(path.with_suffix('.lock'), os.O_CREAT | os.O_RDWR, 0o600), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = (read_history(path) + [row])[-MAX_HISTORY:]
        fd, tmp = tempfile.mkstemp(prefix='.ports-', dir=path.parent)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump({'schema': 1, 'observations': rows}, f, ensure_ascii=False, indent=2)
                f.write('\n')
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            fd_dir = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd_dir)
            finally:
                os.close(fd_dir)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return row


def render_topology(data):
    if not data['ports']:
        return 'Aucun port logique exposé par le noyau. Le test de branchement reste possible.'
    lines = ['Ports logiques exposés (pas nécessairement des connecteurs externes).',
             'Les liens peer sont les associations USB 2 / SuperSpeed fournies par Linux.\n']
    for p in data['ports']:
        lines.append(f'{p["logical_port"]} | bus {link_text(p["hub_speed_mbps"])} | {p["connect_type"]}'
                     + (f' | pair {p["peer_port"]} ({link_text(p["peer_speed_mbps"])})' if p['peer_port'] else '')
                     + (' | chemin USB 3 indiqué' if p['superspeed_topology'] else ' | capacité physique inconnue'))
    return '\n'.join(lines)


def render_device(d, reference):
    p = d.get('port') or {}
    lines = [d['result'], f'Liaison négociée : {link_text(d["speed_mbps"])} (pas un débit de copie)',
             f'Périphérique : {device_name(d)} | VID:PID {d["vendor_id"]}:{d["product_id"]}',
             f'Chemin : {d["logical_path"]} | contrôleur : {d["controller"] or "inconnu"}',
             f'Port pair USB : {p.get("peer_port") or "non exposé"}',
             f'Clé de référence : {reference_match(reference, d)}']
    if d['via_hub']:
        lines.append('Attention : chemin via un hub ; tester directement sur le PC si possible.')
    if d['speed_mbps'] is None or d['speed_mbps'] <= 480:
        lines.append('Essayer une clé USB 3 connue, sans rallonge ni hub externe ; USB 2 négocié ne prouve pas USB 2 seulement.')
    return '\n'.join(lines)


def render_history(rows):
    if not rows:
        return 'Aucun port cartographié pour cet ordinateur.'
    lines = ['Observations enregistrées (la plus récente en premier). Les noms sont saisis manuellement.\n']
    for row in reversed(rows):
        d = row['device']
        lines.append(f'{row["name"]} — {link_text(d.get("speed_mbps"))} — {d.get("result", "")}'
                     f'\n  {row.get("timestamp", "")} | {d.get("logical_path", "")} | {d.get("product") or d.get("vendor_id", "USB")}')
    return '\n'.join(lines)


def show_dialog(parent, reports):
    import gi
    gi.require_version('Gtk', '3.0')
    from gi.repository import Gtk, GLib
    dialog = Gtk.Dialog(title='Mahal — Tester les ports USB', transient_for=parent, modal=True)
    dialog.add_button('Éjecter la clé USB', 1)
    dialog.add_button('Fermer', Gtk.ResponseType.CLOSE)
    dialog.set_default_size(850, 620)
    box = dialog.get_content_area()
    box.set_spacing(9)
    box.set_border_width(14)
    intro = Gtk.Label(label='Test immédiat en lecture seule. Utilise de préférence une clé USB 3 déjà vérifiée. '
        'Éjecte proprement les supports montés avant de les déplacer ; ne débranche jamais une clé en cours de travail.', xalign=0)
    intro.set_line_wrap(True)
    box.pack_start(intro, False, False, 0)
    controls = Gtk.Box(spacing=8)
    arm = Gtk.Button(label='Détecter le prochain branchement')
    reference_button = Gtk.Button(label='Définir comme référence')
    controls.pack_start(arm, False, False, 0)
    controls.pack_start(reference_button, False, False, 0)
    box.pack_start(controls, False, False, 0)
    combo = Gtk.ComboBoxText()
    box.pack_start(combo, False, False, 0)
    status = Gtk.Label(label='Sélectionne un périphérique ou lance la détection guidée.', xalign=0)
    status.set_line_wrap(True)
    box.pack_start(status, False, False, 0)
    result = Gtk.Label(xalign=0)
    result.set_line_wrap(True)
    result.set_selectable(True)
    box.pack_start(result, False, False, 0)
    naming = Gtk.Box(spacing=8)
    name = Gtk.Entry()
    name.set_max_length(100)
    name.set_placeholder_text('Nom physique : gauche avant, droite, façade…')
    save = Gtk.Button(label='Enregistrer ce port')
    naming.pack_start(name, True, True, 0)
    naming.pack_start(save, False, False, 0)
    box.pack_start(naming, False, False, 0)
    tabs = Gtk.Notebook()
    box.pack_start(tabs, True, True, 0)
    def page(title):
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        scroll.add(view)
        tabs.append_page(scroll, Gtk.Label(label=title))
        return view.get_buffer()
    topology = page('Topologie Linux')
    history = page('Cartographie enregistrée')
    guide = Guided()
    reference = None
    entries = []
    keys = None
    updating = False
    last_topology = None
    guided_record = None
    last_logged = None

    def record_device(d, port_name=None):
        op = reports.Operation('test-port', device_name(d))
        op.event('Test du port USB en lecture seule.')
        op.event(d['result'], 'success', dict(device=d, name=port_name, reference_match=reference_match(reference,d)))

    def end_guided(message, state):
        nonlocal guided_record
        if guided_record:
            guided_record.event(message, state)
            guided_record = None

    def selected():
        index = combo.get_active()
        return entries[index] if 0 <= index < len(entries) else None

    def change(*_):
        nonlocal last_logged
        if updating:
            return
        d = selected()
        result.set_text(render_device(d, reference) if d else 'Aucun périphérique sélectionné.')
        save.set_sensitive(d is not None)
        reference_button.set_sensitive(d is not None)
        key = (device_key(d), d.get('speed_mbps'), d.get('classification')) if d else None
        if key and key != last_logged:
            try:
                record_device(d)
                last_logged = key
            except Exception as exc:
                status.set_text('Rapport non enregistré : ' + str(exc))
        elif key is None:
            last_logged = None

    def load_map():
        try:
            history.set_text(render_history(read_history(machine_file())))
        except (OSError, ValueError, RuntimeError) as exc:
            history.set_text(str(exc))

    def poll():
        nonlocal entries, keys, updating, last_topology
        try:
            data = snapshot()
        except (OSError, RuntimeError) as exc:
            status.set_text(str(exc))
            updating = True
            combo.remove_all()
            entries, keys = [], None
            updating = False
            guide.baseline = None
            guide.pending = None
            try:
                end_guided(str(exc), "error")
            except Exception as error:
                status.set_text(str(error))
            change()
            return True
        old = selected()
        old_key = device_key(old) if old else None
        entries = data['devices']
        new_keys = [(device_key(d), d['speed_mbps'], d['result'], device_name(d)) for d in entries]
        event, found = guide.poll(entries)
        if new_keys != keys:
            updating = True
            combo.remove_all()
            for d in entries:
                combo.append_text(f'{d["logical_path"]} — {device_name(d)} — {link_text(d["speed_mbps"])}')
            index = next((i for i, d in enumerate(entries) if device_key(d) == old_key), -1)
            combo.set_active(index)
            updating = False
            keys = new_keys
        if event == 'found':
            try:
                end_guided('Branchement détecté ; rapport du périphérique enregistré séparément.', 'success')
            except Exception as exc:
                status.set_text(str(exc))
            index = next(i for i, d in enumerate(entries) if device_key(d) == device_key(found))
            combo.set_active(index)
            name.set_text('')
            name.grab_focus()
            status.set_text('Branchement détecté. Indique le nom du port puis enregistre le résultat.')
        elif event == 'ambiguous':
            try:
                end_guided('Plusieurs nouveaux périphériques détectés.', 'error')
            except Exception as exc:
                status.set_text(str(exc))
            status.set_text('Plusieurs nouveaux périphériques détectés. Sélectionne le bon ou relance la détection.')
        elif event == 'waiting':
            status.set_text('En attente d’un nouveau branchement USB…')
        elif old_key and not selected():
            status.set_text('Périphérique déconnecté. Lance un nouveau test.')
        change()
        text = render_topology(data)
        if text != last_topology:
            topology.set_text(text)
            last_topology = text
        return True

    def start_guided(*_):
        nonlocal guided_record
        try:
            end_guided('Nouveau test demandé.', 'cancelled')
            guided_record = reports.Operation('detection-port', device_name(reference) if reference else 'USB')
            guided_record.event('En attente d’un branchement USB.')
            guide.arm(snapshot()['devices'])
            combo.set_active(-1)
            name.set_text('')
            status.set_text('Branche la clé de test sur le port à identifier.')
        except (RuntimeError, OSError, ValueError) as exc:
            try:
                end_guided(str(exc), 'error')
            except Exception:
                pass
            status.set_text(str(exc))

    def choose_reference(*_):
        nonlocal reference
        reference = selected()
        if reference:
            status.set_text('Référence : ' + device_name(reference) + ' — ' + link_text(reference['speed_mbps'])
                + (' ; USB 3 confirmé.' if (reference['speed_mbps'] or 0) >= 5000 else ' ; USB 3 non confirmé sur cette liaison.'))
        change()

    def save_current(*_):
        d = selected()
        if not d:
            return
        try:
            row = save_observation(name.get_text(), d, reference)
            record_device(row['device'], row['name'])
            status.set_text(f'Port « {row["name"]} » enregistré. Éjecte proprement la clé avant le prochain test.')
            load_map()
            tabs.set_current_page(1)
        except (ValueError, RuntimeError, OSError) as exc:
            status.set_text(str(exc))

    combo.connect('changed', change)
    arm.connect('clicked', start_guided)
    reference_button.connect('clicked', choose_reference)
    save.connect('clicked', save_current)
    load_map()
    poll()
    timer = GLib.timeout_add(700, poll)
    dialog.show_all()
    try:
        response = dialog.run()
    finally:
        GLib.source_remove(timer)
        try:
            end_guided('Fenêtre fermée avant la détection.', 'cancelled')
        finally:
            dialog.destroy()
    return response == 1


def self_test():
    import unittest
    from unittest.mock import patch

    class Tests(unittest.TestCase):
        def setUp(self):
            t = tempfile.TemporaryDirectory()
            self.addCleanup(t.cleanup)
            self.base = Path(t.name)
            self.root = self.base / 'sys' / 'bus' / 'usb' / 'devices'
            self.root.mkdir(parents=True)
            self.controller = self.base / 'sys' / 'devices' / 'pci' / '0000:00:14.0'
            self.h2 = self.hub('usb1', '480')
            self.h3 = self.hub('usb2', '5000')
            self.p2 = self.port(self.h2, '1-0:1.0', 'usb1-port3')
            self.p3 = self.port(self.h3, '2-0:1.0', 'usb2-port1')

        def attributes(self, path, **values):
            path.mkdir(parents=True, exist_ok=True)
            for k, v in values.items():
                (path / k).write_text(str(v))
            return path

        def hub(self, name, rate):
            path = self.attributes(self.controller / name, speed=rate, bDeviceClass='09')
            (self.root / name).symlink_to(path)
            return path

        def port(self, hub, interface, name):
            return self.attributes(hub / interface / name, connect_type='hotplug')

        def leaf(self, hub=None, name='1-3', rate='480', serial='ABC', number='4'):
            hub = hub or self.h2
            path = self.attributes(hub / name, speed=rate, bDeviceClass='00', devnum=number,
                                  idVendor='abcd', idProduct='1234', product='Test key', serial=serial)
            (self.root / name).symlink_to(path)
            return path

        def scan(self):
            return snapshot(self.root)

        def test_usb2_is_not_physical_usb2(self):
            self.leaf()
            d = self.scan()['devices'][0]
            self.assertEqual(d['classification'], 'usb2-link')
            self.assertIn('non déterminée', d['result'])

        def test_peer_indicates_usb3_with_usb2_link(self):
            (self.p2 / 'peer').symlink_to(self.p3)
            (self.p3 / 'peer').symlink_to(self.p2)
            self.leaf()
            d = self.scan()['devices'][0]
            self.assertEqual(d['classification'], 'usb3-topology')
            self.assertEqual(d['port']['peer_port'], 'usb2:1')
            self.assertEqual(d['speed_mbps'], 480)

        def test_usb3_confirmed(self):
            self.leaf(self.h3, '2-1', '5000')
            self.assertEqual(self.scan()['devices'][0]['classification'], 'usb3-confirmed')

        def test_higher_speeds(self):
            for n in (5000, 10000, 20000, 40000):
                self.assertEqual(classify(n)[0], 'usb3-confirmed')
            self.assertEqual(link_text(10000), '10 Gbit/s')

        def test_missing_speed(self):
            p = self.leaf()
            (p / 'speed').unlink()
            self.assertEqual(self.scan()['devices'][0]['classification'], 'unknown')
            self.assertIsNone(speed('nan'))
            self.assertIsNone(speed('inf'))

        def test_unknown_peer_not_guessed(self):
            (self.p2 / 'peer').symlink_to(self.base / 'missing')
            self.leaf()
            self.assertEqual(self.scan()['devices'][0]['classification'], 'usb2-link')

        def test_unoccupied_ports(self):
            data = self.scan()
            self.assertEqual(len(data['ports']), 2)
            self.assertEqual(data['devices'], [])
            self.assertTrue(data['ports'][1]['superspeed_topology'])

        def test_hubs_not_selectable_but_route_detected(self):
            hub = self.attributes(self.h2 / '1-3', bDeviceClass='09', speed='480')
            (self.root / '1-3').symlink_to(hub)
            self.port(hub, '1-3:1.0', '1-3-port2')
            self.leaf(hub, '1-3.2')
            d, = self.scan()['devices']
            self.assertTrue(d['via_hub'])
            self.assertEqual(d['port']['logical_port'], '1-3:2')

        def test_guided_wait_and_detection(self):
            g = Guided()
            g.arm(self.scan()['devices'])
            self.leaf()
            devices = self.scan()['devices']
            self.assertEqual(g.poll(devices)[0], 'waiting')
            self.assertEqual(g.poll(devices), ('found', devices[0]))
            self.assertEqual(g.poll(devices)[0], 'idle')

        def test_guided_existing_device_not_new(self):
            self.leaf()
            devices = self.scan()['devices']
            g = Guided()
            g.arm(devices)
            self.assertEqual(g.poll(devices)[0], 'waiting')
            self.assertEqual(g.poll([])[0], 'waiting')
            self.assertEqual(g.poll(devices)[0], 'waiting')
            self.assertEqual(g.poll(devices)[0], 'found')

        def test_guided_ambiguous(self):
            g = Guided()
            g.arm([])
            self.leaf()
            self.leaf(self.h3, '2-1', '5000')
            self.assertEqual(g.poll(self.scan()['devices'])[0], 'ambiguous')

        def test_reference(self):
            self.leaf()
            d = self.scan()['devices'][0]
            self.assertEqual(reference_match(d, d), 'identifiants concordants')
            self.assertIn('non vérifiable', reference_match(dict(d, serial=''), d))
            self.assertEqual(reference_match(dict(d, serial='other'), d), 'différente')

        def test_mapping_persistent_and_private(self):
            self.leaf()
            d = self.scan()['devices'][0]
            path = self.base / 'map' / 'ports.json'
            save_observation('Gauche', d, path=path, scanner=self.scan)
            save_observation('Droite', d, path=path, scanner=self.scan)
            self.assertEqual([r['name'] for r in read_history(path)], ['Gauche', 'Droite'])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        def test_refuse_stale_save(self):
            self.leaf()
            d = self.scan()['devices'][0]
            (self.root / '1-3').unlink()
            path = self.base / 'ports.json'
            with self.assertRaisesRegex(RuntimeError, 'déconnecté'):
                save_observation('Gauche', d, path=path, scanner=self.scan)
            self.assertFalse(path.exists())

        def test_refuse_invalid_name_and_corrupt_history(self):
            self.leaf()
            d = self.scan()['devices'][0]
            path = self.base / 'ports.json'
            with self.assertRaises(ValueError):
                save_observation('  ', d, path=path, scanner=self.scan)
            path.write_text('broken')
            with self.assertRaises(ValueError):
                save_observation('Gauche', d, path=path, scanner=self.scan)
            self.assertEqual(path.read_text(), 'broken')

        def test_machine_separation(self):
            with patch.dict(os.environ, {'XDG_DATA_HOME': str(self.base)}), \
                    patch(__name__ + '.read', return_value='1'*32):
                a = machine_file()
            with patch.dict(os.environ, {'XDG_DATA_HOME': str(self.base)}), \
                    patch(__name__ + '.read', return_value='2'*32):
                b = machine_file()
            self.assertNotEqual(a, b)
            self.assertNotIn('1'*32, a.name)

        def test_missing_sysfs(self):
            with self.assertRaises(RuntimeError):
                snapshot(self.base / 'missing')

    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

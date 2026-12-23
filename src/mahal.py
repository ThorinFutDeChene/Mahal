#!/usr/bin/env python3
"""Mahal - Créateur USB Windows/SCCM (Ubuntu MATE, GTK3, systemd).
Le traitement est un service système indépendant. Pas de modification du SWAP.
"""
import contextlib
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

FAT_MAX = 2**32 - 1
CHUNK = 4 * 1024 * 1024
COLUMNS = 'NAME,PATH,KNAME,TYPE,TRAN,MODEL,SERIAL,SIZE,FSTYPE,LABEL,UUID,MOUNTPOINTS,MAJ:MIN,RO,PTTYPE,PARTTYPE,PARTUUID'
DEPS = ('pkexec', 'lsblk', 'mount', 'umount', 'parted', 'partprobe',
        'udevadm', 'mkfs.fat', 'fsck.fat', 'wimlib-imagex', 'blockdev', 'sync',
        'systemd-run', 'systemctl', 'mountpoint')


def fail(message):
    raise RuntimeError(message)


def cmd(*args):
    result = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors='replace',
                            env={**os.environ, 'LC_ALL': 'C'}, check=False)
    if result.returncode:
        fail(f"{args[0]} : {result.stdout.strip() or 'échec de la commande'}")
    return result.stdout


def disks():
    return json.loads(cmd('lsblk', '--json', '--bytes', '--output', COLUMNS))['blockdevices']


def walk(node):
    yield node
    for child in node.get('children', []):
        yield from walk(child)


def mounts(node):
    return [p for p in (node.get('mountpoints') or []) if p]


def identity(disk):
    sysfs = Path('/sys/class/block') / disk['kname']
    seq = sysfs / 'diskseq'
    return dict(path=disk['path'], major_minor=disk['maj:min'], size=disk['size'],
                serial=disk.get('serial'), model=disk.get('model'),
                sysfs=str(sysfs.resolve(strict=True)),
                diskseq=seq.read_text().strip() if seq.exists() else None)


def user_mount(path, user):
    return any(path.startswith(base + '/') for base in
               (f'/media/{user}', f'/run/media/{user}'))


def check_disk(disk, user, owned_mounts=()):
    if disk['type'] != 'disk' or disk.get('tran') != 'usb' or disk.get('ro'):
        fail('Le périphérique doit être un disque USB accessible en écriture.')
    for node in walk(disk):
        if node['type'] not in ('disk', 'part'):
            fail('Périphérique complexe ou actif (LVM, RAID, chiffrement, etc.).')
        holders = Path('/sys/class/block') / node['kname'] / 'holders'
        if holders.exists() and any(holders.iterdir()):
            fail('Le disque est utilisé par un autre périphérique bloc.')
        if any(not user_mount(p, user) and p not in owned_mounts for p in mounts(node)):
            fail('Le disque contient un montage système, du swap ou un montage non autorisé.')


def selected_disk(folder, user):
    folder = str(Path(folder).resolve(strict=True))
    for disk in disks():
        for node in walk(disk):
            if folder in mounts(node):
                check_disk(disk, user)
                return disk, node, folder
    fail('Sélectionne la racine de la clé USB montée, pas un sous-dossier.')


def volume_identity(node):
    """Snapshot of a selectable block volume, never a pathname supplied by a chooser."""
    return {key: node.get(key) for key in ('path', 'maj:min', 'type', 'size', 'uuid',
                                           'partuuid', 'fstype', 'parttype', 'label')}


def volume_mount(node, user):
    paths = mounts(node)
    if len(paths) != 1 or not user_mount(paths[0], user):
        fail('Benchmark : le volume doit être monté une seule fois dans la session.')
    path = paths[0]
    if str(Path(path).resolve(strict=True)) != path or not Path(path).is_dir():
        fail('Point de montage USB non vérifiable.')
    st = os.stat(path)
    if f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}' != node['maj:min']:
        fail('Le montage ne correspond pas au volume bloc (FUSE ou montage complexe).')
    if not os.access(path, os.W_OK | os.X_OK):
        fail('Le volume USB n’est pas accessible en écriture.')
    return path


def raw_iso_volume(disk):
    # ISO9660 is a selector hint, not proof of a complete image or bootability.
    return any(n.get('fstype') == 'iso9660' for n in walk(disk))


def raw_verify_selection(config):
    return (config.get('mode') == 'verify' and
            (config.get('selected_volume') or {}).get('type') == 'disk')


def volume_for_mode(disk, node, user, mode):
    if mode not in ('create', 'resume', 'verify', 'benchmark'):
        fail('Mode de sélection invalide.')
    if node.get('ro') or type(node.get('size')) is not int or node['size'] <= 0:
        fail('Volume en lecture seule ou capacité inconnue.')
    if node.get('type') not in ('disk', 'part'):
        fail('Type de volume non pris en charge.')
    if mode == 'verify' and node is disk and raw_iso_volume(disk):
        if not re.fullmatch(r'/dev/sd[a-z]+', disk['path']):
            fail('Vérification RAW : disque USB entier compatible requis.')
        return None
    if node['type'] == 'disk' and disk.get('children'):
        fail('Sélectionnez une partition du disque.')
    if mode == 'verify' and raw_iso_volume(disk):
        fail('Image hybride : sélectionner le disque entier pour la vérification RAW.')
    if mode in ('resume', 'verify'):
        p = partition(disk, node['path'])
        if p.get('fstype') != 'vfat' or not p.get('uuid') or not p.get('partuuid'):
            fail('Reprise / vérification : partition FAT32 MBR/LBA ou GPT/EFI historique identifiable requise.')
    if mode == 'benchmark':
        if not node.get('fstype'):
            fail('Aucun système de fichiers détecté.')
        return volume_mount(node, user)
    return None


def usb_volume_choices(user, mode, available=None, reserved=()):
    """Read-only inventory; no mounting, formatting or privileged operation."""
    result = []
    for disk in disks() if available is None else available:
        try:
            check_disk(disk, user)
            expected = identity(disk)
            # Unmounted selections rely on a stable kernel instance as well as
            # partition identity. Never accept a name/size-only disk match.
            if not expected.get('diskseq') or any(disk_conflict(old, expected) for old in reserved):
                continue
        except (RuntimeError, OSError, ValueError, KeyError):
            continue
        if mode in ('raw', 'prepare'):
            try:
                no_active_swap(disk)
                require_unmounted_target(disk)
                usb_single_storage(disk)
                if not re.fullmatch(r'/dev/sd[a-z]+', expected['path']):
                    continue
                result.append(dict(disk=expected, volume=volume_identity(disk), mount=None, mounts=[]))
            except (RuntimeError, OSError, ValueError, KeyError):
                pass
            continue
        nodes = ([disk] if mode == 'verify' and raw_iso_volume(disk) else
                 [n for n in walk(disk) if n.get('type') == 'part'] or [disk])
        for node in nodes:
            try:
                path = volume_for_mode(disk, node, user, mode)
            except (RuntimeError, OSError, ValueError, KeyError):
                continue
            result.append(dict(disk=expected, volume=volume_identity(node), mount=path,
                               mounts=[m for n in walk(disk) for m in mounts(n)] if mode=='verify' and node is disk else mounts(node)))
    return result


def resolve_usb_volume(expected, volume, user, mode):
    if not expected.get('diskseq'):
        fail('Identifiant d’instance du disque indisponible.')
    disk = current_disk(expected, user)
    matches = [n for n in walk(disk) if volume_identity(n) == volume]
    if len(matches) != 1:
        fail('Le volume sélectionné a changé ou a disparu. Actualisez la liste.')
    node = matches[0]
    if mode in ('raw', 'prepare'):
        if node is not disk or not re.fullmatch(r'/dev/sd[a-z]+', disk['path']):
            fail('Le contrôle brut exige un disque USB entier compatible.')
        no_active_swap(disk)
        require_unmounted_target(disk)
        usb_single_storage(disk)
        return disk, node, None
    path = volume_for_mode(disk, node, user, mode)
    return disk, node, path


def current_disk(expected, user):
    for disk in disks():
        if disk['path'] == expected['path']:
            if identity(disk) != expected:
                fail('La clé USB a changé depuis sa sélection. Opération interrompue.')
            check_disk(disk, user)
            return disk
    fail('La clé USB sélectionnée a été déconnectée.')


def source_not_on_target(iso, disk):
    st = iso.stat()
    if not stat.S_ISREG(st.st_mode):
        fail('Le fichier ISO doit être un fichier ordinaire.')
    dev = f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'
    # A FUSE mount can have a different st_dev from its backing partition.
    # Refuse the selected disk's mount tree as well as direct device matches.
    resolved = iso.resolve(strict=True)
    for node in walk(disk):
        if dev == node['maj:min']:
            fail("L'ISO se trouve sur la clé cible. Copie-le sur le PC.")
        for path in mounts(node):
            if not path.startswith('/'):
                continue
            root = Path(path).resolve(strict=True)
            if resolved == root or root in resolved.parents:
                fail("L'ISO se trouve sur la clé cible (arborescence du montage). Copie-le sur le PC.")


def unmount_user_volumes(disk):
    for node in walk(disk):
        for path in mounts(node):
            cmd('umount', '--', path)


def progress(stage, percent, message):
    print(json.dumps(dict(stage=stage, percent=int(percent), message=message),
                     ensure_ascii=False), flush=True)


def inventory(root, guard=None, tick=None):
    """Précontrôle de la structure, des noms FAT et des tailles de fichiers."""
    directories, files, names = [], [], set()
    for parent, dirs, filenames in os.walk(root, onerror=lambda e: fail(str(e))):
        if guard:
            guard.check()
        seen = set()
        for name in dirs + filenames:
            path = Path(parent) / name
            rel = path.relative_to(root)
            if (name.casefold() in seen or name.endswith((' ', '.')) or
                    any(c in '<>:"/\\|?*' or ord(c) < 32 for c in name)):
                fail(f'Nom incompatible FAT32 : {rel}')
            seen.add(name.casefold())
            if path.is_symlink():
                fail(f'Lien symbolique non compatible FAT32 : {rel}')
            names.add(rel.as_posix().casefold())
        for name in dirs:
            directories.append((Path(parent) / name).relative_to(root))
        for name in filenames:
            path = Path(parent) / name
            st = path.stat()
            if not stat.S_ISREG(st.st_mode):
                fail(f'Fichier spécial non pris en charge : {path.name}')
            if st.st_size > FAT_MAX:
                fail(f'Fichier trop grand pour FAT32 : {path.relative_to(root)}\n'
                     'Aucun fichier SCCM ne sera découpé ou modifié automatiquement.')
            files.append((path.relative_to(root), st.st_size))
            if guard:
                guard.check()
            if tick:
                tick(len(files), len(directories))
    for required in ('efi/boot/bootx64.efi', 'sources/boot.wim'):
        if required not in names or not any(rel.as_posix().casefold() == required and size > 0
                                            for rel, size in files):
            fail(f"L'ISO ne contient pas le fichier Windows UEFI requis : {required}")
    return directories, files


def capacity_estimate(disk_bytes, dirs, files, iso_bytes):
    """Conservative estimate, not a physical-capacity certification.

    Keep the established 64 KiB per entry / 64 MiB allowance, and allow
    for larger FAT tables and GPT on large disks. Actual allocation depends
    on mkfs geometry; stage_copy also checks the mounted free space.
    """
    logical = sum(size for _, size in files)
    # Worst case for two 32-bit FAT tables with 512-byte allocation units.
    structures = max(64 * 2**20, ((disk_bytes + 511) // 512) * 8 + 4 * 2**20)
    margin = (len(files) + len(dirs)) * 65536 + structures
    required = logical + margin
    return dict(iso_bytes=iso_bytes, logical_bytes=logical, disk_bytes=disk_bytes,
                margin_bytes=margin, required_bytes=required, spare_bytes=disk_bytes-required,
                sufficient=required <= disk_bytes,
                method='Estimation prudente avant écriture : volume logique + 64 Kio par entrée + structures FAT/GPT ; capacité annoncée, non test F3.')


def capacity_preflight(disk, dirs, files, iso_bytes, report):
    c = capacity_estimate(disk['size'], dirs, files, iso_bytes)
    report.metrics.metadata['capacity_preflight'] = c
    report.emit(1, 21, f"Contrôle de capacité avant écriture : support {gib(c['disk_bytes'])} ; "
                f"ISO {gib(c['iso_bytes'])} ; contenu {gib(c['logical_bytes'])} ; "
                f"requis estimé {gib(c['required_bytes'])} (marge FAT/GPT {gib(c['margin_bytes'])}) ; "
                + ('capacité suffisante selon estimation.' if c['sufficient'] else 'REFUS : capacité insuffisante, aucune écriture USB.'),
                force=True)
    if not c['sufficient']:
        raise CapacityInsufficient('Capacité USB insuffisante avant partitionnement / formatage (marge FAT/GPT comprise).',
                                   'preflight', c['disk_bytes'], c['required_bytes'])
    return c


def volume_label(src, files, iso):
    # ConfigMgr utilise les 11 premiers caractères de l'étiquette du média.
    label = None
    for rel, _ in files:
        if rel.as_posix().casefold() == 'medialabel.txt':
            try:
                text = (src / rel).read_text(encoding='utf-8-sig', errors='replace')
                match = re.search(r'^\s*label\s*=\s*(.+?)\s*$', text, re.I | re.M)
                if match:
                    label = match.group(1)
            except OSError:
                pass
            break
    fallback = 'M2110' if 'M2110' in iso.name.upper() else 'BOOTUSB'
    label = re.sub(r'[^A-Z0-9 _-]', '_', (label or fallback).upper())[:11].strip()
    return label or fallback


VERSION = '2.0.0-rc4-dev42'
# Keep the original root-owned job store and global lock for RC1/RC2 compatibility.
# Changing it would hide earlier checkpoints and permit concurrent legacy workers.
BASE = Path('/var/lib/thorinux-cle-usb-v2')
ESP = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
MBR_FAT32_LBA = {'0xc', '0x0c'}
MBR_PARTUUID = r'(?!00000000-)[0-9a-f]{8}-01'
MBR_MAX_BYTES = 2**32 * 512  # conservative limit, including on 4Kn devices
CACHE_WINDOW = 64 * 2**20
SYNC_WINDOW = 256 * 2**20
SYNC_SECONDS = 10
MIN_MEMORY = 512 * 2**20
MEMORY_TIMEOUT = 120
PSI_LIMIT = 10.0
PSI_RECOVER = 2.0
MIN_RECOVER = 768 * 2**20
MAX_PARALLEL = 2
UNIT_PREFIX = 'thorinux-cle-usb-v2-'
INACTIVE_UNITS = {'inactive', 'failed'}
PARALLEL_LIMIT = 1536 * 2**20
PARALLEL_RECOVER = 2 * 2**30
TERMINAL = {'success', 'error', 'cancelled', 'interrupted'}
stop_requested = False


class Cancelled(RuntimeError):
    pass


BATTERY_STOP_PERCENT = 10
BATTERY_WARNING_PERCENT = 20
BATTERY_HEALTH_WARNING_PERCENT = 60
BATTERY_RESERVE_SECONDS = 300
BATTERY_WARNING_SECONDS = 900
BATTERY_CONFIRM_SAMPLES = 3
POWER_SUPPLY = Path('/sys/class/power_supply')


def power_snapshot(root=None):
    """Only system batteries; unknown telemetry never fabricates zero charge.

    Keep DEV14 source/charge policy. Derive time to the protective charge
    threshold only from consistent kernel energy/power or charge/current
    pairs. A rate is a snapshot, not a promise of remaining runtime.
    """
    root = POWER_SUPPLY if root is None else Path(root)
    def read(path, name):
        return optional_text(path / name)
    def number(path, name, signed=False):
        try:
            value = int(read(path, name))
            if signed:
                value = abs(value)
            return value if 0 <= value < 2**53 else None
        except (ValueError, TypeError):
            return None
    result = dict(source='unknown', percent=None, method=None, batteries=[],
                  threshold_percent=BATTERY_STOP_PERCENT,
                  warning_percent=BATTERY_WARNING_PERCENT,
                  reserve_limit_seconds=BATTERY_RESERVE_SECONDS,
                  seconds_to_stop=None, estimate_method=None,
                  health_percent=None, health_complete=False,
                  source_quality='uncertain', power_issues=[], external_supplies=[])
    try:
        supplies = sorted(root.iterdir())
    except OSError:
        result['power_issues'] = ['inventory_incomplete']
        return result
    external = []
    packs = []
    absent_packs = 0
    inventory_incomplete = False
    for path in supplies:
        kind, scope = read(path, 'type'), read(path, 'scope')
        if scope == 'Device':
            continue
        if kind in (None, 'Unknown'):
            inventory_incomplete = True
        if kind == 'Battery':
            if scope != 'System' and path.name.lower().startswith(('hid-', 'hid_', 'bluez', 'ps-controller')):
                continue
            present = read(path, 'present')
            if present == '0':
                absent_packs += 1
                continue
            if present not in (None, '1'):
                inventory_incomplete = True
            cap = number(path, 'capacity')
            cap = cap if cap is not None and cap <= 100 else None
            packs.append(dict(name=path.name, status=read(path, 'status'), capacity=cap,
                              energy_now=number(path, 'energy_now'), energy_full=number(path, 'energy_full'),
                              energy_full_design=number(path, 'energy_full_design'),
                              power_now=number(path, 'power_now', signed=True),
                              charge_now=number(path, 'charge_now'), charge_full=number(path, 'charge_full'),
                              charge_full_design=number(path, 'charge_full_design'),
                              current_now=number(path, 'current_now', signed=True)))
        elif kind in ('Mains', 'USB', 'USB_DCP', 'USB_CDP', 'USB_ACA', 'USB_C',
                      'USB_PD', 'USB_PD_DRP', 'USB_PD_PPS', 'Wireless', 'UPS', 'BrickID', 'Apple_Brick_ID'):
            online = read(path, 'online')
            result['external_supplies'].append(dict(name=path.name, type=kind,
                online=(online == '1') if online in ('0','1') else None))
            if online in ('0','1'):
                external.append(online == '1')
    health = []
    for b in packs:
        item = dict(name=b['name'], status=b['status'], percent=b['capacity'],
                    energy_now_uwh=b['energy_now'], energy_full_uwh=b['energy_full'],
                    energy_full_design_uwh=b['energy_full_design'], power_now_uw=b['power_now'],
                    charge_now_uah=b['charge_now'], charge_full_uah=b['charge_full'],
                    charge_full_design_uah=b['charge_full_design'], current_now_ua=b['current_now'],
                    health_percent=None, health_method=None)
        for prefix in ('energy','charge'):
            full, design = b[prefix+'_full'], b[prefix+'_full_design']
            if full is not None and full > 0 and design is not None and design > 0:
                item['health_percent'] = 100 * full / design
                item['health_method'] = prefix
                health.append(item['health_percent'])
                break
        result['batteries'].append(item)
    if health:
        result['health_percent'] = min(health)
        result['health_complete'] = len(health) == len(packs)
    if packs:
        for prefix in ('energy','charge'):
            if all(b[prefix+'_full'] is not None and b[prefix+'_full'] > 0 and
                   b[prefix+'_now'] is not None and b[prefix+'_now'] <= b[prefix+'_full'] for b in packs):
                result['percent'] = 100 * sum(b[prefix+'_now'] for b in packs) / sum(b[prefix+'_full'] for b in packs)
                result['method'] = prefix
                break
        if result['percent'] is None:
            known = [b['capacity'] for b in packs if b['capacity'] is not None]
            if known:
                result['percent'] = min(known)
                result['method'] = 'lowest-reported-capacity'
    if any(external):
        result['source'] = 'ac'
    elif not packs:
        # A peripheral alone, an unreadable inventory or an empty directory
        # does not establish that this computer has no system battery.
        result['source'] = 'no-battery' if (external or absent_packs) and not inventory_incomplete else 'unknown'
    elif any(b['status'] == 'Charging' for b in packs):
        result['source'] = 'ac' if not external else 'unknown'
    elif external or any(b['status'] == 'Discharging' for b in packs):
        result['source'] = 'battery'
    # Source classification remains separate from confidence. In particular,
    # do not change the historical battery stop rule while AC is declared.
    issues = result['power_issues']
    if inventory_incomplete:
        issues.append('inventory_incomplete')
    if result['source'] == 'ac':
        if not any(external):
            issues.append('ac_inferred')
        elif all(s['type']=='UPS' for s in result['external_supplies'] if s['online'] is True):
            issues.append('ups_only')
        if any(b['status']=='Discharging' for b in packs):
            issues.append('ac_discharging')
        if any(b['status'] not in ('Charging','Discharging','Full','Not charging') for b in packs):
            issues.append('pack_status_unknown')
    elif result['source'] == 'unknown' and external and any(b['status']=='Charging' for b in packs):
        issues.append('offline_charging')
    elif result['source'] == 'no-battery':
        issues.append('no_battery_unconfirmed')
    if not any(external) and any(s['online'] is None for s in result['external_supplies']):
        issues.append('external_online_unknown')
    if 'ac_discharging' in issues or 'offline_charging' in issues:
        result['source_quality'] = 'contradictory'
    elif not issues and result['source'] in ('ac','battery'):
        result['source_quality'] = 'confirmed'
    # No assumption that an inactive second pack will discharge next. Estimate
    # only when every present pack provides consistent, same-unit telemetry and
    # reports Discharging. A capacity-only reading still protects below 10%.
    prefix = result['method']
    if result['source'] == 'battery' and prefix in ('energy','charge') and packs:
        rate_key = 'power_now' if prefix == 'energy' else 'current_now'
        if all(b['status'] == 'Discharging' and b[rate_key] is not None and b[rate_key] > 0 and
               (b['capacity'] is None or abs(b['capacity'] - 100*b[prefix+'_now']/b[prefix+'_full']) <= 5)
               for b in packs):
            full = sum(b[prefix+'_full'] for b in packs)
            remaining = sum(b[prefix+'_now'] for b in packs)
            # integer arithmetic until the final division, in seconds.
            seconds = 36 * max(0, 100*remaining - BATTERY_STOP_PERCENT*full) / sum(b[rate_key] for b in packs)
            if 0 <= seconds <= 7*24*3600:
                result['seconds_to_stop'] = seconds
                result['estimate_method'] = prefix + '/' + ('power' if prefix == 'energy' else 'current')
    return result


def battery_low(power):
    return power.get('source') == 'battery' and power.get('percent') is not None and power['percent'] < BATTERY_STOP_PERCENT


def reserve_seconds(power):
    seconds = power.get('seconds_to_stop')
    if (power.get('source') == 'battery' and power.get('estimate_method') in ('energy/power','charge/current')
            and type(seconds) in (float,int) and 0 <= seconds <= 7*24*3600):
        return seconds
    return None


POWER_ISSUE_LABELS = {
    'inventory_incomplete': 'inventaire des alimentations incomplet',
    'ac_inferred': 'secteur déduit de la charge, sans source externe active confirmée',
    'ups_only': 'onduleur seul déclaré actif ; alimentation amont non confirmée',
    'ac_discharging': 'alimentation déclarée active mais batterie en décharge',
    'pack_status_unknown': 'état de charge ou de décharge d’une batterie inconnu',
    'offline_charging': 'sources externes déclarées hors ligne mais batterie en charge',
    'no_battery_unconfirmed': 'aucune batterie présente détectée, alimentation externe non confirmée',
    'external_online_unknown': 'état en ligne de sources externes indisponible',
}


def battery_risks(power):
    # Ignore unrecognized codes in older or imported display data.
    issues = power.get('power_issues')
    risks = [k for k in POWER_ISSUE_LABELS if isinstance(issues,list) and k in issues]
    if power.get('source') == 'unknown':
        return ('source_unknown', *risks)
    if power.get('source') != 'battery':
        return tuple(risks)
    percent = power.get('percent')
    if percent is None:
        risks.append('charge_unknown')
    elif percent <= BATTERY_WARNING_PERCENT:
        risks.append('low_charge')
    health = power.get('health_percent')
    if health is not None and health <= BATTERY_HEALTH_WARNING_PERCENT:
        risks.append('worn_battery')
    seconds = reserve_seconds(power)
    if seconds is None:
        risks.append('estimate_unknown')
    elif seconds <= BATTERY_WARNING_SECONDS:
        risks.append('short_reserve')
    return tuple(risks)


def power_text(power):
    source = {'ac':'secteur', 'battery':'batterie', 'no-battery':'aucune batterie détectée',
              'unknown':'alimentation indéterminée'}.get(power.get('source'),'alimentation indéterminée')
    if power.get('source') == 'ac' and power.get('source_quality') in ('uncertain','contradictory'):
        source = 'secteur déclaré ou déduit, à vérifier'
    percent = power.get('percent')
    text = 'Alimentation : ' + source + (f' — {percent:.1f} %' if percent is not None else '')
    health = power.get('health_percent')
    if health is not None:
        text += f' | capacité pleine/design min. : {health:.0f} %' + ('' if power.get('health_complete') else ' (partielle)')
    seconds = reserve_seconds(power)
    if seconds is not None:
        text += f' | avant seuil 10 % : ~{seconds/60:.1f} min (estimation instantanée)'
    elif power.get('source') == 'battery':
        text += ' | autonomie avant seuil non estimable'
    return text


def power_warning(power):
    risks = battery_risks(power)
    labels = {'source_unknown':'alimentation non confirmée', 'charge_unknown':'charge inconnue',
              'low_charge':f'charge à {BATTERY_WARNING_PERCENT} % ou moins',
              'worn_battery':'capacité pleine nettement réduite', 'estimate_unknown':'autonomie non estimable',
              'short_reserve':'réserve estimée courte avant le seuil de protection'}
    labels.update(POWER_ISSUE_LABELS)
    source = power.get('source')
    if source not in ('battery','unknown') and not risks:
        return ''
    detail = (' ' + '; '.join(labels[r] for r in risks) + '.') if risks else ''
    if source in ('ac','no-battery'):
        return ('Alimentation à vérifier avant une opération longue.' + detail +
                ' Vérifie le chargeur, la puissance disponible et les batteries. Aucun arrêt automatique sur ce seul constat ; une coupure reste possible.')
    return ('Secteur recommandé avant une opération longue.' + detail +
            ' Une estimation ne garantit pas la durée restante ; une coupure brutale reste possible.')


def battery_stop_reason(reading):
    if reading.get('stop_reason') == 'estimated_reserve':
        return f'Arrêt préventif : réserve estimée avant 10 % inférieure ou égale à {BATTERY_RESERVE_SECONDS//60} min, confirmée par {BATTERY_CONFIRM_SAMPLES} relevés.'
    return 'Arrêt préventif sous 10 %, hors secteur.'


def confirm_power(parent):
    """User-session confirmation, not a privileged authorisation."""
    from gi.repository import Gtk
    reading = power_snapshot()
    if battery_low(reading):
        d = Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.WARNING,
                              buttons=Gtk.ButtonsType.OK,text='Batterie critique : lancement refusé')
        d.format_secondary_text(power_text(reading)+'\nBranche le secteur avant de poursuivre.')
        try: d.run()
        finally: d.destroy()
        return False
    warning = power_warning(reading)
    if not warning:
        return True
    d = Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.WARNING,
                          buttons=Gtk.ButtonsType.OK_CANCEL,text='Alimentation à vérifier : confirmer le lancement ?')
    d.format_secondary_text(power_text(reading)+'\n'+warning)
    d.set_default_response(Gtk.ResponseType.CANCEL)
    try: return d.run()==Gtk.ResponseType.OK
    finally: d.destroy()


def require_safe_power():
    reading = power_snapshot()
    if battery_low(reading):
        fail(power_text(reading) + ' : batterie sous 10 %. Branche le secteur avant de lancer ou reprendre une tâche.')
    return reading


class BatteryMonitor:
    def __init__(self, sample=None, clock=None, on_event=None):
        self.sample = sample or power_snapshot
        self.clock = clock or time.monotonic
        self.on_event = on_event
        self.last = None
        self.reading = None
        self.triggered = None
        self.risk_key = None
        self.risk_last = None
        self.risk_count = 0
        self.event_key = None
        self.events = []
        self.event_count = 0
        self.event_error = None

    def audit(self):
        return dict(power_events=list(self.events), power_event_count=self.event_count,
                    power_last=self.reading, power_event_error=self.event_error)

    def poll(self, force=False):
        # Latch the stop, even if AC comes back while a safe stop is underway.
        if self.triggered is not None:
            return self.triggered
        now = self.clock()
        if not (force or self.last is None or now - self.last >= 1):
            return None
        self.last = now
        previous = self.reading
        self.reading = dict(self.sample())
        power = self.reading
        stop_reason = None
        if battery_low(power):
            stop_reason = 'charge_threshold'
        seconds = reserve_seconds(power)
        percent = power.get('percent')
        if (seconds is not None and seconds <= BATTERY_RESERVE_SECONDS and
                type(percent) in (int,float) and BATTERY_STOP_PERCENT <= percent <= 100):
            key = (power.get('estimate_method'), tuple(b.get('name') for b in power.get('batteries',[])))
            if self.risk_key != key or self.risk_last is None or not 0 <= now-self.risk_last <= 5:
                self.risk_key, self.risk_count, self.risk_last = key, 1, now
            elif now-self.risk_last >= 1:
                self.risk_count += 1
                self.risk_last = now
            if self.risk_count >= BATTERY_CONFIRM_SAMPLES and stop_reason is None:
                stop_reason = 'estimated_reserve'
        else:
            self.risk_key, self.risk_last, self.risk_count = None, None, 0
        if stop_reason:
            self.triggered = dict(power, detected_at=time.time(), stop_reason=stop_reason,
                                  reserve_confirmations=self.risk_count)
        risks = battery_risks(power)
        key = (power.get('source'), power.get('source_quality'), risks, stop_reason)
        if key != self.event_key:
            self.event_key = key
            unplugged = bool(previous and previous.get('source')=='ac' and power.get('source')=='battery')
            message = ('Secteur débranché. ' if unplugged else '') + power_text(power)
            if stop_reason:
                message += ' — ' + battery_stop_reason(self.triggered)
            elif power_warning(power):
                message += ' — ' + power_warning(power)
            event = dict(at=time.time(), kind='stop' if stop_reason else 'unplugged' if unplugged else 'sample-change',
                         source=power.get('source'), risks=list(risks), reading=power,
                         stop_reason=stop_reason, message=message)
            self.event_count += 1
            self.events.append(event)
            self.events = self.events[-64:]
            if self.on_event is not None:
                try:
                    self.on_event(event)
                except Exception as exc:
                    # A failed warning must never suppress a latched safety stop.
                    self.event_error = str(exc)[:500] or type(exc).__name__
        return self.triggered


class BatteryStop(RuntimeError):
    def __init__(self, reading):
        self.reading = reading
        super().__init__('Batterie critique : ' + battery_stop_reason(reading))


class CapacityInsufficient(RuntimeError):
    """An explicit capacity refusal, not an arbitrary I/O failure."""
    def __init__(self, message, stage, available, required):
        super().__init__(message)
        self.detail = dict(stage=stage, available_bytes=available, required_bytes=required,
                           message=message)


# PSI reports percentages of stalled wall-clock time, not percentages of RAM.
MEMORY_POLICY_SCHEMA = 2
MEMORY_PRESSURE_DWELL = 6.0
MEMORY_LIMIT_DWELL = 4.0
MEMORY_RECOVERY_DWELL = 6.0
MEMORY_SAMPLE_MAX_GAP = 4.0


def meminfo():
    fields = {}
    wanted = {'MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree', 'SwapCached',
              'Dirty', 'Writeback', 'AnonPages', 'Cached', 'SReclaimable'}
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            name, _, value = line.partition(':')
            if name in wanted:
                parts = value.split()
                if len(parts) == 2 and parts[1] == 'kB' and parts[0].isdigit():
                    fields[name] = int(parts[0]) * 1024
    except OSError:
        pass
    return fields


def parse_psi(text):
    """PSI averages are percentages; total is cumulative stall microseconds."""
    result = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ('some', 'full'):
            continue
        for token in parts[1:]:
            key, sep, value = token.partition('=')
            if not sep or key not in ('avg10', 'avg60', 'avg300', 'total'):
                continue
            try:
                number = int(value) if key == 'total' else float(value)
                if (key == 'total' and number >= 0) or (key != 'total' and 0 <= number <= 100):
                    result[parts[0] + '_' + key] = number
            except (ValueError, OverflowError):
                continue
    return result


def psi_snapshot(resource):
    if resource not in ('memory', 'io'):
        raise ValueError('Ressource PSI non autorisée.')
    try:
        return parse_psi((Path('/proc/pressure') / resource).read_text())
    except OSError:
        return {}


def memory_pressure(snapshot=None):
    """Global memory FULL stall percentage, last ten seconds (not SOME or I/O)."""
    return (psi_snapshot('memory') if snapshot is None else snapshot).get('full_avg10')


def swap_activity():
    result = {}
    try:
        for line in Path('/proc/vmstat').read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in ('pswpin', 'pswpout') and parts[1].isdigit():
                result[parts[0]] = int(parts[1])
    except OSError:
        pass
    return result


def memory_snapshot():
    m = meminfo()
    p = psi_snapshot('memory')
    io = psi_snapshot('io')
    return dict(schema=MEMORY_POLICY_SCHEMA, sampled_monotonic=time.monotonic(),
                total_bytes=m.get('MemTotal'), available_bytes=m.get('MemAvailable'),
                dirty_bytes=m.get('Dirty'), writeback_bytes=m.get('Writeback'),
                swap_total_bytes=m.get('SwapTotal'), swap_free_bytes=m.get('SwapFree'),
                swap_cached_bytes=m.get('SwapCached'), anon_bytes=m.get('AnonPages'),
                cached_bytes=m.get('Cached'), reclaimable_bytes=m.get('SReclaimable'),
                psi_full_avg10=memory_pressure(p), psi_some_avg10=p.get('some_avg10'),
                psi_memory=p, psi_io=io, swap_pages=swap_activity(),
                service_cgroup=current_cgroup_memory())


def memory_bytes(value):
    return value if type(value) is int and value >= 0 else None


def memory_psi_value(value):
    return value if type(value) in (float, int) and 0 <= value <= 100 else None


def pressure_band(total):
    # Relative reserve on large systems, capped to avoid pausing merely because
    # a workstation owns lots of RAM. This is a policy, not an OOM predictor.
    total = memory_bytes(total)
    return max(PARALLEL_RECOVER, min(4 * 2**30, total // 5 if total else 0))


def parallel_memory_ok(memory, psi):
    available = memory_bytes(memory.get('MemAvailable'))
    psi = memory_psi_value(psi)
    return (available is not None and available >= MIN_RECOVER and psi is not None
            and not (available < pressure_band(memory.get('MemTotal')) and psi >= PSI_LIMIT))


def memory_policy(available, psi, previous, now=None, *, sample=None):
    """One host-wide policy. Dwell timers use monotonic seconds, not check counts.

    Global PSI alone is not evidence that free/reclaimable RAM is exhausted.
    Low absolute headroom remains an immediate protection; PSI needs both a
    bounded RAM reserve and a sustained signal. I/O PSI, dirty/writeback,
    swap counters and soft cgroup throttling are explanatory, never a stand-alone
    reason to suspend every worker. No kernel tuning is performed.
    """
    now = time.monotonic() if now is None else now
    sample = sample or {}
    available = memory_bytes(available)
    psi = memory_psi_value(psi)
    band = pressure_band(sample.get('total_bytes'))
    # No stale dwell or recovery timers across a long gap, reboot, or upgrade.
    last = previous.get('last_memory_sample')
    fresh = (previous.get('memory_schema') == MEMORY_POLICY_SCHEMA and
             type(last) in (float, int) and 0 <= now-last <= MEMORY_SAMPLE_MAX_GAP)
    prior = (previous.get('level') if previous.get('memory_schema') == MEMORY_POLICY_SCHEMA
             and type(last) in (float, int) and 0 <= now-last else 'normal')
    def since(key):
        value = previous.get(key) if fresh else None
        return value if type(value) in (int, float) and 0 <= now-value else now
    near = available is not None and available < band
    severe_signal = near and psi is not None and psi >= PSI_LIMIT
    limited_signal = near and psi is not None and psi >= 3.0
    severe_since = since('severe_since') if severe_signal else None
    limited_since = since('limited_since') if limited_signal else None
    healthy_since = None
    if available is None:
        level, cause = 'critical', 'memory-unavailable'
    elif available < MIN_MEMORY:
        level, cause = 'critical', 'absolute-low'
    elif severe_signal and now-severe_since >= MEMORY_PRESSURE_DWELL:
        level, cause = 'critical', 'sustained-psi-low-reserve'
    elif prior == 'critical':
        # Do not release the critical latch until the recovery condition holds.
        if available < MIN_RECOVER or (near and psi is not None and psi > PSI_RECOVER):
            level, cause = 'critical', 'critical-hysteresis'
        else:
            healthy_since = since('healthy_since')
            if now-healthy_since < MEMORY_RECOVERY_DWELL:
                level, cause = 'critical', 'critical-recovery-dwell'
            else:
                # Give one worker priority after recovery, then restore both.
                level, cause = 'limited', 'critical-recovered'
                healthy_since = now
    elif available < PARALLEL_LIMIT:
        level, cause = 'limited', 'parallel-low-reserve'
    elif limited_signal and now-limited_since >= MEMORY_LIMIT_DWELL:
        level, cause = 'limited', 'sustained-psi-parallel'
    elif prior == 'limited':
        if available < PARALLEL_RECOVER or (near and psi is not None and psi > 1.0):
            level, cause = 'limited', 'parallel-hysteresis'
        else:
            healthy_since = since('healthy_since')
            if now-healthy_since < MEMORY_RECOVERY_DWELL:
                level, cause = 'limited', 'parallel-recovery-dwell'
            else:
                level, cause = 'normal', 'recovered'
                healthy_since = None
    else:
        level = 'normal'
        cause = ('psi-high-with-ram' if not near and psi is not None and psi >= PSI_LIMIT else
                 'psi-pending' if severe_signal or limited_signal else
                 'psi-unavailable' if psi is None else 'normal')
    # Record a time watermark only while there is a timer or restriction. This
    # avoids fsync of the shared scheduler state on every healthy sample.
    tracking = level != 'normal' or severe_since is not None or limited_since is not None
    return dict(memory_schema=MEMORY_POLICY_SCHEMA, level=level, memory_cause=cause,
                pressure_band_bytes=band, severe_since=severe_since,
                limited_since=limited_since, healthy_since=healthy_since,
                last_memory_sample=int(now) if tracking else None)


MEMORY_CAUSES = {
    'memory-unavailable': 'RAM disponible non mesurable ; arrêt prudent si persistant',
    'absolute-low': 'RAM disponible sous 512 Mio',
    'sustained-psi-low-reserve': 'PSI mémoire full avg10 élevé et réserve RAM réduite, dépassement confirmé',
    'critical-hysteresis': 'Réserve de récupération mémoire non atteinte',
    'critical-recovery-dwell': 'Attente de stabilité de la réserve mémoire',
    'critical-recovered': 'Réserve mémoire rétablie ; reprise progressive',
    'parallel-low-reserve': 'Réserve insuffisante pour deux tâches simultanées',
    'sustained-psi-parallel': 'Pression mémoire durable avec réserve réduite ; une tâche prioritaire',
    'parallel-hysteresis': 'Réserve de parallélisme non rétablie',
    'parallel-recovery-dwell': 'Attente de stabilité avant rétablissement du parallélisme',
    'psi-high-with-ram': 'PSI mémoire élevé malgré réserve RAM suffisante ; surveillance sans pause sur ce seul indicateur',
    'psi-pending': 'Pression à confirmer sur une durée minimale',
    'psi-unavailable': 'PSI mémoire indisponible ; seuils RAM maintenus',
    'recovered': 'Parallélisme rétabli',
    'normal': 'Réserve mémoire suffisante',
}


def memory_context_text(sample):
    def amount(value):
        return 'indisponible' if memory_bytes(value) is None else gib(value)
    def percent(value):
        return 'indisponible' if memory_psi_value(value) is None else f'{value:.2f} %'
    io = sample.get('psi_io') or {}
    return ('RAM disponible : ' + amount(sample.get('available_bytes')) + ' / ' + amount(sample.get('total_bytes')) +
            ' ; Dirty : ' + amount(sample.get('dirty_bytes')) + ' ; Writeback : ' + amount(sample.get('writeback_bytes')) +
            ' ; SWAP libre : ' + amount(sample.get('swap_free_bytes')) + ' / ' + amount(sample.get('swap_total_bytes')) +
            ' ; PSI mémoire some/full avg10 : ' + percent(sample.get('psi_some_avg10')) + ' / ' + percent(sample.get('psi_full_avg10')) +
            ' ; PSI I/O some/full avg10 : ' + percent(io.get('some_avg10')) + ' / ' + percent(io.get('full_avg10')) + '.')


def current_cgroup_memory():
    try:
        entry = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::'))
        path = (Path('/sys/fs/cgroup') / entry.lstrip('/')).resolve()
        if Path('/sys/fs/cgroup') not in path.parents and path != Path('/sys/fs/cgroup'):
            return {}
        values = {}
        for name in ('memory.current','memory.swap.current'):
            with contextlib.suppress(OSError,ValueError):
                values[name] = int((path/name).read_text().strip())
        return values
    except (OSError,ValueError,StopIteration):
        return {}


def memory_high():
    # Soft cgroup-v2 throttle, never a hard OOM limit. Adapt to available physical RAM.
    return min(2 * 2**30, max(512 * 2**20, meminfo().get('MemTotal', 4 * 2**30) // 2))


def gib(n):
    return f'{n / 2**30:.2f} Gio'


def source_identity(path):
    s = path.stat()
    return [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns]


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def atomic_json(path, value, mode=0o600, gid=None):
    # Parent root-owned; no user-writable symlinks or temporary filenames.
    fd, tmp = tempfile.mkstemp(prefix='.state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), mode)
            if gid is not None:
                os.fchown(f.fileno(), 0, gid)
            json.dump(value, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def load_checkpoint(job):
    try:
        return read_json(job / 'recovery.json')
    except FileNotFoundError:
        return None


def recovery_mode(cp):
    if not cp or not cp.get('target') or not re.fullmatch(r'[0-9a-f]{64}', cp.get('iso_sha256') or ''):
        return None
    if not all(cp['target'].get(k) for k in ('uuid', 'partuuid')):
        return None
    return 'verify' if cp.get('mode') == 'verify' or cp.get('copy_complete') else 'resume'


def recovery_status(state, unit):
    if unit not in ('inactive', 'failed'):
        return state['status']
    if state['status'] not in TERMINAL:
        return 'interrupted'
    return state['status']


def failure_detail(unit, cp=None):
    if cp and cp.get('boot_id') and cp['boot_id'] != boot_id():
        return 'Redémarrage du système depuis la dernière tentative.'
    try:
        r = subprocess.run(['systemctl', 'show', '-p', 'Result', '-p', 'ExecMainCode',
                            '-p', 'ExecMainStatus', unit], capture_output=True, text=True, timeout=5)
        props = dict(line.split('=', 1) for line in r.stdout.splitlines() if '=' in line)
        result = props.get('Result')
        if result == 'oom-kill':
            return 'Arrêt lié à la pression mémoire (OOM signalé par systemd).'
        if result and result != 'success':
            return f'Systemd : {result} ; code {props.get("ExecMainCode", "?")} / statut {props.get("ExecMainStatus", "?")}.'
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 'Service arrêté sans résultat final ; cause non établie.'


def checkpoint_save(job, cp, gid):
    cp['updated'] = time.time()
    atomic_json(job / 'recovery.json', cp, 0o640, gid)


def initial_checkpoint(config, previous=None):
    return dict(version=VERSION, mode=config['mode'], iso=config['iso'],
                iso_identity=config['iso_identity'], iso_sha256=config.get('expected_sha256'),
                disk=config['disk'], boot_id=boot_id(), created=time.time(),
                target=(previous or {}).get('target'),
                copy_complete=bool((previous or {}).get('copy_complete')),
                previous_job=config.get('previous_job'))


def locate_recovery_disk(cp, available=None):
    """Never infer identity solely from /dev/sdX or capacity/model."""
    if not recovery_mode(cp):
        fail('Aucun point de reprise validé. Aucun formatage automatique.')
    old = cp['disk']
    target = cp['target']
    matches = []
    current_boot = boot_id()
    for disk in disks() if available is None else available:
        if disk.get('type') != 'disk' or disk.get('tran') != 'usb' or disk.get('ro'):
            continue
        if disk.get('size') != old['size'] or disk.get('model') != old.get('model'):
            continue
        try:
            new = identity(disk)
            part = partition(disk)
        except (RuntimeError, OSError):
            continue
        if ((part.get('uuid') or '').upper() != target['uuid'].upper() or
                (part.get('partuuid') or '').lower() != target['partuuid'].lower() or
                part.get('fstype') != 'vfat'):
            continue
        same_instance = (cp.get('boot_id') == current_boot and old.get('diskseq') is not None
                         and new == old)
        # Reconnection/reboot: require a nonempty matching hardware serial as well as both UUIDs.
        serial = (old.get('serial') or '').strip()
        same_hardware = bool(serial and serial == (new.get('serial') or '').strip())
        if same_instance or same_hardware:
            matches.append((disk, part))
    if len(matches) != 1:
        fail('Clé d’origine absente ou identification ambiguë. Reconnecte-la. '
             'Sans numéro de série fiable après reconnexion/redémarrage, utilise la reprise manuelle '
             'uniquement après avoir identifié physiquement la clé. Aucun formatage.')
    return matches[0]


def protected_dir(path, mode=0o755, gid=0):
    path.mkdir(mode=mode, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        fail(f'Répertoire de service non sûr : {path}')
    os.chown(path, 0, gid)
    os.chmod(path, mode)
    return path


def user_dir(uid):
    return BASE / str(uid)


def latest_job(uid):
    try:
        ident = (user_dir(uid) / 'latest').read_text().strip()
    except FileNotFoundError:
        return None
    if not re.fullmatch(r'[0-9a-f]{32}', ident):
        fail('Identifiant de tâche invalide.')
    return user_dir(uid) / ident


def unit_state(unit):
    try:
        r = subprocess.run(['systemctl', 'show', '-p', 'LoadState', '-p', 'ActiveState', unit],
                           capture_output=True, text=True, timeout=5)
        properties = dict(line.split('=', 1) for line in r.stdout.splitlines() if '=' in line)
        if properties.get('LoadState') == 'not-found':
            return 'inactive'
        if r.returncode != 0:
            return 'unknown'
        return properties.get('ActiveState') or 'unknown'
    except (OSError, subprocess.TimeoutExpired):
        return 'unknown'


class SyncAudit:
    """Append-only local trace of calls, not proof of persistence in flash.

    One writer (the job service); two durable records per observed call.
    Instrumentation failures are reported separately and never suppress a
    failed synchronization or change its result. No target-device writes.
    """
    SCOPES = {'fdatasync':'file', 'syncfs':'filesystem',
              'block_flush':'block-device', 'raw_fsync':'block-device', 'unspecified':'unspecified'}
    BLOCK_KEYS = ('read_sectors','write_sectors','read_ops','write_ops',
                  'read_ms','write_ms','busy_ms','queue_ms')

    def __init__(self, clock, wall):
        self.clock, self.wall = clock, wall
        self.path = None
        self.gid = None
        self.reader = None
        self.reader_error = None
        self.sequence = 0
        self.finished = 0
        self.records = 0
        self.errors = 0
        self.last_error = None
        self.telemetry_errors = 0
        self.overhead_seconds = 0.0
        self.last_fs_accepted = 0
        self.last_raw_accepted = 0
        self.write_phase_seconds = {}
        self.by_method = {}
        self.by_reason = {}
        self.last = None

    def attach(self, job, gid, expected):
        self.path = Path(job) / 'sync-events.jsonl'
        self.gid = gid
        try:
            self.reader = load_io_monitor().DiskReader(expected)
        except Exception as exc:
            self.reader_error = str(exc)[:512]

    def context(self):
        if self.path is None:
            return {}
        out = {}
        try:
            m = meminfo()
            out.update(available_bytes=m.get('MemAvailable'), dirty_bytes=m.get('Dirty'),
                       writeback_bytes=m.get('Writeback'), swap_free_bytes=m.get('SwapFree'),
                       psi_memory_full_avg10=memory_pressure(),
                       psi_io_full_avg10=psi_snapshot('io').get('full_avg10'))
        except Exception as exc:
            self.telemetry_errors += 1
            out['memory_error'] = str(exc)[:512]
        if self.reader is not None:
            try:
                counts, speed = self.reader.read()
                out['block'] = counts
                out['link_mbps'] = speed
            except Exception as exc:
                self.telemetry_errors += 1
                out['block_error'] = str(exc)[:512]
        elif self.reader_error:
            self.telemetry_errors += 1
            out['block_error'] = self.reader_error
        return out

    def append(self, event):
        if self.path is None or self.errors:
            return  # preserve any complete prefix after a journal failure
        fd = None
        try:
            line = (json.dumps(event, ensure_ascii=True, separators=(',', ':'), allow_nan=False)+'\n').encode('ascii')
            if len(line) > 65536:
                raise ValueError('Entrée de trace trop longue.')
            flags = os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
            created = False
            try:
                fd = os.open(self.path, flags|os.O_CREAT|os.O_EXCL, 0o640)
                created = True
            except FileExistsError:
                fd = os.open(self.path, flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_mode & 0o022:
                raise RuntimeError('Journal de synchronisation non sûr.')
            if created:
                if os.geteuid() == 0:
                    os.fchown(fd, 0, self.gid)
                os.fchmod(fd, 0o640)
            view = memoryview(line)
            while view:
                n = os.write(fd, view)
                if not n:
                    raise OSError('Écriture de journal incomplète.')
                view = view[n:]
            os.fsync(fd)
            if created:
                fsync_dir(self.path.parent)
            self.records += 1
        except Exception as exc:
            self.errors += 1
            self.last_error = str(exc)[:512] or type(exc).__name__
        finally:
            if fd is not None:
                with contextlib.suppress(OSError): os.close(fd)

    @classmethod
    def block_delta(cls, before, after):
        a, b = before.get('block'), after.get('block')
        if not isinstance(a,dict) or not isinstance(b,dict):
            return None
        if any(type(a.get(k)) is not int or type(b.get(k)) is not int or b[k] < a[k] for k in cls.BLOCK_KEYS):
            return None
        d = {k:b[k]-a[k] for k in cls.BLOCK_KEYS}
        d['read_bytes'] = d.pop('read_sectors')*512
        d['write_bytes'] = d.pop('write_sectors')*512
        return d

    def begin(self, method, reason, phase, written, details):
        t = self.clock()
        self.sequence += 1
        e = dict(schema=1, event='start', sequence=self.sequence, method=method,
                 scope=self.SCOPES.get(method,'unspecified'), reason=reason, phase=phase,
                 at=self.wall(), accepted_session_bytes=written,
                 accepted_since_fs_sync_bytes=max(0,written-self.last_fs_accepted),
                 details=dict(details), before=self.context())
        if method == 'raw_fsync':
            e['accepted_since_raw_sync_bytes'] = max(0,written-self.last_raw_accepted)
        self.append(e)
        self.overhead_seconds += max(0.0,self.clock()-t)
        return e

    def end(self, entry, duration, error=None, *, invoked=True, validation_seconds=0.0):
        t = self.clock()
        after = self.context()
        e = dict(entry, event='end', finished_at=self.wall(), seconds=duration,
                 result=('refused' if not invoked else 'success' if error is None else 'error'),
                 invoked=invoked, validation_seconds=validation_seconds, after=after,
                 block_delta=self.block_delta(entry['before'],after),
                 error=None if error is None else str(error)[:512],
                 error_type=None if error is None else type(error).__name__)
        self.finished += 1
        if invoked and error is None and entry['method']=='syncfs':
            self.last_fs_accepted = entry['accepted_session_bytes']
        if invoked and error is None and entry['method']=='raw_fsync':
            self.last_raw_accepted = entry['accepted_session_bytes']
        if invoked and entry['method']!='block_flush':
            phase=entry['phase']
            self.write_phase_seconds[phase]=self.write_phase_seconds.get(phase,0.0)+duration
        for table,key in ((self.by_method,entry['method']),(self.by_reason,entry['reason'])):
            row=table.setdefault(key,dict(calls=0,failures=0,refusals=0,seconds=0.0,min_seconds=None,max_seconds=0.0,
                                         over_1s=0,over_10s=0,over_60s=0))
            if not invoked:
                row['refusals']+=1
                continue
            row['calls']+=1
            row['failures']+=int(error is not None)
            row['seconds']+=duration
            row['min_seconds']=duration if row['min_seconds'] is None else min(row['min_seconds'],duration)
            row['max_seconds']=max(row['max_seconds'],duration)
            for limit in (1,10,60):
                row['over_'+str(limit)+'s']+=int(duration>=limit)
        self.last={k:e[k] for k in ('sequence','method','reason','phase','seconds','result','accepted_since_fs_sync_bytes')}
        if entry['method'] == 'raw_fsync':
            self.last['accepted_since_raw_sync_bytes'] = entry['accepted_since_raw_sync_bytes']
        self.append(e)
        self.overhead_seconds+=max(0.0,self.clock()-t)

    def snapshot(self):
        return dict(schema=1,journal=self.path.name if self.path is not None else None,
                    started_calls=self.sequence,finished_calls=self.finished,durable_records=self.records,
                    journal_errors=self.errors,last_journal_error=self.last_error,
                    context_errors=self.telemetry_errors,overhead_seconds=self.overhead_seconds,
                    journal_complete_so_far=self.path is not None and not self.errors and self.records==2*self.finished and self.sequence==self.finished,
                    last_fs_sync_accepted_bytes=self.last_fs_accepted,
                    last_raw_sync_accepted_bytes=self.last_raw_accepted,
                    write_phase_seconds=dict(self.write_phase_seconds),
                    by_method={k:dict(v) for k,v in self.by_method.items()},
                    by_reason={k:dict(v) for k,v in self.by_reason.items()},last=self.last)


class SessionMetrics:
    """Monotonic session measurements, independent of the wall-clock timestamps.

    Phase durations are exclusive. Sync calls are a measured subset of copy;
    writes count accepted bytes, not physical flash activity.
    """
    PHASES = {'preparation': 'Précontrôles', 'iso_hash': 'Empreinte ISO',
              'raw_preflight': 'Contrôle de la source RAW', 'inventory': 'Montage / inventaire ISO', 'winpe': 'Contrôle WinPE',
              'unmount_initial': 'Démontage initial', 'partition': 'Partitionnement MBR',
              'format': 'Formatage FAT32', 'mount': 'Contrôles / montage FAT32',
              'fat_check': 'Contrôle structurel FAT32 sans écriture',
              'resume_check': 'Contrôle de reprise', 'copy_prepare': 'Plan de copie',
              'copy': 'Copie avec synchronisations', 'verification_prepare': 'Préparation vérification (démontage, purge, remontage RO)',
              'verify': 'Vérification SHA-256', 'unmount_final': 'Démontage final',
              'cleanup': 'Nettoyage des montages', 'eject': 'Retrait sécurisé'}

    def __init__(self, clock=time.monotonic, wall=time.time):
        self.clock, self.wall = clock, wall
        self.started = wall()
        self.origin = self.since = clock()
        self.phase = 'preparation'
        self.phases = {}
        self.counts = dict(written_bytes=0, copied_files=0, retained_bytes=0, retained_files=0,
                           verified_bytes=0, verified_files=0, source_read_bytes=0, target_read_bytes=0,
                           missing_files_observed=0, missing_dirs_observed=0,
                           divergent_files_observed=0, extra_entries_observed=0,
                           resume_missing_files=0, resume_divergent_files=0,
                           resume_read_bytes=0, resume_checked_files=0)
        self.sync_seconds = 0.0
        self.sync_audit = SyncAudit(clock, wall)
        self.sync_pause_reason = None
        self.pause_since = None
        self.pause_reason = None
        self.pause_times = {}
        self.phase_pause_times = {}
        self.pause_phase = None
        self.sync_active = 0
        self.final_sync_active = False
        self.final_sync_seconds = None
        self.final_sync_success = None
        self.sync_calls = self.sync_failures = 0
        self.metadata = {}
        self.previous = {'attempts': 0, 'measured_attempts': 0, 'seconds': 0.0, 'written_bytes': 0,
                         'complete': True}
        self.ended = None
        self.end_clock = None

    def switch(self, phase):
        if self.ended is not None:
            return
        now = self.clock()
        self.phases[self.phase] = self.phases.get(self.phase, 0.0) + max(0.0, now - self.since)
        self.phase, self.since = phase, now

    @contextlib.contextmanager
    def sync(self, method='unspecified', reason='unspecified', *, validate=None, **details):
        # Preserve the old write-sync counters; block buffer purges are traced
        # separately and never charged against the copy-only time budget.
        write_sync = method != 'block_flush'
        if self.sync_pause_reason is not None:
            details['pause_reason'] = self.sync_pause_reason
        entry = self.sync_audit.begin(method, reason, self.phase, self.counts['written_bytes'], details)
        checked = self.clock()
        try:
            if validate is not None:
                validate()
        except BaseException as exc:
            self.sync_audit.end(entry, 0.0, exc, invoked=False, validation_seconds=max(0.0,self.clock()-checked))
            raise
        start = self.clock()
        validation_seconds = max(0.0,start-checked)
        if write_sync:
            self.sync_calls += 1
            self.sync_active += 1
        error = None
        try:
            yield
        except BaseException as exc:
            error = exc
            if write_sync:
                self.sync_failures += 1
            raise
        finally:
            elapsed = max(0.0,self.clock()-start)
            if write_sync:
                self.sync_seconds += elapsed
                self.sync_active -= 1
            self.sync_audit.end(entry, elapsed, error, validation_seconds=validation_seconds)

    def mark_pause(self, reason=None):
        now = self.clock()
        if self.pause_since is not None:
            self.pause_times[self.pause_reason] = self.pause_times.get(self.pause_reason,0.0) + max(0.0,now-self.pause_since)
            self.phase_pause_times[self.pause_phase] = self.phase_pause_times.get(self.pause_phase, 0.0) + max(0.0, now-self.pause_since)
        self.pause_since = now if reason else None
        self.pause_reason = reason
        self.pause_phase = self.phase if reason else None

    def finish(self):
        if self.ended is None:
            self.mark_pause()
            self.switch('finished')
            self.end_clock = self.since
            self.ended = self.wall()

    def snapshot(self):
        now = self.clock() if self.end_clock is None else self.end_clock
        phases = dict(self.phases)
        if self.ended is None:
            phases[self.phase] = phases.get(self.phase, 0.0) + max(0.0, now - self.since)
        copy = phases.get('copy')
        verify = phases.get('verify')
        counts = dict(self.counts)
        seconds = max(0.0, now - self.origin)
        pauses = dict(self.pause_times)
        if self.pause_since is not None:
            pauses[self.pause_reason] = pauses.get(self.pause_reason,0.0)+max(0.0,now-self.pause_since)
        wait = sum(pauses.values())
        phase_pauses = dict(self.phase_pause_times)
        if self.pause_since is not None:
            phase_pauses[self.pause_phase] = phase_pauses.get(self.pause_phase, 0.0) + max(0.0, now-self.pause_since)
        active_phases = {key: max(0.0, val-phase_pauses.get(key, 0.0)) for key,val in phases.items()}
        def rate(n, duration):
            return n / duration if duration and duration > 0 else None
        return dict(schema=1, started=self.started, ended=self.ended, elapsed_seconds=seconds,
                    active_phase=self.phase, phases_seconds=phases, phase_active_seconds=active_phases, counts=counts,
                    sync_active=bool(self.sync_active), final_sync_active=self.final_sync_active,
                    pause_seconds=wait,pause_seconds_by_reason=pauses,elapsed_excluding_pauses_seconds=max(0.0,seconds-wait),
                    sync_seconds=self.sync_seconds, sync_calls=self.sync_calls, sync_failures=self.sync_failures,
                    sync_trace=self.sync_audit.snapshot(),
                    copy_sync_seconds=self.sync_audit.write_phase_seconds.get('copy',0.0),
                    periodic_sync_seconds=max(0.0, self.sync_audit.write_phase_seconds.get('copy',0.0) - (self.final_sync_seconds or 0.0)),
                    final_sync_seconds=self.final_sync_seconds, final_sync_success=self.final_sync_success,
                    copy_excluding_sync_seconds=max(0.0, copy - self.sync_audit.write_phase_seconds.get('copy',0.0)) if copy is not None else None,
                    copy_logical_bytes_per_second=rate(counts['written_bytes'], copy),
                    verified_logical_bytes_per_second=rate(counts['verified_bytes'], verify),
                    metadata=dict(self.metadata), previous_attempts=dict(self.previous),
                    measured_chain_seconds=self.previous['seconds'] + seconds,
                    measured_chain_written_bytes=self.previous['written_bytes'] + counts['written_bytes'])


def optional_text(path):
    try:
        return Path(path).read_text(encoding='utf-8', errors='replace').strip() or None
    except OSError:
        return None


def history_machine():
    # Local pseudonymous discriminator for performance history only.
    token = optional_text('/etc/machine-id')
    if token and re.fullmatch(r'[0-9a-fA-F]{32}', token) and int(token,16):
        return hashlib.sha256(('mahal-history-v1:'+token.lower()).encode('ascii')).hexdigest()
    return None


def support_metadata(disk):
    """Read the nearest USB device; never borrow a hub's negotiated speed."""
    info = dict(model=disk.get('model'), serial=disk.get('serial'), capacity_bytes=disk.get('size'),
                path=disk.get('path'), major_minor=disk.get('maj:min'),
                manufacturer=None, usb_manufacturer=None, usb_product=None, usb_serial=None,
                usb_vendor_id=None, usb_product_id=None, usb_port=None, negotiated_mbps=None)
    try:
        block = (Path('/sys/class/block') / disk['kname']).resolve(strict=True)
        info['manufacturer'] = optional_text(block / 'device/vendor')
        for p in (block, *block.parents):
            if not re.fullmatch(r'\d+-\d+(?:\.\d+)*', p.name):
                continue
            vid, pid = optional_text(p/'idVendor'), optional_text(p/'idProduct')
            if not vid or not pid:
                break
            speed = optional_text(p/'speed')
            try:
                mbps = float(speed)
                speed = mbps if 0 < mbps < 1000000 else None
            except (TypeError, ValueError):
                speed = None
            info.update(usb_manufacturer=optional_text(p/'manufacturer'), usb_product=optional_text(p/'product'),
                        usb_serial=optional_text(p/'serial'), usb_vendor_id=vid, usb_product_id=pid,
                        usb_port=p.name, negotiated_mbps=speed)
            break
    except (OSError, KeyError, ValueError):
        pass
    return info


def previous_metrics(job, config):
    result = {'attempts': 0, 'measured_attempts': 0, 'seconds': 0.0, 'written_bytes': 0, 'complete': True}
    ident, seen = config.get('previous_job'), {job.name}
    while ident:
        if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{32}', ident) or ident in seen or len(seen) > 1000:
            result['complete'] = False
            break
        seen.add(ident)
        result['attempts'] += 1
        try:
            state = read_json(job.parent / ident / 'state.json')
            m = state.get('metrics')
            if m and m.get('schema') == 1:
                result['seconds'] += float(m['elapsed_seconds'])
                result['written_bytes'] += int(m['counts']['written_bytes'])
                result['measured_attempts'] += 1
                if m.get('ended') is None:
                    result['complete'] = False
            else:
                result['complete'] = False
            ident = state.get('previous_job')
        except (OSError, ValueError, TypeError, KeyError):
            result['complete'] = False
            break
    return result


def qualification_axes(state):
    audit = state.get('verification_audit') or {}
    alert = unresolved_read_alert(state)
    kind = (alert or {}).get('classification')
    support = 'non qualifié — diagnostics de fiabilité distincts'
    stability = 'non testée spécifiquement'
    if kind in ('unstable_target', 'transient_match'):
        support = 'Support non fiable pour un déploiement — lectures incohérentes détectées'
        stability = 'instabilité ou anomalie transitoire constatée'
    elif kind in USB_SEVERE_CODES:
        support = 'Déploiement interdit sur ce support identifié — incident d’accès non levé, cause non isolée'
        stability = 'perte d’instance ou erreur E/S cible observée'
    elif kind == 'unstable_source':
        support = 'non qualifié — source instable, cause du défaut non isolée'
        stability = 'source instable'
    elif alert and alert.get('error_side') == 'source':
        support = 'non qualifié — erreur de lecture de la source, cause du défaut non isolée'
        stability = 'contrôle de la source non concluant'
    elif alert:
        support = 'suspect / contrôle non concluant — alerte de lecture non levée, cause non isolée'
        stability = 'contrôle interrompu ou anomalie non résolue'
    elif audit.get('complete') and audit.get('hash_events'):
        stability = 'aucune variation détectée dans les confirmations effectuées ; portée limitée'
    if not alert and audit and any(audit.get('categories', {}).get(k, {}).get('files', 0)
                                   for k in ('divergent', 'missing', 'conflict')):
        support = 'non qualifié — anomalies de contenu ; cause non isolée'
    if state.get('recipe_only'):
        support += ' ; RECETTE UNIQUEMENT — aucune réhabilitation pour le déploiement'
        if state.get('recipe_without_requalification'):
            support += ' ; support suspect, risque accepté sans qualification préalable'
    fat = (state.get('fat_check') or {}).get('status')
    return dict(creation=state.get('creation_status') or 'non renseignée (ancienne tâche)',
                integrity='conforme' if state.get('integrity') == 'verified' else state.get('integrity') or 'non contrôlée',
                support=support, boot='non testé — UEFI / Secure Boot à vérifier réellement',
                filesystem={'clean': 'aucune anomalie détectée par fsck', 'anomaly': 'anomalie signalée',
                            'unavailable': 'contrôle impossible', 'interrupted': 'contrôle interrompu',
                            'running': 'en cours'}.get(fat, 'non contrôlé par fsck dans cette tâche'),
                read_stability=stability,
                capacity_estimate='F3probe non réalisé dans cette tâche',
                exhaustive_support_test='qualification F3 / bloc non réalisée dans cette tâche')


def task_summary(state):
    m = state.get('metrics')
    if not m:
        return 'Bilan détaillé indisponible : tâche antérieure à la DEV8 ou service non démarré.'
    c, meta = m['counts'], m['metadata']
    support = meta.get('support') or {}
    def val(value):
        return 'Non disponible' if value is None or value == '' else str(value)
    def volume(value):
        return 'Non disponible' if value is None else f'{value:,} octets ({value/2**20:.2f} Mio)'.replace(',', ' ')
    def duration(value):
        return 'Non mesurée' if value is None else f'{value:.2f} s'
    def speed(value):
        return 'Non applicable' if value is None else f'{value/1e6:.2f} Mo/s ({value/2**20:.2f} Mio/s)'
    def date(value):
        return time.strftime('%d/%m/%Y %H:%M:%S %z', time.localtime(value)) if value is not None else 'Non confirmée'
    lines = ['BILAN TECHNIQUE — SESSION', 'Version Mahal : ' + val(state.get('version')),
             'Mode : ' + val(state.get('mode')), 'État : ' + val(state.get('status')),
             'Début : ' + date(m['started']), 'Fin : ' + date(m['ended']),
             'Durée totale observée : ' + duration(m['elapsed_seconds']),
             'Noyau : ' + val(meta.get('kernel')) + ' | BIOS : ' + val(meta.get('bios')),
             '', 'ISO : ' + val(state.get('iso')), 'SHA-256 ISO : ' + val(meta.get('iso_sha256')),
             'Taille ISO : ' + volume(meta.get('iso_bytes')), 'Volume logique : ' + volume(meta.get('logical_bytes')),
             '', 'Support : ' + val(support.get('model')),
             'Fabricant : ' + val(support.get('usb_manufacturer') or support.get('manufacturer')),
             'Produit USB : ' + val(support.get('usb_product')),
             'Série bloc / USB : ' + val(support.get('serial')) + ' / ' + val(support.get('usb_serial')),
             'Capacité : ' + volume(support.get('capacity_bytes')),
             'VID:PID : ' + val(support.get('usb_vendor_id')) + ':' + val(support.get('usb_product_id')),
             'Port : ' + val(support.get('usb_port')) + ' | Liaison négociée au lancement : ' + (str(support['negotiated_mbps']) + ' Mbit/s' if support.get('negotiated_mbps') is not None else 'Non disponible'),
             'Système de fichiers : ' + val(meta.get('filesystem')),
             'Avertissements : ' + '; '.join(meta.get('warnings') or ['Aucun avertissement de liaison enregistré au lancement.']),
             '', 'CHRONOMÉTRAGE PAR PHASE (temps écoulé, pauses incluses)',
             *[f'{label} : {duration(m["phases_seconds"].get(key))}' for key,label in SessionMetrics.PHASES.items()],
             '  dont appels de synchronisation : ' + duration(m['sync_seconds']) + f' ({m["sync_calls"]} appels, {m["sync_failures"]} échecs)',
             '  synchronisations en cours de copie : ' + duration(m.get('periodic_sync_seconds')),
             '  synchronisation finale : ' + duration(m.get('final_sync_seconds')) +
             (' (réussie)' if m.get('final_sync_success') is True else ' (échec)' if m.get('final_sync_success') is False else ''),
             '  copie hors appels de synchronisation : ' + duration(m['copy_excluding_sync_seconds']),
             '', 'COMPTEURS DE LA SESSION', 'Fichiers attendus : ' + val(meta.get('file_count')),
             'Fichiers à copier (plan) : ' + val(meta.get('planned_files')),
             'Fichiers copiés : ' + str(c['copied_files']), 'Fichiers conservés : ' + str(c['retained_files']),
             'Reprise — fichiers initialement manquants / divergents observés : '
             + str(c['resume_missing_files']) + ' / ' + str(c['resume_divergent_files']),
             'Fichiers identiques vérifiés : ' + str(c['verified_files']),
             'Anomalies observées (détail et couverture dans le bilan de vérification si disponible) : '
             f'{c["missing_files_observed"]} fichiers manquants, {c["missing_dirs_observed"]} dossiers manquants, '
             f'{c["divergent_files_observed"]} fichiers divergents, {c["extra_entries_observed"]} entrées supplémentaires ou en conflit.',
             'Octets acceptés en écriture (y compris copie partielle) : ' + volume(c['written_bytes']),
             'Volume conservé : ' + volume(c['retained_bytes']), 'Volume logique vérifié conforme : ' + volume(c['verified_bytes']),
             'Lecture de vérification finale source / cible : ' + volume(c['source_read_bytes']) + ' / ' + volume(c['target_read_bytes']),
             'Débit logique de copie, synchronisations incluses : ' + speed(m['copy_logical_bytes_per_second']),
             'Débit logique de vérification (volume conforme compté une seule fois) : ' + speed(m['verified_logical_bytes_per_second']),
             'Ces débits applicatifs ne sont pas des débits physiques USB.',
             '', 'Intégrité : ' + val(state.get('integrity')), 'Démontage final : ' + ('Sans objet (RAW sans montage créé)' if meta.get('creation_engine') == 'RAW' and state.get('cleanup_unmount_ok') is True else 'Confirmé' if state.get('unmounted') else 'Non confirmé'),
             'Nettoyage des montages du service : ' + ('Aucune erreur signalée' if state.get('cleanup_unmount_ok') is True else 'Erreur' if state.get('cleanup_unmount_ok') is False else 'Non confirmé'),
             'Éjection : ' + val((state.get('removal') or {}).get('status')),
             'Méthode : ' + val(state.get('verification_method')), 'Démarrage UEFI / Secure Boot : à tester sur la cible.',
              'Table de partitions : ' + val(meta.get('partition_table')),
              'Type de partition : ' + val(meta.get('partition_type')),
              'Reconnaissance Windows : ' + val(meta.get('windows_visibility')),
             'Dernier état : ' + val(state.get('message'))]
    axes = qualification_axes(state)
    lines += ['', 'STATUTS INDÉPENDANTS', 'Création / copie : ' + axes['creation'],
              'Intégrité des fichiers : ' + axes['integrity'], 'État du support : ' + axes['support'],
              'Démarrage réel : ' + axes['boot'], 'Structure du système de fichiers : ' + axes['filesystem'],
              'Stabilité des lectures : ' + axes['read_stability'], 'Capacité estimée : ' + axes['capacity_estimate'],
              'Qualification exhaustive du support : ' + axes['exhaustive_support_test']]
    audit = state.get('verification_audit')
    if audit:
        lines += ['', 'INVENTAIRE DE VÉRIFICATION (volumes logiques attendus, catégories disjointes)',
                  'Arborescence : ' + ('parcourue' if audit['tree_complete'] else 'contrôle incomplet'),
                  'Contrôle : ' + ('complet' if audit['complete'] else 'incomplet / en cours')]
        for key in VERIFY_CATEGORIES:
            row = audit['categories'][key]
            lines.append(f'{VERIFY_LABELS[key]} : {row["files"]} fichiers — {volume(row["bytes"])}')
        lines += [f'Dossiers manquants : {audit["missing_dirs"]}',
                  f'Entrées supplémentaires : {audit["extra_entries"]} dont {audit["extra_files"]} fichiers — {volume(audit["extra_bytes"])} (taille constatée)',
                  f'Entrées en conflit : {audit["conflict_entries"]} — {volume(audit["conflict_actual_bytes"])} (fichiers rencontrés en conflit)',
                  f'Erreurs de parcours : {audit["tree_errors"]}',
                  'Motif de fin / arrêt : ' + val(audit.get('stop_reason')),
                  (f'Journal détaillé : {audit["journal"]} ({audit["issue_records"]} événements) ; aperçu SHA-256 borné.'
                   if audit['issue_records'] else 'Aucun événement d’anomalie journalisé.')]
    repair = state.get('repair')
    if repair:
        auth = repair.get('authorized') or {}
        lines += ['', 'RÉPARATION CIBLÉE — une tentative explicite, sans formatage',
                  'État : ' + val(repair.get('status')),
                  f'Autorisés : {len(auth.get("files", {}))} fichiers et {len(auth.get("dirs", []))} dossiers',
                  'Nouveau contrôle RO complet : ' + ('Oui' if repair.get('preflight_complete') else 'Non confirmé'),
                  'Espace temporaire requis : ' + volume(repair.get('required_free_bytes')),
                  'Lecture du plan RO : ' + volume(c.get('repair_preflight_read_bytes')),
                  'Relectures avant remplacement : ' + volume(c.get('repair_write_check_bytes')),
                  'Fichiers remplacés et synchronisés : ' + str(len(repair.get('completed', []))),
                  'Vérification finale intégrale : ' + ('Conforme' if repair.get('final_verified') else 'Non validée'),
                  'Fichier temporaire éventuellement présent : ' + val(repair.get('pending_temp')),
                  'Remplacement en attente / non confirmé : ' + val(repair.get('pending_replace')),
                  'Motif de fin / arrêt : ' + val(repair.get('error')),
                  'Les fichiers conformes ne sont pas recopiés. Aucun nettoyage automatique des résidus.',
                  'Événements détaillés : verification-issues.jsonl (repair_*).']
        for item in repair.get('completed', []):
            lines.append(item['path'] + ' — ' + volume(item['bytes']) + ' — SHA-256 ' + item['sha256'])
    if state.get('file_diagnostic'):
        lines += ['', load_file_diagnostic().summary(state['file_diagnostic'])]
    if state.get('recipe_only'):
        lines += ['', 'RECETTE UNIQUEMENT — PAS DE DÉPLOIEMENT CLIENT',
                  'Référence : ' + val((state.get('recipe_reference') or {}).get('decision_id') or (state.get('recipe_reference') or {}).get('authorization_id')),
                  'Requalification préalable : ' + ('NON — risque explicitement accepté' if state.get('recipe_without_requalification') else 'examen protégé'),
                  'Autorisation unique consommée ; historique intégralement conservé. Une réussite ne réhabilite pas ce support.']
    historical = state.get('historical_assessment')
    if historical:
        lines += ['', 'HISTORIQUE SYSTÈME DU SUPPORT',
                  'Niveau : ' + str(historical.get('level')) + ' ; rapports concordants : ' + str(historical.get('records')),
                  'Historique partiel : ' + ('Oui' if historical.get('partial') else 'Non'),
                  'Identité déclarée, non garantie unique ; aucun verdict de fiabilité globale.']
        for entry in historical.get('evidence', [])[:6]:
            lines += [str(entry.get('text')) + ' ; tâche ' + str(entry.get('record_id'))]
    if state.get('prior_read_alert'):
        lines += ['', 'ALERTE ANTÉRIEURE NON LEVÉE', val(state['prior_read_alert'].get('message')),
                  'Une vérification ultérieure conforme ne réhabilite pas automatiquement le support.']
    if 'pause_seconds' in m:
        lines += ['', 'ORDONNANCEMENT MÉMOIRE', 'Pauses acquittées : ' + duration(m['pause_seconds']),
                  'Temps écoulé hors pauses : ' + duration(m['elapsed_excluding_pauses_seconds']),
                  *[reason + ' : ' + duration(value) for reason,value in m.get('pause_seconds_by_reason',{}).items()]]
    cleanup = state.get('resource_cleanup')
    if cleanup:
        temps = cleanup['temporary']
        lines += ['', 'NETTOYAGE DES RESSOURCES', cleanup['message'],
                  'Loop : ' + cleanup['loop']['message'],
                  'Fichiers temporaires internes supprimés : ' + str(len(temps['removed'])),
                  'Surveillance arrêtée : ' + ('Oui' if cleanup['monitor_stopped'] else 'Non confirmé'),
                  'Erreurs de montage / nettoyage : ' + ('; '.join(cleanup['mount_errors'] + temps['errors']) or 'Aucune signalée'),
                  cleanup['cache_policy']]
    if state.get('memory_last'):
        last_memory = state['memory_last']
        events = state.get('memory_events') or []
        lines += ['', 'MÉMOIRE — CONTEXTE ET DÉCISIONS',
                  memory_context_text(last_memory),
                  'Réserve de corrélation PSI/RAM : ' + volume((last_memory.get('policy') or {}).get('pressure_band_bytes')),
                  'Transitions observées : ' + str(state.get('memory_event_count',len(events))),
                  'Dernier état cgroup : ' + val(last_memory.get('service_cgroup')),
                  'Activité SWAP (pages, compteur cumulatif) : ' + val(last_memory.get('swap_pages')),
                  'Les mesures Dirty/Writeback et PSI I/O sont des indices de contexte, pas des preuves d’épuisement RAM.',
                  'Dernières transitions (journal complet : operations.log) :']
        for event in events[-12:]:
            lines.append(date(event.get('at')) + ' — ' + str(event.get('message') or ''))
    trace = m.get('sync_trace')
    if trace:
        lines += ['', 'SYNCHRONISATIONS — INSTRUMENTATION',
                  'Journal : ' + val(trace.get('journal')),
                  'Appels commencés / terminés : ' + str(trace.get('started_calls',0)) + ' / ' + str(trace.get('finished_calls',0)),
                  'Temps de copie dans les appels de synchronisation : ' + duration(m.get('copy_sync_seconds')),
                  'Coût de collecte et de journalisation locale (hors appels) : ' + duration(trace.get('overhead_seconds')),
                  'Trace complète au dernier état : ' + ('Oui' if trace.get('journal_complete_so_far') else 'Non / non confirmée'),
                  'Erreurs de journal : ' + str(trace.get('journal_errors',0)) + ' ; ' + val(trace.get('last_journal_error')),
                  'Erreurs de collecte : ' + str(trace.get('context_errors',0)),
                  ('Octets acceptés depuis la dernière synchronisation RAW : ' + volume(max(0,c['written_bytes']-trace.get('last_raw_sync_accepted_bytes',0))) if meta.get('creation_engine') == 'RAW' else
                   'Octets acceptés depuis la dernière synchronisation de volume : ' + volume(max(0,c['written_bytes']-trace.get('last_fs_sync_accepted_bytes',0)))),
                  'Les octets acceptés et les compteurs bloc ne certifient pas la persistance dans la mémoire flash.']
        for title, table in (('Par méthode',trace.get('by_method') or {}),('Par déclencheur',trace.get('by_reason') or {})):
            lines.append(title + ' :')
            for name, row in sorted(table.items()):
                lines.append(f"  {name} : {row['calls']} appels, {row['failures']} échecs, {row['refusals']} refus avant appel ; cumul {duration(row['seconds'])} ; moyenne {duration(row['seconds']/max(1,row['calls']))} ; max {duration(row['max_seconds'])} ; >=10 s : {row['over_10s']}")
    if meta.get('creation_engine') == 'RAW':
        lines += ['', 'MOTEUR RAW — MESURES CIBLÉES',
                  'Image attendue : ' + volume(meta.get('logical_bytes')),
                  'Octets écrits / relus / confirmés SHA-256 : ' + volume(c['written_bytes']) + ' / ' + volume(c['target_read_bytes']) + ' / ' + volume(c['verified_bytes']),
                  'Les temps de contrôle incluent les éventuelles pauses et leurs synchronisations ; les catégories ne sont pas toutes disjointes.']
        for name,row in sorted((meta.get('raw_timing') or {}).items()):
            lines.append(f"  {name} : {row['calls']} appels ; cumul {duration(row['seconds'])}")
    adaptive = (m.get('metadata') or {}).get('adaptive_sync')
    if isinstance(adaptive, dict):
        last = adaptive.get('last') or {}
        lines += ['', 'POLITIQUE ADAPTATIVE DE SYNCHRONISATION (DEV18)',
                  'Dernier profil : ' + val(last.get('profile')) + ' ; motif : ' + val(last.get('reason')),
                  'Fenêtres fichier / volume / durée : ' + volume(last.get('file_bytes')) + ' / ' +
                    volume(last.get('volume_bytes')) + ' / ' + duration(last.get('volume_seconds')),
                  'Transitions de profil (initialisation incluse) : ' + str(adaptive.get('transitions',0)),
                  'Évaluations par profil (ni appels ni durées) : ' + val(adaptive.get('profile_checks')),
                  'Les fenêtres sont des seuils coopératifs par bloc de copie ; elles ne bornent pas un appel noyau bloqué.',
                  'Profil expérimental : aucune garantie de gain, de persistance physique ou de démarrage.']
    ordering = (m.get('metadata') or {}).get('sync_order')
    if isinstance(ordering,dict):
        lines += ['', 'ORDRE DES SYNCHRONISATIONS (DEV30)',
                  'Essais volume puis fichier : ' + str(ordering.get('trials',0)),
                  'Retour définitif à l’ordre historique après absence de gain : ' + ('Oui' if ordering.get('trial_disabled') else 'Non'),
                  'Appels de fin de fichier sans nouvelles données évités : ' + str(ordering.get('skipped_empty_file_end',0))]
        for name,row in sorted((ordering.get('by_order') or {}).items()):
            lines += [f"  {name} : {row['calls']} cycles ; durée cumulée {duration(row['seconds'])} ; fichier {duration(row['file_seconds'])}."]
        lines += ['Comparaison indicative des cycles dans une session, sans élargissement des fenêtres ni suppression des barrières fichier non vides.']
    usb_incident = state.get('usb_incident')
    if isinstance(usb_incident,dict):
        identity_observation = usb_incident.get('identity_observation') or {}
        lines += ['', 'INCIDENT D’ACCÈS USB (DEV31)',
                  'Classification : ' + val(usb_incident.get('classification')),
                  'Instant / phase : ' + date(usb_incident.get('timestamp')) + ' / ' + val(usb_incident.get('phase')),
                  'Instance bloc : ' + val(identity_observation.get('state')) + ' ; ' + val(identity_observation.get('reason')),
                  'Chemin / opération / errno : ' + val(usb_incident.get('path')) + ' / ' + val(usb_incident.get('operation')) + ' / ' + val(usb_incident.get('errno')),
                  'Erreur initiale : ' + val(usb_incident.get('original_error')),
                  'Conclusion : ' + val(usb_incident.get('message')),
                  'Corrélation : ' + val(usb_incident.get('kernel_evidence_status'))]
        for event in usb_incident.get('kernel_events') or []:
            lines += [date(event.get('timestamp')) + ' | ' + val(event.get('association')) + ' | ' + val(event.get('message'))]
        lines += ['Aucun verdict matériel déduit. Écriture inhibée pour cette tentative ; vérification RO ou diagnostic après reconnexion.']
    cancellation = state.get('cancellation')
    if cancellation:
        lines += ['', 'ANNULATION VOLONTAIRE',
                  'Synchronisation de la destination : ' + val(cancellation.get('sync_message')),
                  'Durée de cette synchronisation : ' + duration(cancellation.get('sync_seconds')),
                  'Finalisation propre : ' + ('Confirmée' if cancellation.get('clean') is True else
                                             'Non confirmée' if cancellation.get('clean') is False else 'En cours'),
                  'Éventuels fichiers partiels et point de reprise conservés ; la création n’est pas déclarée réussie.']
    power_events = state.get('power_events') or []
    if power_events:
        lines += ['', 'ALIMENTATION — SURVEILLANCE PRÉVENTIVE',
                  'Événements : ' + str(state.get('power_event_count',len(power_events))),
                  'Dernier relevé : ' + power_text(state.get('power_last') or {}),
                  'Estimation instantanée, non garantie ; le seuil historique sous 10 % reste actif.']
        if state.get('power_event_error'):
            lines.append('Journalisation partielle : ' + val(state['power_event_error']))
        for event in power_events:
            lines.append(date(event.get('at')) + ' — ' + str(event.get('message') or ''))
    battery_stop = state.get('battery_stop')
    if battery_stop:
        lines += ['', 'ARRÊT PRÉVENTIF BATTERIE', power_text(battery_stop),
                  'Déclencheur : ' + battery_stop_reason(battery_stop),
                  'Détection : ' + date(battery_stop.get('detected_at')),
                  'Synchronisation de la destination : ' + val(battery_stop.get('sync_message')),
                  'Durée de cette synchronisation : ' + duration(battery_stop.get('sync_seconds')),
                  'Finalisation propre : ' + ('Confirmée' if battery_stop.get('clean') is True else
                                             'Non confirmée' if battery_stop.get('clean') is False else 'En cours'),
                  'Point de reprise et fichiers partiels conservés si disponibles ; aucun redémarrage automatique.']
    incidents = state.get('hash_incidents') or []
    if incidents:
        lines += ['', 'DIAGNOSTIC DES LECTURES SHA-256',
                  'Octets relus pour confirmation : ' + volume(c.get('hash_diagnostic_bytes', 0)),
                  'Écriture interdite pour cette tentative : ' + ('Oui' if state.get('write_inhibited') else 'Non'),
                  'Les événements noyau sont disponibles dans le journal E/S horodaté ; cause matérielle non isolée.']
        for item in incidents:
            lines += ['', item['path'] + ' | ' + item['phase'] + ' | ' + val(item.get('classification')),
                      'Taille attendue : ' + volume(item['expected_bytes']),
                      'Méthode : ' + item['method'], val(item.get('message'))]
            for attempt in item['attempts']:
                lines += ['  Lecture ' + str(attempt['number']) + ' — ' + date(attempt['timestamp']),
                          '    SHA-256 source : ' + val(attempt['source_sha256']) + ' | lus : ' + volume(attempt['source_bytes_read']),
                          '    SHA-256 cible : ' + val(attempt['target_sha256']) + ' | lus : ' + volume(attempt['target_bytes_read'])]
                if attempt.get('error'):
                    lines += ['    Erreur ' + val(attempt.get('error_side')) + ' (errno ' + val(attempt.get('errno')) + ') : ' + attempt['error']]
    if state.get('integrity') in ('échec — vérification incomplète', 'vérification incomplète') and meta.get('file_count') is not None:
        lines += ['', 'VÉRIFICATION FINALE NON ACHEVÉE',
                  'Fichiers non validés (y compris anomalies et non contrôlés) : ' + str(max(0, meta['file_count'] - c['verified_files'])),
                  'Volume non validé : ' + volume(max(0, meta['logical_bytes'] - c['verified_bytes']))]
    fat = state.get('fat_check')
    if fat:
        lines += ['', 'CONTRÔLE STRUCTUREL FAT32',
                  'Méthode : ' + val(fat.get('method')),
                  'Résultat : ' + val(fat.get('status')),
                  'Code : ' + val(fat.get('returncode')),
                  'Durée : ' + duration(fat.get('seconds')),
                  val(fat.get('message')),
                  'Journal protégé : ' + val(fat.get('log_name')),
                  'Sortie du contrôle' + (' (extrait final)' if fat.get('output_truncated') else '') + ' :',
                  val(fat.get('output_excerpt')),
                  'Le contrôle structurel ne remplace jamais SHA-256.']
    refusal = capacity_problem_text(state)
    if refusal:
        lines += ['', 'REFUS DE CAPACITÉ', refusal]
    capacity = meta.get('capacity_preflight')
    if capacity:
        lines += ['', 'CONTRÔLE DE CAPACITÉ AVANT ÉCRITURE',
                  'Capacité annoncée : ' + volume(capacity['disk_bytes']),
                  'Contenu logique : ' + volume(capacity['logical_bytes']),
                  'Marge FAT/GPT estimée : ' + volume(capacity['margin_bytes']),
                  'Capacité requise estimée : ' + volume(capacity['required_bytes']),
                  'Résultat : ' + ('Suffisante selon estimation' if capacity['sufficient'] else 'Insuffisante — refus avant écriture USB'),
                  'Espace libre réel après formatage : ' + volume(meta.get('capacity_free_after_format_bytes')),
                  capacity['method']]
    p = m['previous_attempts']
    if p['attempts']:
        lines += ['', 'REPRISE — CUMUL DES TENTATIVES MESURÉES (hors intervalle entre tentatives)',
                  f'Tentatives précédentes mesurées : {p["measured_attempts"]}/{p["attempts"]}',
                  'Durée cumulée mesurée : ' + duration(m['measured_chain_seconds']),
                  'Volume écrit cumulé (recopies comprises) : ' + volume(m['measured_chain_written_bytes']),
                  'Couverture : ' + ('complète pour les sessions enregistrées' if p['complete'] else 'partielle ; tentatives anciennes ou interrompues')]
    if m['ended'] is None:
        lines += ['', 'Mesures provisoires : arrêt brutal éventuel, dernière sauvegarde disponible uniquement.']
    return '\n'.join(lines)


class Reporter:
    def __init__(self, job, config):
        self.job = job
        self.gid = config['gid']
        self.state = {'status': 'queued', 'phase': 1, 'percent': 0,
                      'message': 'En attente du service système',
                      'unit': config['unit'], 'mode': config['mode'],
                      'iso': Path(config['iso']).name,
                      'disk': config['disk']['path'], 'model': config['disk'].get('model'), 'updated': time.time(),
                      'bars': [0, 0, 0], 'version': VERSION, 'started': time.time(),
                      'previous_job': config.get('previous_job')}
        if config.get('prior_read_alert'):
            self.state['prior_read_alert'] = dict(config['prior_read_alert'])
            self.state['write_inhibited'] = True
        if config.get('repair_attempted') or config.get('repair_plan') is not None:
            self.state['repair_attempted'] = True
        if config.get('repair_plan') is not None:
            self.state['repair'] = dict(status='queued', authorized=config['repair_plan'], completed=[],
                                        pending_temp=None, pending_replace=None, attempts=0)
        if config.get('file_diagnostic'):
            self.state.update(mode='file-diagnostic', diagnostic_of=config['diagnostic_of'],
                              file_diagnostic=dict(status='queued', reference=config['file_diagnostic'], samples=[]),
                              write_inhibited=True)
        if config.get('historical_assessment'):
            self.state['historical_assessment'] = dict(config['historical_assessment'])
        if config.get('recipe_authorization'):
            self.state['recipe_only'] = True
            receipt = config['recipe_authorization']
            self.state['recipe_reference'] = {k:receipt.get(k) for k in ('decision_id','task_id','covered_incident_ids','authorization_id','type')}
            if receipt.get('type') == 'mahal-recipe-urgent-v1':
                self.state['recipe_without_requalification'] = True
        if config.get('initial_support'):
            self.state['initial_support'] = dict(config['initial_support'])
        if config.get('initial_environment'):
            self.state['initial_environment'] = dict(config['initial_environment'])
        self.last = 0.0
        self.last_log = None
        self.metrics = None
        self.io_monitor = None

    def start_monitor(self, config):
        try:
            self.io_monitor = load_io_monitor().Monitor(self.job, config['disk'], self.gid,
                self.monitor_phase, self.metrics.started).start()
        except Exception as exc:
            self.state['io_monitor_error'] = str(exc)
            print('Surveillance E/S indisponible : ' + str(exc), flush=True)

    def monitor_phase(self):
        phase = self.metrics.phase
        if phase == 'copy':
            if self.metrics.final_sync_active:
                phase = 'sync_final'
            elif self.metrics.sync_active:
                phase = 'sync_periodic'
        return phase, self.state.get('status') == 'paused'

    def stop_monitor(self):
        if self.io_monitor is not None:
            try:
                if not self.io_monitor.stop():
                    self.state['io_monitor_error'] = 'Arrêt de la surveillance non confirmé ; derniers relevés disponibles.'
                    return False
            except Exception as exc:
                self.state['io_monitor_error'] = str(exc)
                return False
        return True

    def begin_session(self, config):
        self.metrics = SessionMetrics()
        self.metrics.sync_audit.attach(self.job, self.gid, config['disk'])
        self.metrics.metadata.update(kernel=os.uname().release, machine=history_machine(),
            bios=optional_text('/sys/class/dmi/id/bios_version'), iso_bytes=config['iso_identity'][2])
        self.metrics.previous = previous_metrics(self.job, config)
        self.state['started'] = self.metrics.started
        self.state['boot_validation'] = 'UEFI à tester'
        self.state['creation_status'] = 'non applicable — vérification seule' if config['mode'] == 'verify' else 'en cours'
        self.state['integrity'] = 'non contrôlée'
        if config.get('file_diagnostic'):
            self.state['creation_status'] = 'non applicable — diagnostic d’un fichier'
            self.state['integrity'] = 'intégrité globale non évaluée'
        if config.get('prior_read_alert'):
            self.state['prior_read_alert'] = dict(config['prior_read_alert'])
            self.state['write_inhibited'] = True

    def memory_event(self, event):
        self.emit(self.state['phase'], self.state['percent'], self.state['message'],
                  status=self.state['status'], force=True, journal_message=event['message'])

    def power_event(self, event):
        history = (self.state.get('power_events') or []) + [event]
        self.emit(self.state['phase'], self.state['percent'], self.state['message'],
                  status=self.state['status'], force=True, journal_message=event['message'],
                  power_events=history[-64:], power_last=event['reading'],
                  power_event_count=self.state.get('power_event_count',0)+1)

    def emit(self, phase, percent, message, status='running', force=False, journal_message=None, **metrics):
        now = time.monotonic()
        if not force and now - self.last < 1:
            return
        self.last = now
        self.state['bars'][phase - 1] = max(0, min(100, int(percent)))
        self.state.update(status=status, phase=phase, percent=int(percent),
                          message=message, updated=time.time(), **metrics)
        if self.metrics is not None:
            self.state['metrics'] = self.metrics.snapshot()
        if self.state.get('metrics'):
            self.state['qualification'] = qualification_axes(self.state)
            self.state['bilan'] = task_summary(self.state)
        atomic_json(self.job / 'state.json', self.state, 0o640, self.gid)
        # Persistent log: phase changes, pauses and final result. Progress stays in state.json.
        event = (phase, status, message if force else None)
        if force or (self.last_log is None or self.last_log[:2] != event[:2]):
            line = f'{time.strftime("%Y-%m-%d %H:%M:%S")} [{status}] {journal_message if journal_message is not None else message}'
            fd = os.open(self.job / 'operations.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o640)
            with os.fdopen(fd, 'a', encoding='utf-8') as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_mode & 0o022:
                    fail('Journal de tâche non sûr.')
                os.fchown(f.fileno(), 0, self.gid)
                os.fchmod(f.fileno(), 0o640)  # independent of pkexec caller umask
                f.write(line + '\n')
                f.flush()
                os.fsync(f.fileno())
            print(line, flush=True)
            self.last_log = event

    def verification_issue(self, event):
        path = self.job / 'verification-issues.jsonl'
        existed = path.exists()
        line = (json.dumps(event, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
        if len(line) > 65536:
            fail('Entrée du journal de vérification trop longue ; validation interdite.')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, 'wb') as f:
            os.fchown(f.fileno(), 0, self.gid)
            os.fchmod(f.fileno(), 0o640)
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        if not existed:
            fsync_dir(self.job)

    def finish(self, status, message):
        diagnostic = self.state.get('file_diagnostic')
        if diagnostic and diagnostic.get('status') in ('queued', 'running') and status != 'success':
            verdict = 'interrupted' if status in ('interrupted', 'cancelled') else 'unavailable'
            diagnostic.update(status=verdict, verdict=verdict, error=message, finished_at=time.time())
        repair = self.state.get('repair')
        if repair and status != 'success' and repair.get('status') not in ('failed', 'interrupted'):
            repair.update(status='interrupted' if status in ('cancelled', 'interrupted') else 'failed',
                          error=message, finished_at=time.time())
            self.state['write_inhibited'] = True
        if self.state.get('creation_status') == 'en cours':
            self.state['creation_status'] = ('terminée' if status == 'success' else
                                             'interrompue' if status in ('cancelled', 'interrupted') else 'échouée')
        if self.metrics is not None:
            self.metrics.finish()
        phase = self.state['phase']
        self.emit(phase, 100 if status == 'success' else self.state['percent'], message,
                  status=status, force=True)


class Guard:
    def __init__(self, job, reporter):
        self.job = job
        self.reporter = reporter
        self.last_check = 0.0
        self.memory_state = {}
        self.memory_key = None
        self.mount_check = None
        self.coordinated = False
        self.pause_flush = None
        self.power_monitor = None

    def cancel(self, *, check_power=True, force_power=False):
        if stop_requested or (self.job / 'cancel').exists():
            raise Cancelled('Annulation demandée ; les fichiers déjà écrits sont conservés.')
        if check_power and self.power_monitor is not None:
            reading = self.power_monitor.poll(force=force_power)
            if reading is not None:
                raise BatteryStop(reading)

    def record_memory(self, sample, reason):
        previous = self.reporter.state.get('memory_last') or {}
        current = sample.get('swap_pages') or {}
        old = previous.get('swap_pages') or {}
        elapsed = sample['sampled_monotonic'] - previous.get('sampled_monotonic', sample['sampled_monotonic'])
        if elapsed > 0:
            sample['swap_delta_seconds'] = elapsed
            sample['swap_delta_pages'] = {key: value-old[key] for key,value in current.items()
                                          if key in old and value >= old[key]}
        self.reporter.state['memory_last'] = sample
        policy = sample.get('policy') or {}
        cause = policy.get('memory_cause', 'normal')
        # Record transitions, not every poll. Raw context remains in state.json.
        key = (reason, cause)
        if key == self.memory_key:
            return
        self.memory_key = key
        event = dict(at=time.time(), reason=reason, cause=cause, sample=sample,
                     message='Mémoire [' + reason + '] : ' + MEMORY_CAUSES.get(cause, cause) + '. ' + memory_context_text(sample))
        state = self.reporter.state
        state['memory_events'] = ((state.get('memory_events') or []) + [event])[-48:]
        state['memory_event_count'] = state.get('memory_event_count', 0) + 1
        notify = getattr(self.reporter, 'memory_event', None)
        if callable(notify):
            # Logging must not change a running/paused status or bypass cancellation.
            notify(event)

    def memory_decision(self, coordinated):
        sample = memory_snapshot()
        if coordinated:
            reason = coordinated_reason(self.job, sample['available_bytes'], sample['psi_full_avg10'], sample=sample)
        else:
            self.memory_state = memory_policy(sample['available_bytes'], sample['psi_full_avg10'],
                                              self.memory_state, sample=sample)
            sample['policy'] = dict(self.memory_state)
            manual = self.reporter.state['phase'] in (2, 3) and (self.job / 'pause').exists()
            reason = 'manual' if manual else 'critical' if self.memory_state['level']=='critical' else 'run'
        self.record_memory(sample, reason)
        return reason

    def check(self, flush=None, force=False):
        self.cancel()
        now = time.monotonic()
        if not force and now - self.last_check < 1:
            return
        self.last_check = now
        if self.mount_check:
            self.mount_check()
        if self.coordinated:
            return self.check_coordinated(flush)
        return self.memory_pause_loop(flush, coordinated=False)

    def check_coordinated(self, flush):
        return self.memory_pause_loop(flush, coordinated=True)

    def memory_pause_loop(self, flush, *, coordinated):
        reason = self.memory_decision(coordinated)
        if reason == 'run':
            return
        # All existing mount/identity and safe-point rules remain in force.
        # Never acknowledge a pause before its targeted synchronization succeeds.
        if flush or self.pause_flush:
            metrics = self.reporter.metrics
            if metrics is not None:
                metrics.sync_pause_reason = reason
            try:
                (flush or self.pause_flush)()
            finally:
                if metrics is not None:
                    metrics.sync_pause_reason = None
        phase, percent = self.reporter.state['phase'], self.reporter.state['percent']
        old_message = self.reporter.state['message']
        messages = {'manual':'Pause demandée.',
                    'critical':'Pause mémoire critique — protection des tâches.',
                    'priority':'Pause automatique — une autre clé est prioritaire.',
                    'handover':'Attente du point sûr de l’autre tâche avant reprise.'}
        previous = None
        critical_since = None
        while True:
            self.cancel()
            if self.mount_check:
                self.mount_check()
            if reason == 'run':
                if self.reporter.metrics:
                    self.reporter.metrics.mark_pause()
                self.reporter.emit(phase,percent,'Reprise : '+old_message,force=True,pause_reason=None)
                return
            if reason != previous:
                sample = self.reporter.state.get('memory_last') or {}
                policy = sample.get('policy') or {}
                cause = MEMORY_CAUSES.get(policy.get('memory_cause'), 'Décision ordonnanceur')
                if self.reporter.metrics:
                    self.reporter.metrics.mark_pause(reason)
                self.reporter.emit(phase,percent,messages[reason] + ' ' + cause + '. ' + memory_context_text(sample),
                    status='paused',force=True,pause_reason=reason,pause_memory=sample)
                if coordinated:
                    acknowledge_pause(self.job.name)
                previous = reason
            if reason == 'critical':
                if critical_since is None:
                    critical_since = time.monotonic()
                if time.monotonic()-critical_since >= MEMORY_TIMEOUT:
                    fail('Pression mémoire critique persistante. Arrêt propre ; reprise possible.')
            else:
                critical_since = None
            time.sleep(2)
            reason = self.memory_decision(coordinated)


def advise(f, offset=0, length=0, sequential=False):
    # Hints are best-effort; do not change global kernel cache settings.
    if not hasattr(os, 'posix_fadvise'):
        return
    try:
        os.posix_fadvise(f.fileno(), offset, length,
                         os.POSIX_FADV_SEQUENTIAL if sequential else os.POSIX_FADV_DONTNEED)
    except OSError:
        pass


class AdaptiveSyncPolicy:
    """Per-copy bounded policy, never a durability guarantee or a memory guard.

    Expand only on fresh, sustained AC/low-pressure observations and two
    successful measured periodic volume flushes. Unknown telemetry fails
    back to historical windows; known battery/low reserve tightens them.
    No system tuning, writes, sleeps, or independent power decisions.
    """
    MIB = 2**20
    MAX_SAMPLE_AGE = 3.0
    HEALTHY_DWELL = 6.0
    MAX_FAST_SYNC = 10.0

    def __init__(self):
        self.healthy_since = self.healthy_last = None
        self.fast_batches = 0
        self.last = None
        self.transitions = 0
        self.profile_checks = {}

    @staticmethod
    def fresh(now, stamp):
        return type(stamp) in (float, int) and 0 <= now-stamp <= AdaptiveSyncPolicy.MAX_SAMPLE_AGE

    @staticmethod
    def fixed():
        return dict(profile='historical', reason='disabled', file_bytes=CACHE_WINDOW,
                    volume_bytes=SYNC_WINDOW, volume_seconds=SYNC_SECONDS)

    def reset(self):
        self.healthy_since = self.healthy_last = None
        self.fast_batches = 0

    def observe(self, method, reason, seconds, accepted):
        # Called only after a successful synchronization. Slow calls are not
        # evidence that a bigger window is safe; require new observations.
        if method not in ('fdatasync', 'syncfs'):
            return
        if type(seconds) not in (int, float) or not 0 <= seconds <= self.MAX_FAST_SYNC:
            self.reset()
            return
        if method == 'syncfs' and reason in ('batch_bytes', 'batch_time', 'batch_bytes_and_time') and accepted > 0:
            if self.healthy_since is not None:
                self.fast_batches = min(2, self.fast_batches + 1)

    def choose(self, sample, power, power_at, now):
        sample = sample if isinstance(sample, dict) else {}
        power = power if isinstance(power, dict) else {}
        stamp = sample.get('sampled_monotonic')
        power_fresh = self.fresh(now, power_at)
        fresh = self.fresh(now, stamp)
        source = power.get('source') if power_fresh else None
        available = memory_bytes(sample.get('available_bytes')) if fresh else None
        total = memory_bytes(sample.get('total_bytes')) if fresh else None
        dirty = memory_bytes(sample.get('dirty_bytes')) if fresh else None
        writeback = memory_bytes(sample.get('writeback_bytes')) if fresh else None
        psi = memory_psi_value(sample.get('psi_full_avg10')) if fresh else None
        io_data = sample.get('psi_io') if fresh else None
        io = memory_psi_value(io_data.get('full_avg10')) if isinstance(io_data, dict) else None
        level = sample.get('policy') if fresh else None
        level = level.get('level') if isinstance(level, dict) else None
        backlog = dirty + writeback if dirty is not None and writeback is not None else None
        reason = None
        if source == 'battery':
            reason = 'battery'
        elif source == 'ac' and power.get('source_quality') != 'confirmed':
            reason = 'ac-contradictory' if power.get('source_quality')=='contradictory' else 'ac-unconfirmed'
        elif available is not None and available < PARALLEL_LIMIT:
            reason = 'low-memory-reserve'
        elif level in ('limited', 'critical'):
            reason = 'memory-policy'
        elif backlog is not None and backlog >= 512*self.MIB:
            reason = 'dirty-writeback-high'
        if reason is not None:
            self.reset()
            decision = dict(profile='protected', reason=reason, file_bytes=32*self.MIB,
                            volume_bytes=128*self.MIB, volume_seconds=5)
        else:
            known = (source == 'ac' and power.get('source_quality')=='confirmed' and fresh and total is not None and total > 0 and
                     available is not None and available <= total and backlog is not None and
                     psi is not None and io is not None and level == 'normal')
            healthy = (known and available >= pressure_band(total) and psi <= 2.0 and io <= 5.0 and
                       backlog <= min(256*self.MIB, available//8))
            if not healthy:
                self.reset()
                reason = 'insufficient-observations' if not known else 'reserve-or-pressure'
            else:
                # Repeated calls on one sample never advance the dwell timer.
                if self.healthy_last is None or not 0 <= stamp-self.healthy_last <= self.MAX_SAMPLE_AGE:
                    self.reset()
                    self.healthy_since = stamp
                self.healthy_last = stamp
                reason = 'healthy-observation-period'
            if (healthy and self.healthy_since is not None and
                    stamp-self.healthy_since >= self.HEALTHY_DWELL and self.fast_batches >= 2):
                decision = dict(profile='expanded', reason='healthy-and-measured', file_bytes=128*self.MIB,
                                volume_bytes=512*self.MIB, volume_seconds=20)
            else:
                decision = dict(profile='historical', reason=reason, file_bytes=CACHE_WINDOW,
                                volume_bytes=SYNC_WINDOW, volume_seconds=SYNC_SECONDS)
        if self.last is None or self.last['profile'] != decision['profile']:
            self.transitions += 1
        key = decision['profile']
        self.profile_checks[key] = self.profile_checks.get(key, 0) + 1
        self.last = decision
        return dict(decision)

    def snapshot(self):
        return dict(schema=1, enabled=True, last=dict(self.last) if self.last else None,
                    transitions=self.transitions, profile_checks=dict(self.profile_checks),
                    consecutive_fast_batches=self.fast_batches)


class SyncOrder:
    """Measured ordering experiment, not a change to the persistence policy.

    FAT fdatasync includes a device cache flush. Keep that barrier. On fresh
    confirmed AC, try flushing the volume first if slow file barriers would
    ordinarily cause an immediately following volume flush. Never extend the
    byte windows, remove a nonempty file barrier, or retry a failed write.
    """
    SLOW_SECONDS = 10.0
    MIN_GAIN = 0.10
    REVIEW_AFTER = 8

    def __init__(self):
        self.baseline = []
        self.trials = 0
        self.since_review = 0
        self.worse = 0
        self.disabled = False
        self.skipped_empty_end = 0
        self.last = None
        self.totals = {}

    @staticmethod
    def eligible(windows, file_bytes):
        # These historical reasons require fresh confirmed AC, known memory
        # metrics, normal policy and no protected-mode condition in choose().
        return (windows.get('profile') == 'historical' and
                windows.get('reason') in ('reserve-or-pressure', 'healthy-observation-period') and
                file_bytes == windows.get('file_bytes'))

    def plan(self, windows, file_bytes, due, age):
        if not self.eligible(windows, file_bytes):
            self.baseline.clear()
            self.since_review = self.worse = 0
            return 'legacy'
        if self.disabled or len(self.baseline) < 2 or self.since_review >= self.REVIEW_AFTER:
            return 'measure'
        slow = min(x[0] for x in self.baseline)
        if slow >= self.SLOW_SECONDS and (due or age + slow >= windows['volume_seconds']):
            return 'volume-first'
        return 'measure'

    def observe(self, mode, file_seconds, cycle_seconds):
        # All timings are measured, and only successful complete cycles arrive
        # here. Comparison is a session-local heuristic, not a benchmark.
        row = self.totals.setdefault(mode, dict(calls=0, seconds=0.0, file_seconds=0.0))
        row['calls'] += 1
        row['seconds'] += cycle_seconds
        row['file_seconds'] += file_seconds
        reference = sum(x[1] for x in self.baseline)/len(self.baseline) if self.baseline else None
        if mode == 'measure':
            self.baseline = (self.baseline + [(file_seconds, cycle_seconds)])[-2:]
            self.since_review = 0
        elif mode == 'volume-first':
            self.trials += 1
            self.since_review += 1
            if reference is not None and cycle_seconds < reference * (1-self.MIN_GAIN):
                self.worse = 0
            else:
                self.worse += 1
                if self.worse >= 2:
                    self.disabled = True
        self.last = dict(order=mode, file_seconds=file_seconds, cycle_seconds=cycle_seconds,
                         reference_seconds=reference)

    def snapshot(self):
        return dict(schema=1, trial_disabled=self.disabled, trials=self.trials,
                    consecutive_no_gain=self.worse, skipped_empty_file_end=self.skipped_empty_end,
                    baseline_samples=len(self.baseline), last=self.last,
                    by_order={k:dict(v) for k,v in self.totals.items()})


class FlushBatch:
    def __init__(self, dst, check_mount=None, metrics=None, *, adaptive_guard=None):
        self.dst = dst
        self.metrics = metrics
        self.check_mount = check_mount or (lambda: None)
        self.bytes = 0
        self.pending = False
        self.last = time.monotonic()
        self.adaptive_guard = adaptive_guard
        self.policy = AdaptiveSyncPolicy() if adaptive_guard is not None and metrics is not None else None
        self.sync_order = SyncOrder() if self.policy is not None else None

    def windows(self):
        if self.policy is None:
            return AdaptiveSyncPolicy.fixed()
        guard = self.adaptive_guard
        monitor = guard.power_monitor
        result = self.policy.choose(guard.reporter.state.get('memory_last'),
                                    monitor.reading if monitor is not None else None,
                                    monitor.last if monitor is not None else None, time.monotonic())
        self.metrics.metadata['adaptive_sync'] = self.policy.snapshot()
        return result

    def observe_sync(self, method, reason, accepted):
        if self.policy is not None:
            last = self.metrics.sync_audit.last or {}
            if last.get('method') == method and last.get('reason') == reason and last.get('result') == 'success':
                self.policy.observe(method, reason, last.get('seconds'), accepted)
                self.metrics.metadata['adaptive_sync'] = self.policy.snapshot()

    def flush(self, reason='explicit', *, windows=None, file_window_order=None):
        windows = self.windows() if windows is None else windows
        if self.metrics is None:
            self.check_mount()
        with self.metrics.sync('syncfs', reason, validate=self.check_mount, batch_bytes=self.bytes,
                batch_pending=self.pending, batch_age_seconds=max(0.0,time.monotonic()-self.last),
                window_bytes=windows['volume_bytes'], window_seconds=windows['volume_seconds'],
                sync_policy=windows, file_window_order=file_window_order) if self.metrics else contextlib.nullcontext():
            cmd('sync', '-f', self.dst)
        self.observe_sync('syncfs', reason, self.bytes)
        self.bytes = 0
        self.pending = False
        self.last = time.monotonic()

    def stage(self, n):
        self.pending = True
        self.bytes += n

    def due_reason(self, windows):
        if not self.pending:
            return None
        by_volume = self.bytes >= windows['volume_bytes']
        by_time = time.monotonic() - self.last >= windows['volume_seconds']
        return ('batch_bytes_and_time' if by_volume and by_time else 'batch_bytes' if by_volume else
                'batch_time' if by_time else None)

    def flush_due(self):
        windows = self.windows()
        reason = self.due_reason(windows)
        if reason is not None:
            self.flush(reason, windows=windows)

    def add(self, n):
        self.stage(n)
        self.flush_due()

    def record_sync_order(self):
        if self.sync_order is not None:
            self.metrics.metadata['sync_order'] = self.sync_order.snapshot()

    def file_window(self, windows, file_bytes, sync_file):
        """No writes between the two barriers; errors always propagate.

        Volume-first is a measured, conservative ordering trial, not a
        substitute for fdatasync. Battery/unknown/repair use the old order.
        """
        policy = self.sync_order
        due = self.due_reason(windows)
        mode = policy.plan(windows, file_bytes, due, max(0.0,time.monotonic()-self.last))
        start = time.monotonic()
        if mode == 'volume-first':
            self.flush(due or 'file_window_preflush', windows=windows, file_window_order=mode)
        file_start = time.monotonic()
        sync_file(mode)
        file_seconds = max(0.0,time.monotonic()-file_start)
        if mode == 'volume-first':
            # The batch was already drained, with no user writes since. The
            # file barrier has now also completed. Start the new batch clock
            # at the combined boundary, not during the preceding blocked call.
            self.last = time.monotonic()
        else:
            # Preserve the old timing rule: re-evaluate after fdatasync.
            self.flush_due()
        policy.observe(mode,file_seconds,max(0.0,time.monotonic()-start))
        self.record_sync_order()

class DigestLengthError(RuntimeError):
    pass


def digest_file(path, size, guard, tick=None, read_count=None):
    h = hashlib.sha256()
    done = dropped = 0
    with path.open('rb', buffering=0) as f:
        advise(f, sequential=True)
        while data := f.read(CHUNK):
            h.update(data)
            done += len(data)
            if read_count:
                read_count(len(data))
            if done - dropped >= CACHE_WINDOW:
                advise(f, dropped, done - dropped)
                dropped = done
            guard.check()
            if tick:
                tick(len(data))
        advise(f)
    if done != size:
        raise DigestLengthError(f'Taille incohérente : {path.name} ({done} au lieu de {size})')
    return h.digest()


def copy_file(source, target, size, guard, batch, tick, *, exclusive=False):
    done = flushed = 0
    metrics = getattr(batch, 'metrics', None)
    adaptive_order = isinstance(batch, FlushBatch) and batch.sync_order is not None
    # Replace only a missing or previously demonstrated incorrect file.
    # Interrupted files may remain partial; resume always verifies their full hash.
    with source.open('rb', buffering=0) as rf, target.open('xb' if exclusive else 'wb', buffering=0) as wf:
        advise(rf, sequential=True)

        def current_windows():
            return batch.windows() if isinstance(batch, FlushBatch) else AdaptiveSyncPolicy.fixed()

        def flush_current(reason, windows=None, file_window_order=None):
            nonlocal flushed
            windows = current_windows() if windows is None else windows
            if metrics is None:
                batch.check_mount()
            with metrics.sync('fdatasync', reason, validate=batch.check_mount, file_offset_bytes=done,
                    file_bytes_since_fdatasync=done-flushed, file_size_bytes=size,
                    window_bytes=windows['file_bytes'], sync_policy=windows, file_window_order=file_window_order) if metrics else contextlib.nullcontext():
                os.fdatasync(wf.fileno())
            if isinstance(batch, FlushBatch):
                batch.observe_sync('fdatasync', reason, done-flushed)
            if done > flushed:
                advise(wf, flushed, done - flushed)
                advise(rf, flushed, done - flushed)
            flushed = done

        while data := rf.read(CHUNK):
            view = memoryview(data)
            while view:
                n = wf.write(view)
                if not n:
                    fail(f'Écriture incomplète : {target.name}')
                view = view[n:]
                if metrics:
                    metrics.counts['written_bytes'] += n
            done += len(data)
            windows = current_windows()
            if done - flushed >= windows['file_bytes'] and adaptive_order:
                batch.stage(len(data))
                batch.file_window(windows, done-flushed,
                    lambda order: flush_current('file_cache_window', windows, order))
            else:
                if done - flushed >= windows['file_bytes']:
                    flush_current('file_cache_window', windows)
                batch.add(len(data))
            guard.check(lambda: (flush_current('pause_file'), batch.flush('pause_volume')))
            tick(len(data))
        # A successful fdatasync on this still-open handle covers exactly the
        # bytes accepted up to that point. Avoid an empty duplicate at EOF;
        # any residual data still requires the mandatory end-of-file barrier.
        # Fixed-order repair retains its existing call sequence verbatim.
        if done >= CACHE_WINDOW or flushed:
            if adaptive_order and done == flushed:
                batch.sync_order.skipped_empty_end += 1
                batch.record_sync_order()
            else:
                flush_current('file_end')
        advise(rf)
    batch.add(0)
    if done != size:
        fail(f'Taille source modifiée : {source.name}')


def expected_tree(dirs, files):
    return ({p.as_posix().casefold() for p in dirs},
            {p.as_posix().casefold() for p, _ in files})


class TargetTreeAccessError(RuntimeError):
    """An inaccessible target entry is not proof of an extra/wrong-type entry."""
    def __init__(self, root, path, operation, error):
        try:
            relative = Path(path).relative_to(root).as_posix() if path is not None else '.'
        except (ValueError, TypeError):
            relative = '.'
        self.relative = relative[:1024]
        self.operation = operation
        self.errno = error.errno
        super().__init__('Erreur d’accès à l’arborescence USB (' + operation + ') : ' +
                         self.relative + ' ; ' + str(error)[:1024])


def walk_target_tree(root):
    # Catch only enumeration errors, never exceptions from the caller/guard.
    def onerror(exc):
        raise TargetTreeAccessError(root, exc.filename, 'parcours', exc) from exc
    try:
        yield from os.walk(root, topdown=True, followlinks=False, onerror=onerror)
    except OSError as exc:
        onerror(exc)


USB_SEVERE_CODES = frozenset(('usb_instance_lost', 'usb_instance_changed', 'target_tree_io_error', 'target_raw_read_error', 'target_raw_write_error'))


def observe_usb_instance(expected, sys_dev=Path('/sys/dev/block')):
    """Read sysfs only; distinguish an absent/replaced instance from uncertainty.

    This is a point observation, not an assertion about physical causality.
    Do not open a block device or use a reused /dev name as evidence.
    """
    def result(state, reason):
        return dict(state=state, reason=str(reason)[:512])
    if not isinstance(expected, dict):
        return result('unknown', 'Identité initiale indisponible.')
    major = expected.get('major_minor')
    seq = expected.get('diskseq')
    size = expected.get('size')
    sysfs = expected.get('sysfs')
    if (not isinstance(major, str) or not re.fullmatch(r'[0-9]+:[0-9]+', major) or
            not isinstance(seq, (str, int)) or not re.fullmatch(r'[0-9]+', str(seq)) or
            type(size) is not int or size <= 0 or not isinstance(sysfs, str) or
            not Path(sysfs).is_absolute()):
        return result('unknown', 'Identité initiale incomplète.')
    root = Path(sys_dev)
    link = root / major
    block = Path(sysfs)
    def resolve():
        # Missing sysfs itself is not evidence that the disk disappeared.
        if not stat.S_ISDIR(root.stat().st_mode):
            raise ValueError('Inventaire sysfs non disponible.')
        try:
            return link.resolve(strict=True)
        except FileNotFoundError:
            # Recheck the directory to avoid confusing an inaccessible inventory
            # with a missing block link.
            if not stat.S_ISDIR(root.stat().st_mode):
                raise ValueError('Inventaire sysfs non disponible.')
            return None
    try:
        observed = resolve()
        if observed is None:
            return result('absent', 'Lien bloc de l’instance attendue absent de sysfs.')
        if observed != block:
            return result('changed', 'Le numéro bloc désigne une autre topologie sysfs.')
        try:
            dev = (block/'dev').read_text().strip()
            diskseq = (block/'diskseq').read_text().strip()
            sectors = int((block/'size').read_text().strip())
            again = (block/'diskseq').read_text().strip()
        except FileNotFoundError as exc:
            observed = resolve()
            if observed is None:
                return result('absent', 'Instance disparue pendant la lecture de sysfs.')
            if observed != block:
                return result('changed', 'Topologie bloc changée pendant la lecture de sysfs.')
            return result('unknown', exc)
        observed = resolve()
        if observed is None:
            return result('absent', 'Instance disparue pendant la lecture de sysfs.')
        if observed != block:
            return result('changed', 'Topologie bloc changée pendant la lecture de sysfs.')
        if (not re.fullmatch(r'[0-9]+:[0-9]+', dev) or not re.fullmatch(r'[0-9]+', diskseq) or
                not re.fullmatch(r'[0-9]+', again) or sectors <= 0):
            return result('unknown', 'Attributs sysfs non interprétables.')
        if dev != major or diskseq != str(seq) or again != str(seq) or sectors*512 != size:
            return result('changed', 'Identité bloc, diskseq ou géométrie modifiés.')
        return result('same', 'Identité bloc et diskseq concordants à cet instant.')
    except (OSError, ValueError, RuntimeError) as exc:
        return result('unknown', exc)


def usb_failure_incident(expected, error, phase, *, observe=observe_usb_instance, now=time.time):
    """Classify a failed perform(), never a normal PowerOff or cancellation.

    A missing/replaced instance or a target metadata EIO is a negative
    observation of the I/O path, not a diagnosis of the flash/controller.
    Other target metadata errors are unresolved warnings only.
    """
    identity = observe(expected)
    typed = isinstance(error, TargetTreeAccessError)
    state = identity['state']
    if state == 'absent':
        kind, message = 'usb_instance_lost', 'Instance USB disparue pendant la tâche ; communication perdue ou support retiré. Cause non isolée.'
    elif state == 'changed':
        kind, message = 'usb_instance_changed', 'Instance USB modifiée pendant la tâche ; identité d’origine non confirmée. Cause non isolée.'
    elif typed and error.errno in (errno.EIO, errno.ENODEV, errno.ENXIO, errno.ESTALE, errno.ETIMEDOUT):
        kind, message = 'target_tree_io_error', 'Erreur E/S de lecture de l’arborescence USB ; état des données non confirmé. Cause non isolée.'
    elif typed:
        kind, message = 'target_tree_unavailable', 'Entrée ou parcours USB inaccessible ; ni corruption ni entrée supplémentaire démontrées.'
    else:
        return None
    return dict(schema=1, classification=kind, error_side='target', timestamp=now(),
                phase=phase if isinstance(phase,str) else 'inconnue',
                identity_observation=identity, path=error.relative if typed else None,
                operation=error.operation if typed else None,
                errno=error.errno if typed else None, original_error=str(error)[:2048],
                message=message, kernel_events=[],
                kernel_evidence_status='Corrélation noyau non disponible à cet instant ; couverture non garantie.')


def attach_usb_kernel_evidence(incident, recent, started, monitor_status=None):
    """Correlate only bounded, already associated events from this attempt.

    Association by port/name is indicative; the events never authorize writes
    and do not determine the classification. Missing events prove nothing.
    """
    if not isinstance(recent,list):
        return
    when = incident['timestamp']
    events = []
    for row in recent[-12:]:
        if not isinstance(row,dict):
            continue
        at = row.get('timestamp')
        association = row.get('association')
        message = row.get('message')
        if (type(at) not in (int,float) or not max(started,when-10) <= at <= when+2 or
                not isinstance(message,str) or not isinstance(association,str) or
                not association.startswith(('port USB','nom bloc','adresse SCSI')) or
                row.get('received_phase') == 'eject'):
            continue
        events.append(dict(timestamp=at, association=association[:256], message=message[:1024],
                           received_phase=str(row.get('received_phase') or '')[:64]))
    # Merge the pre-cleanup observation with the final bounded drain. Do not
    # erase a previously seen event if the recent ring has since rolled over.
    combined = incident.get('kernel_events',[]) + events
    unique = {(r['timestamp'],r['association'],r['message']):r for r in combined}
    incident['kernel_events'] = sorted(unique.values(),key=lambda r:r['timestamp'])[-12:]
    incident['kernel_evidence_status'] = ('Événements noyau associés dans la fenêtre -10/+2 s ; association indicative, couverture non garantie.'
        if incident['kernel_events'] else 'Aucun événement associé reçu dans la fenêtre -10/+2 s ; couverture non garantie.')
    if isinstance(monitor_status,str):
        incident['kernel_monitor_status'] = monitor_status[:512]


def collect_usb_kernel_evidence(report):
    incident = report.state.get('usb_incident')
    if not isinstance(incident,dict):
        return
    measure = getattr(getattr(report,'io_monitor',None),'measure',None)
    started = report.state.get('started')
    if type(started) in (float,int):
        attach_usb_kernel_evidence(incident, getattr(measure,'recent',None), started,
                                   getattr(measure,'kernel_state',None))


def record_usb_failure(report, config, error):
    incident = usb_failure_incident(config.get('disk'), error, getattr(report.metrics,'phase',None))
    if incident is None:
        return str(error)
    report.state['usb_incident'] = incident
    report.state['write_inhibited'] = True
    collect_usb_kernel_evidence(report)
    message = incident['message'] + ' Erreur initiale : ' + incident['original_error']
    # Persist the negative/uncertain observation before potentially slow cleanup.
    # The service remains busy; this is not a terminal state or safe removal.
    try:
        report.emit(report.state['phase'], report.state['percent'], message, force=True)
    except Exception as exc:
        print('Enregistrement immédiat de l’incident impossible : ' + str(exc), flush=True)
        # Keep the in-memory incident for the normal terminal persistence path.
    return message


def check_tree(dst, dirs, files, require_all, guard=None, metrics=None):
    want_dirs, want_files = expected_tree(dirs, files)
    got_dirs, got_files = set(), set()
    for parent, names, filenames in walk_target_tree(dst):
        for name, result, want, is_dir in [(n, got_dirs, want_dirs, True) for n in names] + [
                (n, got_files, want_files, False) for n in filenames]:
            if guard:
                guard.check()
            p = Path(parent) / name
            rel = p.relative_to(dst).as_posix().casefold()
            try:
                mode = p.lstat().st_mode
            except OSError as exc:
                raise TargetTreeAccessError(dst, p, 'lstat', exc) from exc
            if not (stat.S_ISDIR(mode) if is_dir else stat.S_ISREG(mode)):
                if metrics:
                    metrics.counts['extra_entries_observed'] += 1
                fail(f'Entrée inattendue : {p.relative_to(dst)}')
            if rel not in want or rel in result:
                if metrics:
                    metrics.counts['extra_entries_observed'] += 1
                fail(f'Entrée supplémentaire ou conflit de nom : {p.relative_to(dst)}. Rien ne sera supprimé automatiquement.')
            result.add(rel)
    if require_all and (got_dirs != want_dirs or got_files != want_files):
        if metrics:
            metrics.counts['missing_files_observed'] += len(want_files - got_files)
            metrics.counts['missing_dirs_observed'] += len(want_dirs - got_dirs)
        missing = sorted((want_dirs - got_dirs) | (want_files - got_files))
        fail(f'Entrées manquantes : {", ".join(missing[:5])} ({len(missing)})')


HASH_INCIDENT_LIMIT = 16
HASH_DIAGNOSTIC_METHOD = ('Cible : démontage normal, purge ciblée des buffers bloc, remontage RO ; '
                          'source ISO : relecture du fichier, fadvise DONTNEED best-effort. '
                          'Lecture tamponnée ; caches internes/loop non garantis.')


class VerificationHalt(RuntimeError):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def read_alert_from(item):
    attempt = (item.get('attempts') or [{}])[-1]
    return dict(classification=item.get('classification'), path=item.get('path'),
                timestamp=item.get('updated_at'), error_side=attempt.get('error_side'),
                message=item.get('message'),
                first_read=(item.get('attempts') or [{}])[0], last_read=attempt)


def unresolved_read_alert(state):
    # Preserve a linked attempt's unresolved warning. Legacy DEV4 records are
    # also recognized. Stable mismatches alone are not a hardware diagnosis.
    candidates = [dict(state[key]) for key in ('prior_read_alert', 'read_alert', 'pending_hash_alert', 'usb_incident')
                  if isinstance(state.get(key), dict) and state[key]]
    for item in reversed(state.get('hash_incidents') or []):
        if isinstance(item, dict) and item.get('classification') in (
                'pending', 'unstable_source', 'unstable_target', 'transient_match',
                'read_error', 'length_changed', 'confirmation_failed'):
            candidates.append(read_alert_from(item))
    for alert in candidates:
        if alert.get('classification') in ('unstable_target', 'transient_match'):
            return alert
    for alert in candidates:
        if alert.get('classification') in USB_SEVERE_CODES:
            return alert
    return candidates[0] if candidates else None


def compare_file_hashes(src, dst, rel, size, guard, report, *, phase, recheck=None,
                        tick=None, read_source=None, read_target=None, audit=None, target_rel=None):
    """One normal comparison; at most one diagnostic retry on a mismatch.

    False means a stable mismatch only. Any uncertainty raises and prohibits
    writing during this attempt. Real services supply the RO reopen callback.
    """
    item = {'path': rel.as_posix(), 'expected_bytes': size,
            'phase': 'resume_check' if phase == 2 else 'verify',
            'started_at': time.time(), 'attempts': [],
            'method': HASH_DIAGNOSTIC_METHOD if recheck is not None else 'Test fichiers ordinaires sans remontage'}
    incidents = report.state.setdefault('hash_incidents', [])
    target_rel = rel if target_rel is None else target_rel

    def record(kind, message, inhibit=True):
        item.update(classification=kind, message=message, updated_at=time.time())
        # Keep a bounded preview in state; all final-verification samples go
        # to a durable, independently archived JSONL. No resume behavior change.
        if not any(x is item for x in incidents) and (audit is None or len(incidents) < HASH_INCIDENT_LIMIT):
            incidents.append(item)
        if kind == 'pending':
            report.state['pending_hash_alert'] = read_alert_from(item)
        elif kind == 'stable_mismatch':
            report.state.pop('pending_hash_alert', None)
        else:
            report.state.pop('pending_hash_alert', None)
            report.state['read_alert'] = read_alert_from(item)
        report.state['write_inhibited'] = inhibit or bool(report.state.get('prior_read_alert'))
        report.state['integrity'] = 'échec — vérification incomplète'
        # Persist the warning before exporting the detail, even if the host
        # journal fails or the service is interrupted during append.
        report.emit(phase, report.state.get('percent', 0), message, force=True)
        if audit is not None:
            audit.hash_event(item)

    def sample(retry=False):
        attempt = {'number': len(item['attempts']) + 1, 'timestamp': time.time(),
                   'source_sha256': None, 'target_sha256': None,
                   'source_bytes_read': 0, 'target_bytes_read': 0}
        item['attempts'].append(attempt)
        for side, root, callback in (('source', src, read_source), ('target', dst, read_target)):
            def count(n):
                attempt[side + '_bytes_read'] += n
                if callback is not None:
                    callback(n)
                if retry:
                    counts = report.metrics.counts
                    counts['hash_diagnostic_bytes'] = counts.get('hash_diagnostic_bytes', 0) + n
            try:
                actual = rel if side == 'source' else target_rel
                attempt[side + '_sha256'] = digest_file(root / actual, size, guard,
                    None if retry else tick, count).hex()
            except (OSError, DigestLengthError) as exc:
                attempt.update(error_side=side, errno=getattr(exc, 'errno', None), error=str(exc))
                kind = 'read_error' if isinstance(exc, OSError) else 'length_changed'
                label = 'source' if side == 'source' else 'cible'
                message = f'Erreur de lecture/contrôle {label} : {rel} : {exc}. Écriture interdite ; diagnostic croisé conseillé.'
                record(kind, message)
                raise VerificationHalt(kind, message) from exc
        return attempt['source_sha256'], attempt['target_sha256']

    # Limit only applies once a defect is observed; conforming files are cheap.
    first = sample()
    if first[0] == first[1]:
        return True
    counter = 'resume_divergent_files' if phase == 2 else 'divergent_files_observed'
    report.metrics.counts[counter] += 1
    record('pending', f'Empreinte SHA-256 différente : {rel}. Confirmation en lecture seule en cours.')
    try:
        if recheck is not None:
            recheck()
        guard.check()
        second = sample(retry=True)
    except (Cancelled, BatteryStop):
        # The first mismatch was persisted before entering the retry.
        raise
    except Exception as exc:
        if item['classification'] == 'pending':
            record('confirmation_failed', f'Confirmation SHA-256 impossible : {rel} : {exc}. Écriture interdite.')
            raise VerificationHalt('confirmation_failed', item['message']) from exc
        raise
    if first == second:
        limited = audit is None and len(incidents) >= HASH_INCIDENT_LIMIT
        record('stable_mismatch', f'Empreinte SHA-256 différente et reproductible : {rel}.' +
               (' Limite de divergences atteinte ; arrêt avant toute recopie.' if limited else ''),
               inhibit=limited or phase != 2)
        if limited:
            fail('Limite de 16 divergences SHA-256 atteinte ; diagnostic exhaustif séparé requis.')
        return False
    if first[0] != second[0]:
        kind = 'unstable_source'
        detail = 'Empreinte source instable'
    elif second[0] == second[1]:
        kind = 'transient_match'
        detail = 'Seconde lecture conforme après une divergence (anomalie transitoire)'
    else:
        kind = 'unstable_target'
        detail = 'Empreinte cible instable'
    message = f'{detail} : {rel}. Écriture interdite ; tester un autre port/ordinateur, la source et la mémoire si nécessaire.'
    record(kind, message)
    raise VerificationHalt(kind, message)


def incomplete_integrity(report):
    """Keep a confirmed failure distinct from an interrupted, unproven check."""
    if report.state.get('integrity') != 'échec — vérification incomplète':
        report.state['integrity'] = 'vérification incomplète'


def stage_copy(src, dst, dirs, files, guard, report, batch, resume, *, prepare_write=None, recheck=None):
    metrics = report.metrics
    total = sum(size for _, size in files)
    planned = []
    retained = 0
    kept_bytes = 0
    # Keep unmatched files, including truncated files, in a copy plan.
    if resume:
        metrics.switch('resume_check')
        report.emit(2, 0, 'Contrôle de la structure de la clé existante.', force=True)
        check_tree(dst, dirs, files, False, guard, metrics)
        candidates = []
        for rel, size in files:
            guard.check()
            t = dst / rel
            if t.is_file() and t.stat().st_size == size:
                candidates.append((rel, size))
            else:
                planned.append((rel, size))
                key = 'resume_divergent_files' if t.exists() else 'resume_missing_files'
                metrics.counts[key] += 1
        check_total = 2 * sum(size for _, size in candidates)
        metrics.metadata.update(resume_check_bytes=check_total, resume_check_files=len(candidates))
        checked = 0
        checked_files = 0
        report.emit(2, 0, f'Contrôle SHA-256 de {len(candidates)} fichiers existants ; {gib(check_total)} à lire.', force=True)

        def checking(n):
            nonlocal checked
            checked += n
            metrics.counts['resume_read_bytes'] = checked
            report.emit(2, min(49, 50 * checked / max(check_total, 1)),
                        f'Contrôle des fichiers existants : {gib(checked)} / {gib(check_total)} lus ; '
                        f'{checked_files}/{len(candidates)} fichiers',
                        checked=checked, check_total=check_total)

        for rel, size in candidates:
            guard.check()
            if compare_file_hashes(src, dst, rel, size, guard, report, phase=2,
                                   recheck=recheck, tick=checking):
                retained += 1
                kept_bytes += size
                metrics.counts.update(retained_files=retained, retained_bytes=kept_bytes)
            else:
                planned.append((rel, size))
            checked_files += 1
            metrics.counts['resume_checked_files'] = checked_files
            checking(0)
        report.emit(2, 50, f'Contrôle terminé : {retained} fichiers conservés, {len(planned)} à copier.', force=True)
    else:
        planned = list(files)
    # Production resume stays RO through the entire inventory and hash plan.
    # Do not even create directories before the validated transition to RW.
    if report.state.get('write_inhibited'):
        fail('Écriture interdite : diagnostic d’intégrité non résolu.')
    if prepare_write is not None:
        prepare_write()
    metrics.switch('copy_prepare')
    metrics.metadata['planned_files'] = len(planned)
    metrics.metadata['planned_bytes'] = sum(size for _, size in planned)
    for rel in dirs:
        guard.check()
        (dst / rel).mkdir(exist_ok=True)
    write_total = sum(size for _, size in planned)
    # Check actual remaining allocation, including cluster rounding and reusable data.
    # A missing file consumes clusters; a corrupt file is truncated before rewriting.
    cluster = os.statvfs(dst).f_frsize
    def allocated(n):
        return ((n + cluster - 1) // cluster) * cluster
    extra = 0
    for rel, size in planned:
        guard.check()
        t = dst / rel
        old = allocated(t.stat().st_size) if t.is_file() else 0
        extra += max(0, allocated(size) - old)
    free = shutil.disk_usage(dst).free
    if extra > free:
        raise CapacityInsufficient('Espace libre insuffisant pour les fichiers restant à copier.',
                                   'copy_prepare', free, extra)
    base, weight = (50, 50) if resume else (0, 100)
    written = copied = 0
    metrics.switch('copy')
    report.emit(2, base, f'Copie de {len(planned)} fichiers ; {gib(write_total)} à écrire.', force=True)

    def show(n=0):
        nonlocal written
        written += n
        report.emit(2, min(99, base + weight * written / max(write_total, 1)),
                    f'Copie : {gib(written)} / {gib(write_total)} ; {copied}/{len(planned)} fichiers ; '
                    f'{retained} conservés ({gib(kept_bytes)}).',
                    total=total, done=kept_bytes+written, written=written, copied=copied, retained=retained)

    for rel, size in planned:
        guard.check(lambda: batch.flush('pause_between_files'))
        copy_file(src / rel, dst / rel, size, guard, batch, show)
        copied += 1
        metrics.counts['copied_files'] = copied
        show()
    before_sync = metrics.sync_seconds
    metrics.final_sync_active = True
    try:
        report.emit(2, 99, 'Synchronisation finale des écritures…', force=True)
        batch.flush('copy_final')
    except BaseException:
        metrics.final_sync_success = False
        raise
    else:
        metrics.final_sync_success = True
    finally:
        metrics.final_sync_seconds = max(0.0, metrics.sync_seconds - before_sync)
        metrics.final_sync_active = False
    metrics.switch('verification_prepare')
    report.state['creation_status'] = 'terminée'
    report.emit(2, 100, f'Copie terminée : {copied} copiés, {retained} conservés ; {gib(written)} écrits.',
                force=True, total=total, done=total, written=written, copied=copied, retained=retained)


VERIFY_CATEGORIES = ('conforming', 'divergent', 'missing', 'unreadable', 'unstable',
                     'unconfirmed', 'conflict', 'unchecked')
VERIFY_LABELS = {'conforming': 'Conformes', 'divergent': 'Divergents', 'missing': 'Manquants',
                 'unreadable': 'Illisibles', 'unstable': 'Lectures instables / transitoires',
                 'unconfirmed': 'Divergences non confirmées', 'conflict': 'En conflit',
                 'unchecked': 'Non contrôlés'}


class VerificationAudit:
    """Disjoint expected-file categories, logical bytes and separate tree extras."""
    def __init__(self, report, files, dirs):
        self.report = report
        self.metrics = report.metrics
        self.total_files = len(files)
        self.total_bytes = sum(size for _, size in files)
        self.results = {k: {'files': 0, 'bytes': 0} for k in VERIFY_CATEGORIES}
        self.results['unchecked'] = {'files': self.total_files, 'bytes': self.total_bytes}
        self.data = dict(schema=1, expected_files=self.total_files, expected_bytes=self.total_bytes,
                         expected_dirs=len(dirs), categories=self.results, tree_complete=False,
                         complete=False, missing_dirs=0, extra_entries=0, extra_files=0,
                         extra_bytes=0, conflict_entries=0, conflict_actual_bytes=0,
                         tree_errors=0, issue_records=0, hash_events=0, stop_reason=None,
                         journal='verification-issues.jsonl', started_at=time.time())
        self.report.state['verification_audit'] = self.data
        self.report.state['integrity'] = 'en cours'
        # Reset only final-verification observations (resume counters stay intact).
        for k in ('verified_files', 'verified_bytes', 'source_read_bytes', 'target_read_bytes',
                  'missing_files_observed', 'missing_dirs_observed', 'divergent_files_observed',
                  'extra_entries_observed', 'unreadable_files_observed', 'unstable_files_observed',
                  'conflict_files_observed', 'unconfirmed_files_observed'):
            self.metrics.counts[k] = 0
        self.classified = set()
        self.first_issue = True

    def issue(self, kind, **fields):
        event = dict(schema=1, kind=kind, timestamp=time.time(), **fields)
        # The real Reporter persists it in the root-owned job directory. Tests
        # use the same interface with ordinary files or an in-memory recorder.
        try:
            self.report.verification_issue(event)
        except OSError as exc:
            raise RuntimeError('Impossible de conserver le journal local de vérification : ' + str(exc)) from exc
        self.data['issue_records'] += 1
        if self.first_issue:
            self.first_issue = False
            self.report.state['integrity'] = 'anomalie constatée — vérification en cours'
            self.report.emit(3, self.report.state.get('percent', 0),
                             'Anomalie de vérification constatée ; voir le journal détaillé.', force=True)

    def hash_event(self, item):
        self.issue('hash_diagnostic', diagnostic=item)
        self.data['hash_events'] += 1

    def mark(self, rel, size, kind, **fields):
        key = rel.as_posix().casefold()
        if key in self.classified or kind == 'unchecked' or kind not in self.results:
            fail('Comptage de vérification incohérent.')
        self.classified.add(key)
        self.results['unchecked']['files'] -= 1
        self.results['unchecked']['bytes'] -= size
        self.results[kind]['files'] += 1
        self.results[kind]['bytes'] += size
        keys = {'conforming': 'verified_files', 'missing': 'missing_files_observed',
                'divergent': 'divergent_files_observed', 'unreadable': 'unreadable_files_observed',
                'unstable': 'unstable_files_observed', 'conflict': 'conflict_files_observed',
                'unconfirmed': 'unconfirmed_files_observed'}
        # compare_file_hashes also counts observed SHA divergences. Use the
        # disjoint final categories as the authoritative counters here.
        self.metrics.counts[keys[kind]] = self.results[kind]['files']
        self.metrics.counts['verified_bytes'] = self.results['conforming']['bytes']
        if kind != 'conforming':
            self.issue(kind, path=rel.as_posix(), expected_bytes=size, **fields)

    def tree_issue(self, kind, path, *, actual_kind=None, actual_bytes=None, error=None):
        if kind == 'missing_dir':
            self.data['missing_dirs'] += 1
            self.metrics.counts['missing_dirs_observed'] = self.data['missing_dirs']
        elif kind == 'extra':
            self.data['extra_entries'] += 1
            if actual_kind == 'file':
                self.data['extra_files'] += 1
                self.data['extra_bytes'] += actual_bytes
        elif kind == 'tree_conflict':
            self.data['conflict_entries'] += 1
            if actual_kind == 'file':
                self.data['conflict_actual_bytes'] += actual_bytes
        elif kind == 'tree_error':
            self.data['tree_errors'] += 1
        self.metrics.counts['extra_entries_observed'] = self.data['extra_entries'] + self.data['conflict_entries']
        self.issue(kind, path=path, actual_kind=actual_kind, actual_bytes=actual_bytes, error=error)

    def bad(self):
        return (any(self.results[k]['files'] for k in VERIFY_CATEGORIES
                    if k not in ('conforming', 'unchecked')) or
                any(self.data[k] for k in ('missing_dirs', 'extra_entries', 'conflict_entries', 'tree_errors')) or
                bool(self.report.state.get('pending_hash_alert')))

    def progress(self, active=0):
        done = self.total_bytes - self.results['unchecked']['bytes']
        files = self.total_files - self.results['unchecked']['files']
        return min(99, 100 * (done + files + active) / max(self.total_bytes + self.total_files, 1))

    def publish(self, message, force=False, active=0):
        self.report.emit(3, self.progress(active), message, force=force,
                         verified=self.results['conforming']['files'])

    def finish(self):
        self.data['finished_at'] = time.time()
        if (sum(x['files'] for x in self.results.values()) != self.total_files or
                sum(x['bytes'] for x in self.results.values()) != self.total_bytes or
                any(x['files'] < 0 or x['bytes'] < 0 for x in self.results.values())):
            fail('Bilan de vérification incohérent ; validation interdite.')
        self.metrics.counts['divergent_files_observed'] = self.results['divergent']['files']
        if self.data['complete'] and self.bad():
            status = 'échec — vérification complète'
        elif self.data['complete'] and unresolved_read_alert(self.report.state):
            status = 'contrôle conforme — alerte antérieure non levée'
        elif self.data['complete']:
            status = 'vérification complète — validation finale en attente'
        elif self.bad():
            status = 'échec — vérification incomplète'
        else:
            status = 'vérification incomplète'
        self.report.state['integrity'] = status
        if self.bad() or unresolved_read_alert(self.report.state):
            self.report.state['write_inhibited'] = True
        self.publish('Bilan SHA-256 : ' + status + ((' ; ' + self.data['stop_reason']) if self.data['stop_reason'] else '.'), force=True)


def scan_verification_tree(dst, dirs, files, guard, audit):
    """Read-only tree inventory; never traverse symlinks or read ambiguous files."""
    want_dirs = {p.as_posix().casefold(): p for p in dirs}
    want_files = {p.as_posix().casefold(): (p, size) for p, size in files}
    seen, conflicts = {}, set()

    def onerror(exc):
        raise exc

    try:
        for parent, names, filenames in os.walk(dst, topdown=True, followlinks=False, onerror=onerror):
            guard.check()
            names.sort()
            filenames.sort()
            for name in names + filenames:
                guard.check()
                path = Path(parent) / name
                rel = path.relative_to(dst)
                key = rel.as_posix().casefold()
                # lstat: never follow a link to a different file or device.
                try:
                    st = path.lstat()
                except OSError as exc:
                    if key in want_files:
                        source_rel, size = want_files[key]
                        audit.mark(source_rel, size, 'unreadable', error=str(exc), error_side='target')
                    raise
                actual = ('dir' if stat.S_ISDIR(st.st_mode) else 'file' if stat.S_ISREG(st.st_mode)
                          else 'symlink' if stat.S_ISLNK(st.st_mode) else 'special')
                size = st.st_size if actual == 'file' else None
                if actual != 'dir' and name in names:
                    names.remove(name)
                expected = 'dir' if key in want_dirs else 'file' if key in want_files else None
                if expected is None:
                    audit.tree_issue('extra', rel.as_posix(), actual_kind=actual, actual_bytes=size)
                elif key in seen or expected != actual:
                    conflicts.add(key)
                    audit.tree_issue('tree_conflict', rel.as_posix(), actual_kind=actual, actual_bytes=size)
                    seen.setdefault(key, (rel, actual, size))
                else:
                    seen[key] = (rel, actual, size)
            audit.publish('Inventaire de la destination en lecture seule ; anomalies journalisées.')
    except OSError as exc:
        audit.tree_issue('tree_error', str(getattr(exc, 'filename', None) or '.'), error=str(exc))
        audit.report.state['read_alert'] = dict(classification='tree_read_error', error_side='target',
                                              message=str(exc), timestamp=time.time())
        raise VerificationHalt('read_error', 'Erreur E/S ou de parcours de la destination : ' + str(exc)) from exc
    audit.data['tree_complete'] = True
    for key, rel in want_dirs.items():
        guard.check()
        if key not in seen:
            audit.tree_issue('missing_dir', rel.as_posix())
    return seen, conflicts


def stage_verify(src, dst, dirs, files, guard, report, *, recheck=None):
    metrics = report.metrics
    metrics.switch('verify')
    audit = VerificationAudit(report, files, dirs)
    checked = 0
    active_read = 0
    current_size = 0
    report.emit(3, 0, 'Inventaire et vérification exhaustive SHA-256 en lecture seule.', force=True)

    def tick(n):
        nonlocal checked, active_read
        checked += n
        active_read += n
        audit.publish(f'Lecture SHA-256 : {gib(checked)} ; '
                      f'{audit.total_files-audit.results["unchecked"]["files"]}/{audit.total_files} fichiers classés ; '
                      f'{audit.results["conforming"]["files"]} conformes.', active=min(current_size, active_read//2))

    def read_source(n):
        metrics.counts['source_read_bytes'] += n

    def read_target(n):
        metrics.counts['target_read_bytes'] += n

    try:
        seen, conflicts = scan_verification_tree(dst, dirs, files, guard, audit)
        # Classify structural defects before reading contents, so an early
        # E/S failure does not hide missing files already proven by the tree.
        for rel, size in files:
            guard.check()
            key = rel.as_posix().casefold()
            if key in conflicts or any(p.as_posix().casefold() in conflicts for p in rel.parents if p != Path('.')):
                audit.mark(rel, size, 'conflict', error='Entrée ou dossier parent ambigu / type incompatible.')
            elif key not in seen:
                audit.mark(rel, size, 'missing')
        for rel, size in files:
            guard.check()
            current_size, active_read = size, 0
            key = rel.as_posix().casefold()
            if key not in audit.classified:
                target_rel = seen[key][0]
                try:
                    st = (dst / target_rel).lstat()
                except OSError as exc:
                    audit.mark(rel, size, 'unreadable', error=str(exc), error_side='target')
                    report.state['read_alert'] = dict(classification='read_error', path=rel.as_posix(),
                                                      error_side='target', message=str(exc), timestamp=time.time())
                    raise VerificationHalt('read_error', 'Erreur de lecture/contrôle cible : ' + str(exc)) from exc
                if not stat.S_ISREG(st.st_mode):
                    audit.mark(rel, size, 'conflict', error='Type de fichier modifié pendant le contrôle.')
                    raise VerificationHalt('confirmation_failed', 'Arborescence modifiée pendant la vérification.')
                if st.st_size != seen[key][2]:
                    message = 'Taille cible instable entre inventaire et lecture : ' + rel.as_posix()
                    report.state['read_alert'] = dict(classification='unstable_target', path=rel.as_posix(),
                                                      error_side='target', message=message, timestamp=time.time())
                    audit.mark(rel, size, 'unstable', actual_bytes=st.st_size,
                               previous_actual_bytes=seen[key][2], reason='size_changed')
                    raise VerificationHalt('unstable_target', message)
                if st.st_size != size:
                    audit.mark(rel, size, 'divergent', actual_bytes=st.st_size, reason='size_mismatch')
                else:
                    try:
                        equal = compare_file_hashes(src, dst, rel, size, guard, report, phase=3,
                                    recheck=recheck, tick=tick, read_source=read_source, read_target=read_target,
                                    audit=audit, target_rel=target_rel)
                    except VerificationHalt as exc:
                        kind = ('unstable' if exc.kind in ('unstable_source', 'unstable_target', 'transient_match') else
                                'unreadable' if exc.kind in ('read_error', 'length_changed') else 'unconfirmed')
                        audit.mark(rel, size, kind, reason=exc.kind, error=str(exc))
                        raise
                    audit.mark(rel, size, 'conforming' if equal else 'divergent',
                               **({} if equal else {'reason': 'stable_sha256_mismatch'}))
            audit.publish(f'Vérification : {audit.total_files-audit.results["unchecked"]["files"]}/{audit.total_files} fichiers classés ; '
                          f'{audit.results["conforming"]["files"]} conformes.')
        guard.check()
        audit.data['complete'] = audit.data['tree_complete'] and audit.results['unchecked']['files'] == 0
        if not audit.data['complete']:
            fail('Vérification incomplète ; validation interdite.')
        if audit.bad():
            fail('Échec de la vérification exhaustive : SHA-256 / tailles divergentes, entrées manquantes, supplémentaires ou en conflit ; voir le bilan.')
        if unresolved_read_alert(report.state):
            fail('Contrôle actuel conforme mais alerte antérieure non levée ; aucune réhabilitation automatique.')
    except BaseException as exc:
        audit.data['stop_reason'] = str(exc) or type(exc).__name__
        if not audit.data['complete'] and not isinstance(exc, (Cancelled, BatteryStop)):
            report.state['write_inhibited'] = True
            if not unresolved_read_alert(report.state):
                report.state['read_alert'] = dict(classification='verification_interrupted',
                                                   message=str(exc), timestamp=time.time())
        raise
    finally:
        audit.finish()
    metrics.switch('unmount_final')
    report.emit(3, 99, f'{audit.total_files} fichiers identiques ; démontage final.', force=True, verified=audit.total_files)


# The dedicated repair path is intentionally distinct from ordinary resume.
REPAIR_LIMIT = 16  # files + missing directories; one attempt per linked chain


def repair_counts(state):
    """UI eligibility only; the privileged launcher also validates the journal."""
    try:
        a = state['verification_audit']
        c = a['categories']
        if (state.get('status') != 'error' or state.get('repair_attempted') or
                state.get('integrity') != 'échec — vérification complète' or
                unresolved_read_alert(state) or a.get('schema') != 1 or
                a.get('complete') is not True or a.get('tree_complete') is not True or
                any(a[k] != 0 for k in ('extra_entries', 'conflict_entries', 'tree_errors')) or
                set(c) != set(VERIFY_CATEGORIES)):
            return None
        for row in c.values():
            if any(type(row[k]) is not int or row[k] < 0 for k in ('files', 'bytes')):
                return None
        if (sum(row['files'] for row in c.values()) != a['expected_files'] or
                sum(row['bytes'] for row in c.values()) != a['expected_bytes'] or
                any(c[k]['files'] or c[k]['bytes'] for k in ('unreadable', 'unstable', 'unconfirmed', 'conflict', 'unchecked'))):
            return None
        n = c['missing']['files'] + c['divergent']['files']
        d = a['missing_dirs']
        if type(d) is not int or d < 0 or not 1 <= n + d <= REPAIR_LIMIT:
            return None
        return dict(files=n, dirs=d, bytes=c['missing']['bytes'] + c['divergent']['bytes'])
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def repair_relative(value):
    if not isinstance(value, str) or not value or any(ord(x) < 32 or x in '\\' for x in value):
        fail('Chemin de réparation invalide.')
    p = Path(value)
    if p.is_absolute() or p == Path('.') or '..' in p.parts or p.as_posix() != value:
        fail('Chemin de réparation invalide.')
    return p


def repair_authorization(job, state):
    """Reconstruct the exact authorized list from the protected DEV5 audit."""
    counts = repair_counts(state)
    if counts is None:
        fail('Réparation refusée : diagnostic incomplet, instable, non éligible ou limite dépassée.')
    audit = state['verification_audit']
    plan, dirs, hashes, pending = {}, [], {}, {}
    path = job / 'verification-issues.jsonl'
    records = hash_events = 0
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
            fail('Journal de réparation non valide ou trop volumineux.')
        while line := f.readline(65537):
            if len(line) > 65536 or not line.endswith(b'\n'):
                fail('Journal de réparation incomplet.')
            e = json.loads(line)
            records += 1
            if e.get('schema') != 1:
                fail('Version du journal de réparation inconnue.')
            kind = e.get('kind')
            if kind == 'hash_diagnostic':
                hash_events += 1
                item = e['diagnostic']
                rel = repair_relative(item['path']).as_posix()
                if item.get('phase') != 'verify':
                    fail('Diagnostic de réparation hors vérification finale.')
                attempts = item['attempts']
                if item.get('classification') == 'pending':
                    if rel in pending or len(attempts) != 1:
                        fail('Confirmation de divergence ambiguë.')
                    pending[rel] = attempts[0]
                    continue
                if item.get('classification') != 'stable_mismatch' or len(attempts) != 2 or pending.pop(rel, None) != attempts[0] or rel in hashes:
                    fail('Divergence non stable ou journal ambigu.')
                size = item['expected_bytes']
                pair = tuple(attempts[0][k] for k in ('source_sha256', 'target_sha256'))
                if (type(size) is not int or not 0 <= size <= FAT_MAX or pair[0] == pair[1] or
                        any(not isinstance(h, str) or not re.fullmatch(r'[0-9a-f]{64}', h) for h in pair) or
                        any(tuple(a[k] for k in ('source_sha256', 'target_sha256')) != pair or
                            a.get('source_bytes_read') != size or a.get('target_bytes_read') != size or a.get('error')
                            for a in attempts)):
                    fail('Empreintes de réparation non confirmées.')
                hashes[rel] = (size, *pair)
                continue
            rel = repair_relative(e['path']).as_posix()
            if kind == 'missing_dir':
                if rel in dirs:
                    fail('Dossier de réparation dupliqué.')
                dirs.append(rel)
                continue
            if kind not in ('missing', 'divergent') or rel in plan:
                fail('Anomalie non autorisée ou dupliquée dans le journal.')
            size = e['expected_bytes']
            if type(size) is not int or not 0 <= size <= FAT_MAX:
                fail('Taille de réparation invalide.')
            row = dict(kind=kind, expected_bytes=size, actual_bytes=None)
            if kind == 'divergent':
                reason = e.get('reason')
                if reason == 'stable_sha256_mismatch':
                    if rel not in hashes or hashes[rel][0] != size:
                        fail('Preuve SHA-256 stable manquante.')
                    _, source_hash, target_hash = hashes.pop(rel)
                    row.update(actual_bytes=size, source_sha256=source_hash, target_sha256=target_hash)
                elif reason == 'size_mismatch':
                    actual = e.get('actual_bytes')
                    if type(actual) is not int or not 0 <= actual <= FAT_MAX or actual == size:
                        fail('Taille divergente non valide.')
                    row['actual_bytes'] = actual
                else:
                    fail('Motif de divergence non autorisé.')
            plan[rel] = row
            if len(plan) + len(dirs) > REPAIR_LIMIT:
                fail('Limite de réparation dépassée.')
    if pending or hashes or records != audit['issue_records'] or hash_events != audit['hash_events']:
        fail('Journal et bilan de réparation incohérents.')
    for kind in ('missing', 'divergent'):
        rows = [v for v in plan.values() if v['kind'] == kind]
        if len(rows) != audit['categories'][kind]['files'] or sum(v['expected_bytes'] for v in rows) != audit['categories'][kind]['bytes']:
            fail('Liste de réparation différente du bilan de vérification.')
    if len(dirs) != counts['dirs'] or len({p.casefold() for p in list(plan) + dirs}) != len(plan) + len(dirs):
        fail('Arborescence de réparation ambiguë.')
    return dict(schema=1, files=plan, dirs=dirs)


def repair_inventory(dst, dirs, files, guard):
    """Strict RO inventory: extras, links, duplicate casefolds and conflicts block repair."""
    want_dirs, want_files = expected_tree(dirs, files)
    actual_dirs, actual_files = {}, {}
    def onerror(exc):
        raise exc
    guard.check(force=True)
    for parent, names, filenames in os.walk(dst, topdown=True, followlinks=False, onerror=onerror):
        guard.check()
        for name in names + filenames:
            guard.check()
            p = Path(parent) / name
            rel = p.relative_to(dst)
            key = rel.as_posix().casefold()
            st = p.lstat()
            if key in actual_dirs or key in actual_files:
                fail('Conflit de noms pendant la réparation : ' + rel.as_posix())
            if stat.S_ISDIR(st.st_mode) and key in want_dirs:
                actual_dirs[key] = rel
            elif stat.S_ISREG(st.st_mode) and key in want_files:
                actual_files[key] = (rel, st.st_size)
            else:
                fail('Entrée supplémentaire, lien ou conflit : ' + rel.as_posix())
    guard.check(force=True)
    return actual_dirs, actual_files


def repair_target(rel, actual_dirs, actual_files):
    key = rel.as_posix().casefold()
    if key in actual_files:
        return actual_files[key][0]
    if key in actual_dirs:
        return actual_dirs[key]
    if rel.parent == Path('.'):
        return rel
    return repair_target(rel.parent, actual_dirs, actual_files) / rel.name


def repair_read(path, size, guard, *, absent=False, read_count=None):
    """No links or surprising sizes; missing is an explicit observation."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        if absent:
            return None
        raise
    if absent or not stat.S_ISREG(st.st_mode) or st.st_size != size:
        fail('Présence, type ou taille modifiés : ' + path.name)
    return digest_file(path, size, guard, read_count=read_count).hex()


def repair_space(dst, planned, missing_dirs):
    cluster = os.statvfs(dst).f_frsize
    if cluster <= 0:
        fail('Allocation du volume non confirmée.')
    def alloc(size):
        return ((size + cluster - 1) // cluster) * cluster
    net = peak = 0
    for row in planned:
        new = alloc(row['expected_bytes'])
        old = alloc(row['actual_bytes'] or 0)
        peak = max(peak, net + new)
        net += new - old
    # Conservative directory allocation / metadata allowance; never truncate
    # the old file to make room. Recheck actual space before each temporary.
    needed = peak + (missing_dirs + len(planned)) * max(cluster, 65536)
    if shutil.disk_usage(dst).free < needed:
        fail('Espace libre insuffisant pour la réparation par fichier temporaire ; aucun écrasement direct.')
    return needed


def stage_repair(src, dst, dirs, files, guard, report, batch, authorization, *, prepare_write, recheck):
    """Fresh exhaustive RO preflight, exact prior authorization, one staged replacement each."""
    metrics = report.metrics
    state = report.state
    state['repair_attempted'] = True
    result = dict(status='preflight', authorized=authorization, completed=[], pending_temp=None,
                  pending_replace=None, attempts=0, preflight_complete=False, started_at=time.time())
    state['repair'] = result
    state['creation_status'] = 'en cours'
    metrics.switch('resume_check')
    report.emit(2, 0, 'Réparation : nouveau contrôle intégral en lecture seule.', force=True)

    def event(kind, **fields):
        report.verification_issue(dict(schema=1, kind='repair_' + kind, timestamp=time.time(), **fields))

    def alert(kind, rel, message, side=None):
        state['read_alert'] = dict(classification=kind, path=rel, message=message,
                                   error_side=side, timestamp=time.time())
        state['write_inhibited'] = True
        report.emit(2, state.get('percent', 0), message, force=True)
        fail(message)

    def count_read(n):
        key = 'repair_preflight_read_bytes' if not result['preflight_complete'] else 'repair_write_check_bytes'
        metrics.counts[key] = metrics.counts.get(key, 0) + n
        if not result['preflight_complete']:
            metrics.counts['resume_read_bytes'] += n

    def sample(rel, target, size, actual):
        for side, path, length in (('source', src / rel, size), ('target', dst / target, actual)):
            try:
                value = repair_read(path, length, guard, absent=side == 'target' and actual is None, read_count=count_read)
            except (OSError, DigestLengthError) as exc:
                alert('read_error', rel.as_posix(), 'Erreur de lecture en réparation : ' + str(exc), side)
            if side == 'source':
                source_hash = value
            else:
                target_hash = value
        return source_hash, target_hash

    try:
        if (authorization.get('schema') != 1 or not callable(prepare_write) or not callable(recheck) or
                unresolved_read_alert(state) or state.get('write_inhibited')):
            fail('Autorisation de réparation non valide ou alerte de lecture non levée.')
        allowed = authorization['files']
        authorized_dirs = set(authorization['dirs'])
        if not 1 <= len(allowed) + len(authorized_dirs) <= REPAIR_LIMIT:
            fail('Limite de réparation dépassée.')
        file_sizes = {rel.as_posix(): size for rel, size in files}
        if (any(p not in file_sizes or v['expected_bytes'] != file_sizes[p] for p, v in allowed.items()) or
                not authorized_dirs.issubset({p.as_posix() for p in dirs})):
            fail('La liste autorisée ne correspond plus à la source.')
        initial = repair_inventory(dst, dirs, files, guard)
        ad, af = initial
        missing_dirs = [p for p in dirs if p.as_posix().casefold() not in ad]
        if {p.as_posix() for p in missing_dirs} != authorized_dirs:
            fail('Les dossiers manquants ont changé ; nouvelle vérification nécessaire.')
        planned = []
        retained = retained_bytes = 0
        for index, (rel, size) in enumerate(files):
            guard.check()
            key = rel.as_posix().casefold()
            actual = af.get(key, (None, None))[1]
            target = repair_target(rel, ad, af)
            row = allowed.get(rel.as_posix())
            if row is None:
                if actual != size:
                    fail('Nouveau fichier manquant ou divergent, hors autorisation : ' + rel.as_posix())
                first = sample(rel, target, size, actual)
                if first[0] != first[1]:
                    event('new_mismatch', path=rel.as_posix(), source_sha256=first[0], target_sha256=first[1])
                    fail('Nouvelle divergence SHA-256 hors autorisation : ' + rel.as_posix())
                retained += 1
                retained_bytes += size
            else:
                if actual != row['actual_bytes'] or (row['kind'] == 'missing') != (actual is None):
                    fail('Le fichier autorisé a changé ; nouvelle vérification nécessaire : ' + rel.as_posix())
                first = sample(rel, target, size, actual)
                event('sample', path=rel.as_posix(), number=1, source_sha256=first[0], target_sha256=first[1],
                      expected_bytes=size, actual_bytes=actual)
                if row.get('source_sha256') and first[0] != row['source_sha256']:
                    alert('unstable_source', rel.as_posix(), 'Empreinte source différente du diagnostic précédent : ' + rel.as_posix(), 'source')
                if row.get('target_sha256') and first[1] != row['target_sha256']:
                    alert('unstable_target', rel.as_posix(), 'Empreinte cible différente du diagnostic précédent : ' + rel.as_posix(), 'target')
                try:
                    recheck()
                    guard.check(force=True)
                    second = sample(rel, target, size, actual)
                except (Cancelled, BatteryStop):
                    raise
                except Exception as exc:
                    if not unresolved_read_alert(state):
                        alert('confirmation_failed', rel.as_posix(), 'Confirmation de réparation impossible : ' + str(exc))
                    raise
                event('sample', path=rel.as_posix(), number=2, source_sha256=second[0], target_sha256=second[1],
                      expected_bytes=size, actual_bytes=actual)
                if first != second:
                    side = 'source' if first[0] != second[0] else 'target'
                    alert('unstable_' + side, rel.as_posix(), 'Lectures instables ; réparation refusée : ' + rel.as_posix(), side)
                if actual == size and first[0] == first[1]:
                    alert('transient_match', rel.as_posix(), 'Fichier redevenu conforme après divergence : ' + rel.as_posix(), 'target')
                planned.append(dict(path=rel.as_posix(), target=target.as_posix(), expected_bytes=size,
                                    actual_bytes=actual, source_sha256=first[0], target_sha256=first[1]))
            report.emit(2, min(49, 50 * (index + 1) / max(len(files), 1)),
                        f'Réparation : {index+1}/{len(files)} fichiers contrôlés en RO.')
        if len(planned) != len(allowed) or repair_inventory(dst, dirs, files, guard) != initial:
            fail('Inventaire changé pendant la préparation ; aucune réparation autorisée.')
        result['required_free_bytes'] = repair_space(dst, planned, len(missing_dirs))
        result['plan'] = planned
        result['preflight_complete'] = True
        result['status'] = 'writing'
        metrics.counts.update(retained_files=retained, retained_bytes=retained_bytes)
        metrics.metadata.update(planned_files=len(planned), planned_bytes=sum(r['expected_bytes'] for r in planned))
        event('plan', files=planned, dirs=sorted(authorized_dirs))
        report.emit(2, 50, f'Plan confirmé : {len(planned)} fichiers et {len(missing_dirs)} dossiers ; {retained} fichiers conservés.', force=True)
        guard.check(force=True)
        prepare_write()  # identity, partition, ISO, power, mount boundary
        if repair_inventory(dst, dirs, files, guard) != initial:
            fail('Inventaire changé au passage en écriture ; aucun fichier modifié.')
        metrics.switch('copy')
        for rel in sorted(missing_dirs, key=lambda p: len(p.parts)):
            guard.check(force=True)
            target = repair_target(rel, ad, af)
            (dst / target).mkdir()  # no exist_ok: refuse concurrent additions
            batch.add(0)
            batch.flush('repair_directory')
            event('directory_created', path=rel.as_posix(), target=target.as_posix())
        total = sum(r['expected_bytes'] for r in planned)
        written = 0
        def tick(n):
            nonlocal written
            written += n
            report.emit(2, min(99, 50 + 50 * written / max(total, 1)),
                        f'Réparation : {gib(written)} / {gib(total)} écrits.', written=written)
        for index, row in enumerate(planned):
            rel, target = repair_relative(row['path']), repair_relative(row['target'])
            size, actual = row['expected_bytes'], row['actual_bytes']
            guard.check(force=True)
            # Never overwrite an unexpected object; recheck old data after remount.
            if sample(rel, target, size, actual) != (row['source_sha256'], row['target_sha256']):
                alert('confirmation_failed', rel.as_posix(), 'Données modifiées avant écriture ; réparation arrêtée.')
            repair_space(dst, [row], 0)
            temp = target.parent / ('.mahal-repair-' + uuid.uuid4().hex + '.tmp')
            result['attempts'] += 1
            result['pending_temp'] = temp.as_posix()
            event('temporary_planned', path=rel.as_posix(), temporary=temp.as_posix())
            report.emit(2, state.get('percent', 50), 'Écriture temporaire : ' + rel.as_posix(), force=True)
            copy_file(src / rel, dst / temp, size, guard, batch, tick, exclusive=True)
            batch.flush('repair_temporary')
            # Best-effort targeted cache advice; the final cold pass is mandatory.
            with (dst / temp).open('rb', buffering=0) as f:
                advise(f)
            if repair_read(dst / temp, size, guard, read_count=count_read) != row['source_sha256']:
                alert('confirmation_failed', rel.as_posix(), 'Empreinte du fichier temporaire incorrecte ; original conservé.', 'target')
            if repair_read(dst / target, actual, guard, absent=actual is None, read_count=count_read) != row['target_sha256']:
                alert('unstable_target', rel.as_posix(), 'Données cible modifiées avant remplacement ; original conservé.', 'target')
            result['pending_replace'] = row['target']
            event('replace_pending', path=rel.as_posix(), temporary=temp.as_posix(), expected_sha256=row['source_sha256'])
            report.emit(2, state.get('percent', 50), 'Fichier temporaire vérifié ; remplacement ciblé.', force=True)
            guard.check(force=True)
            batch.check_mount()
            os.replace(dst / temp, dst / target)
            batch.add(0)
            batch.flush('repair_replace')
            result['completed'].append(dict(path=rel.as_posix(), bytes=size, sha256=row['source_sha256']))
            result['pending_temp'] = result['pending_replace'] = None
            metrics.counts['copied_files'] = len(result['completed'])
            event('replaced', path=rel.as_posix(), bytes=size, sha256=row['source_sha256'])
            report.emit(2, min(99, 50 + 50 * (index + 1) / max(len(planned), 1)),
                        f'{index+1}/{len(planned)} fichiers remplacés et synchronisés.', force=True)
        before = metrics.sync_seconds
        metrics.final_sync_active = True
        try:
            batch.flush('repair_final')
        except BaseException:
            metrics.final_sync_success = False
            raise
        else:
            metrics.final_sync_success = True
        finally:
            metrics.final_sync_seconds = max(0.0, metrics.sync_seconds - before)
            metrics.final_sync_active = False
        metrics.switch('verification_prepare')
        result['status'] = 'awaiting_final_verification'
        state['creation_status'] = 'terminée'
        state['integrity'] = 'non contrôlée après réparation'
        report.emit(2, 100, 'Réparation écrite et synchronisée ; vérification intégrale froide obligatoire.', force=True)
    except BaseException as exc:
        # A failed write/sync or unreadable data must not be silently rehabilitated.
        if (not isinstance(exc, (Cancelled, BatteryStop)) and not unresolved_read_alert(state) and
                (isinstance(exc, (OSError, DigestLengthError)) or result.get('attempts') or result.get('status') == 'writing')):
            state['read_alert'] = dict(classification='repair_io_or_control_error', message=str(exc), timestamp=time.time())
        result.update(status='interrupted' if isinstance(exc, (Cancelled, BatteryStop)) else 'failed',
                      error=str(exc), finished_at=time.time())
        state['write_inhibited'] = True
        # Any outstanding temporary path / pending replacement is preserved as
        # evidence, not automatically deleted, including after a crash.
        if result['pending_temp'] or result['pending_replace']:
            state['integrity'] = 'vérification incomplète après réparation'
        report.emit(2, state.get('percent', 0), 'Réparation arrêtée : ' + str(exc), force=True)
        raise


def creation_partition_args(disk):
    """Fixed Windows-readable removable-media profile; no implicit GPT fallback."""
    size = disk.get('size')
    if type(size) is not int or not 4 * 2**20 < size <= MBR_MAX_BYTES:
        fail('Capacité hors profil MBR/FAT32 (limite prudente 2 Tio). Aucun partitionnement.')
    return ('parted', '--script', '--align', 'optimal', disk['path'], 'mklabel', 'msdos',
            'mkpart', 'primary', 'fat32', '4MiB', '100%', 'set', '1', 'lba', 'on')


def partition(disk, expected_path=None, *, require_mbr=False):
    """Accept historical ESPs for recovery, never for a newly created USB."""
    table = disk.get('pttype')
    if table not in ('dos', 'gpt') or (require_mbr and table != 'dos'):
        fail('Table MBR requise pour la création ; GPT/EFI historique admis en reprise.')
    parts = disk.get('children') or []
    if len(parts) != 1 or parts[0].get('type') != 'part' or parts[0].get('children'):
        fail('Une seule partition USB simple est requise.')
    p = parts[0]
    kind = (p.get('parttype') or '').lower()
    if table == 'dos':
        if kind not in MBR_FAT32_LBA or not re.fullmatch(MBR_PARTUUID, (p.get('partuuid') or '').lower()):
            fail('Partition MBR FAT32 LBA 0x0C ou PARTUUID MBR invalide.')
    elif kind != ESP:
        fail('La partition GPT historique ne possède pas le type GPT EFI.')
    if expected_path and p['path'] != expected_path:
        fail('La partition USB a changé.')
    return p


def run_wim_verify(boot, job, guard):
    # Stream output to a persistent file, not to an unbounded Python buffer.
    with (job / 'wim-verification.log').open('wb') as log:
        os.fchown(log.fileno(), 0, guard.reporter.gid)
        os.fchmod(log.fileno(), 0o640)
        p = subprocess.Popen(['wimlib-imagex', 'verify', str(boot)], stdout=log,
                             stderr=subprocess.STDOUT)
        try:
            while p.poll() is None:
                stopped = False
                def pause_wim():
                    nonlocal stopped
                    if p.poll() is None:
                        p.send_signal(signal.SIGSTOP)
                        stopped = True
                try:
                    guard.check(pause_wim)
                finally:
                    if stopped and p.poll() is None:
                        p.send_signal(signal.SIGCONT)
                guard.reporter.emit(1, 25, 'Contrôle WinPE en cours : voir wim-verification.log.')
                time.sleep(.5)
        except BaseException:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            raise
    if p.returncode:
        fail(f'WinPE invalide ou contrôle interrompu (code {p.returncode}). Voir wim-verification.log.')


def mount_entries(path, text=None):
    """Exact mountpoint and descendants, including bind/stacked mounts."""
    if text is None:
        text = Path('/proc/self/mountinfo').read_text(encoding='utf-8', errors='surrogateescape')
    target = str(path)
    result = []
    for line in text.splitlines():
        fields = line.split(' ')
        if len(fields) < 7 or '-' not in fields:
            fail('Table des montages illisible.')
        location = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), fields[4])
        if location == target or location.startswith(target + '/'):
            result.append({'path': location, 'device': fields[2]})
    return result


def loop_inventory(iso_identity):
    """Read-only inventory by backing inode/device, never by loop name alone."""
    result = subprocess.run(['/usr/sbin/losetup', '--list', '--json', '--output',
        'NAME,MAJ:MIN,BACK-INO,BACK-MAJ:MIN,AUTOCLEAR'], capture_output=True,
        text=True, timeout=5, env={**os.environ, 'LC_ALL':'C'})
    if result.returncode:
        fail('Inventaire loop indisponible : ' + result.stderr.strip())
    records = json.loads(result.stdout)['loopdevices']
    if not isinstance(records, list):
        fail('Inventaire loop invalide.')
    wanted = f'{os.major(iso_identity[0])}:{os.minor(iso_identity[0])}'
    matched = []
    for item in records:
        dev = str(item['maj:min'])
        if not re.fullmatch(r'\d+:\d+', dev):
            fail('Identité loop invalide.')
        if int(item['back-ino']) != iso_identity[1] or str(item['back-maj:min']) != wanted:
            continue
        seq = optional_text(Path('/sys/dev/block') / dev / 'diskseq')
        matched.append({'name': str(item['name']), 'device': dev,
                        'diskseq': seq, 'autoclear': item['autoclear']})
    return matched


def loop_key(record):
    # Missing diskseq is deliberately conservative: no destructive action is taken.
    return record['device'], record.get('diskseq')


def record_loop_before(job, iso_identity):
    record = {'schema': 1, 'boot_id': boot_id(), 'iso_identity': iso_identity,
              'baseline': None, 'mounted': None}
    try:
        record['baseline'] = loop_inventory(iso_identity)
    except Exception as exc:
        record['observation_error'] = str(exc)
    atomic_json(job / 'resources.json', record)
    return record


def record_loop_after(job, record):
    try:
        mounts_here = mount_entries(job / 'iso')
        if len(mounts_here) != 1 or mounts_here[0]['path'] != str(job / 'iso'):
            fail('Montage ISO absent ou ambigu.')
        loops = [r for r in loop_inventory(record['iso_identity'])
                 if r['device'] == mounts_here[0]['device']]
        if len(loops) != 1:
            fail('Association loop / ISO non confirmée.')
        record['mounted'] = loops[0]
    except Exception as exc:
        record['observation_error'] = str(exc)
    atomic_json(job / 'resources.json', record)


def check_loop_release(job, timeout=3):
    """Let normal unmount/autoclear release loops. Never detach by guessed name."""
    try:
        if not (job / 'resources.json').exists():
            return {'status': 'not_tracked', 'message': 'Aucun suivi loop enregistré (ancienne tâche ou montage non atteint).'}
        record = read_json(job / 'resources.json')
        if record['boot_id'] != boot_id():
            return {'status':'released_by_reboot', 'message':'Instance loop de la tâche terminée avec le noyau précédent.'}
        if record['baseline'] is None:
            fail('Inventaire avant montage indisponible ; propriété du loop non confirmée.')
        baseline = {loop_key(r) for r in record['baseline']}
        mounted = record.get('mounted')
        shared = mounted is not None and loop_key(mounted) in baseline
        deadline = time.monotonic() + timeout
        while True:
            current = loop_inventory(record['iso_identity'])
            if mounted is not None and mounted.get('diskseq'):
                own = [r for r in current if loop_key(r) == loop_key(mounted)]
                ambiguous = any(r['device']==mounted['device'] and not r.get('diskseq') for r in current)
                if not own and not ambiguous:
                    return {'status':'released', 'message':'Instance loop de cette tâche libérée après démontage.', 'loop':mounted}
                if own and not mount_entries(job/'iso'):
                    lines = Path('/proc/self/mountinfo').read_text(errors='surrogateescape').splitlines()
                    if any(len(line.split()) > 4 and line.split()[2] == mounted['device'] for line in lines):
                        return {'status':'shared','message':'Loop ISO encore utilisé par un autre montage ; conservé.', 'loop':mounted}
            remaining = [r for r in current if loop_key(r) not in baseline]
            if not remaining:
                if shared:
                    return {'status':'shared', 'message':'Loop préexistant réutilisé ; non détaché par Mahal.', 'loop':mounted}
                if mounted is not None:
                    return {'status':'released', 'message':'Association loop de cette ISO libérée après démontage.', 'loop':mounted}
                return {'status':'not_observed', 'message':'Aucun nouveau loop de cette ISO observé après nettoyage ; montage initial non confirmé.'}
            if time.monotonic() >= deadline:
                return {'status':'remaining', 'message':'Association(s) loop encore présente(s) ou attribution ambiguë ; aucun détachement forcé.',
                        'remaining':remaining, 'loop':mounted}
            time.sleep(.2)
    except Exception as exc:
        return {'status':'unknown', 'message':'Libération loop non confirmée : ' + str(exc)}


def unmount_owned(job):
    failures = []
    for name in ('usb', 'iso'):
        path = job / name
        try:
            records = mount_entries(path)
            if len(records) > 1 or (records and records[0]['path'] != str(path)):
                fail('Montage imbriqué ou superposé : nettoyage automatique refusé.')
            if records:
                if path.is_symlink():
                    fail('Chemin de montage symbolique : refus.')
                cmd('umount', '--', path)
            if mount_entries(path):
                fail('Montage résiduel après démontage.')
            if path.exists() or path.is_symlink():
                if path.is_symlink():
                    fail('Répertoire de montage symbolique conservé.')
                path.rmdir()  # Never recursively delete a mountpoint or its contents.
        except Exception as exc:
            failures.append(f'{name} : {exc}')
    return failures


def clean_atomic_temps(job, *, monitor_stopped=True, owner=0):
    """Only abandoned mkstemp files in the protected job directory, not data/logs."""
    removed, errors = [], []
    dfd = None
    try:
        dfd = os.open(job, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        st = os.fstat(dfd)
        if st.st_uid != owner or st.st_mode & 0o022:
            fail('Répertoire de tâche non protégé.')
        for name in os.listdir(dfd):
            if not re.fullmatch(r'\.(?:state|io)-[a-z0-9_]{8}', name):
                continue
            if name.startswith('.io-') and not monitor_stopped:
                errors.append(name + ' : collecteur non arrêté, fichier conservé.')
                continue
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022:
                    fail('Objet temporaire non conforme, conservé.')
                os.unlink(name, dir_fd=dfd)
                removed.append(name)
            except OSError as exc:
                errors.append(f'{name} : {exc}')
            except RuntimeError as exc:
                errors.append(f'{name} : {exc}')
        if removed:
            os.fsync(dfd)
    except Exception as exc:
        errors.append(str(exc))
    finally:
        if dfd is not None:
            os.close(dfd)
    return {'removed':removed, 'errors':errors}


def cleanup_result(job, mount_errors, monitor_stopped=True, *, raw=False):
    loop = check_loop_release(job)
    if raw and not mount_errors and loop['status'] == 'not_tracked':
        loop = {'status':'not_applicable_raw', 'message':'Aucun montage loop requis par le moteur RAW.'}
    temps = clean_atomic_temps(job, monitor_stopped=monitor_stopped)
    confirmed = not mount_errors and not temps['errors'] and monitor_stopped and loop['status'] in (
        'released', 'released_by_reboot', 'shared', 'not_applicable_raw')
    return {'status':'confirmed' if confirmed else 'not_confirmed', 'mount_errors':mount_errors,
            'loop':loop, 'temporary':temps, 'monitor_stopped':bool(monitor_stopped),
            'message':('Nettoyage des ressources de cette tâche confirmé.' if confirmed else
                       'Nettoyage des ressources non entièrement confirmé ; consulter le bilan.'),
            'cache_policy':'Synchronisations et fadvise ciblés ; aucun drop_caches global, aucun swapoff.'}


def ensure_selected(config):
    if config.get('file_diagnostic'):
        return load_file_diagnostic().validate_selection(sys.modules[__name__], config)
    expected = config['disk']
    user = pwd.getpwuid(config['uid']).pw_name
    disk = current_disk(expected, user)
    iso = Path(config['iso'])
    source_not_on_target(iso, disk)
    if source_identity(iso) != config['iso_identity']:
        fail('Le fichier ISO a changé depuis sa sélection.')
    if 'selected_volume' in config:
        # New direct-volume flow: no arbitrary folder and no trust in a stale
        # GUI inventory. The privileged service repeats this check before writing.
        disk, node, _ = resolve_usb_volume(expected, config['selected_volume'], user, config['mode'])
        no_active_swap(disk)
        return disk, node, user
    selected = [n for n in walk(disk) if n['maj:min'] == config['selected_major']
                and (n.get('uuid') or '') == config['selected_uuid']
                and (mounts(n) or config.get('allow_unmounted'))
                and (not config.get('selected_partuuid') or
                     (n.get('partuuid') or '').lower() == config['selected_partuuid'].lower())]
    if len(selected) != 1:
        fail('Le volume sélectionné a changé ou a été démonté.')
    no_active_swap(disk)
    return disk, selected[0], user


def fat_check_log(path, limit=8192):
    """Keep the complete protected log; export a bounded diagnostic excerpt."""
    try:
        with path.open('rb') as f:
            size = os.fstat(f.fileno()).st_size
            if size > limit:
                f.seek(size - limit)
            return f.read(limit).decode('utf-8', 'replace'), size, size > limit
    except OSError:
        return '', None, False


def run_readonly_fat_check(part, expected, log_path, guard, gid, boundary):
    """Run dosfstools without repair, on an unmounted, exclusively held partition.

    The device is reopened read-only by fsck via the inherited descriptor.
    Revalidate before and after the check. No global cache changes or writes.
    """
    fd = os.open(part['path'], os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISBLK(st.st_mode) or f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}' != part['maj:min']:
            fail('Identité bloc FAT32 non confirmée.')
        seq = expected.get('diskseq')
        if not seq or int.from_bytes(fcntl.ioctl(fd, 0x80081280, b'\0' * 8), sys.byteorder) != int(seq):
            fail('Instance du disque FAT32 non confirmée (BLKGETDISKSEQ).')
        boundary()
        guard.cancel(force_power=True)
        with log_path.open('xb') as log:
            os.fchown(log.fileno(), 0, gid)
            os.fchmod(log.fileno(), 0o640)
            proc = subprocess.Popen(['fsck.fat', '-n', '-v', f'/proc/self/fd/{fd}'],
                                    pass_fds=(fd,), stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    env={**os.environ, 'LC_ALL': 'C'})
            try:
                while proc.poll() is None:
                    stopped = False
                    def pause_check():
                        nonlocal stopped
                        if proc.poll() is None:
                            proc.send_signal(signal.SIGSTOP)
                            stopped = True
                    try:
                        guard.check(pause_check)
                    finally:
                        if stopped and proc.poll() is None:
                            proc.send_signal(signal.SIGCONT)
                    time.sleep(.5)
                guard.cancel(force_power=True)
            except BaseException:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                raise
            finally:
                log.flush()
                os.fsync(log.fileno())
        boundary()
        return proc.returncode
    finally:
        os.close(fd)


def fat_preflight(job, expected, user, selected, report, guard, gid):
    """Fail closed before any RW mount; also check standalone verification."""
    report.metrics.switch('fat_check')
    log_path = job / 'fsck-fat.log'
    started = time.monotonic()
    result = dict(status='running', returncode=None, started_at=time.time(),
                  method='fsck.fat -n -v, partition démontée, accès exclusif en lecture seule',
                  partition=dict(selected), log_name=log_path.name)
    report.emit(1, 80, 'Contrôle structurel FAT32 sans écriture en cours.', force=True,
                fat_check=dict(result))

    def boundary():
        fresh_disk = destructive_boundary(expected, user, selected)
        fresh_part = partition(fresh_disk, selected['path'])
        if volume_identity(fresh_part) != selected or fresh_part.get('fstype') != 'vfat':
            fail('La partition FAT32 a changé ; contrôle refusé.')
        return fresh_part

    def record(status, message):
        excerpt, size, truncated = fat_check_log(log_path)
        result.update(status=status, message=message, finished_at=time.time(),
                      seconds=max(0.0, time.monotonic() - started),
                      output_excerpt=excerpt, output_bytes=size, output_truncated=truncated)
        report.emit(1, 80, message, force=True, fat_check=dict(result))

    try:
        part = boundary()
        code = run_readonly_fat_check(part, expected, log_path, guard, gid, boundary)
        result['returncode'] = code
        boundary()  # after releasing the exclusive descriptor
        guard.cancel(force_power=True)
    except (Cancelled, BatteryStop):
        record('interrupted', 'Contrôle FAT32 interrompu ; aucune reprise en écriture autorisée.')
        raise
    except Exception as exc:
        record('unavailable', 'Contrôle FAT32 impossible : ' + str(exc) + ' ; aucune reprise en écriture autorisée.')
        raise RuntimeError(result['message']) from exc
    if code == 0:
        record('clean', 'Contrôle structurel FAT32 réussi ; aucune anomalie détectée par fsck.fat. Les contenus restent à vérifier.')
        return
    if code == 1:
        record('anomaly', 'Contrôle FAT32 non validé (code 1 : anomalie ou incohérence signalée). Reprise bloquée ; consulter le diagnostic. Aucun formatage ni réparation automatique.')
    else:
        record('unavailable', f'Contrôle FAT32 impossible ou non concluant (code {code}). Reprise bloquée ; aucune réparation automatique.')
    fail(result['message'])


def validate_recipe_context(receipt, config, job_id, disk_identity, port, machine, boot, fingerprint, wall, monotonic_ns):
    """Pure final binding check, also used by the immutable worker snapshot."""
    if (receipt.get('type') not in ('mahal-recipe-create-v1','mahal-recipe-urgent-v1') or receipt.get('schema') != 1 or
            (receipt.get('type') == 'mahal-recipe-urgent-v1' and
             (receipt.get('prior_qualification') is not False or receipt.get('decision_id') is not None or receipt.get('chain_ids') != [])) or
            receipt.get('task_id') != job_id or receipt.get('uid') != config['uid'] or
            config.get('mode') != 'create' or config.get('previous_job') or
            config.get('repair_plan') is not None or config.get('file_diagnostic') or
            receipt.get('disk') != config['disk'] or receipt.get('disk') != disk_identity or
            receipt.get('port') != port or receipt.get('machine') != machine or receipt.get('boot_id') != boot or
            receipt.get('iso') != config['iso'] or receipt.get('iso_identity') != config['iso_identity'] or
            receipt.get('iso_sha256') != config.get('expected_sha256') or receipt.get('iso_sha256') != fingerprint or
            not receipt['issued_at'] <= wall < receipt['expires_at'] or
            not receipt['issued_boot_ns'] <= monotonic_ns < receipt['expires_boot_ns']):
        fail('Autorisation de recette expirée, modifiée ou non liée à cette tâche/source/instance.')


def consume_recipe_marker(job):
    """At most one passage through the destructive boundary for this task."""
    fd = os.open(job / 'recipe-write-started', os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(b'one-shot recipe: write boundary entered\n')
        f.flush()
        os.fsync(f.fileno())
    fsync_dir(job)


def recipe_write_boundary(job, config, disk, fingerprint):
    receipt = config.get('recipe_authorization')
    if receipt is None:
        return
    if not isinstance(receipt, dict):
        fail('Autorisation de recette invalide.')
    urgent = receipt.get('type') == 'mahal-recipe-urgent-v1'
    key = receipt.get('authorization_id') if urgent else receipt.get('decision_id')
    if not isinstance(key,str) or not re.fullmatch(r'[0-9a-f]{32}',key):
        fail('Identifiant de recette invalide.')
    root = user_dir(config['uid'])
    folder = root / ('urgent-recipes' if urgent else 'requalification-recipes')
    if job != root / job.name or not re.fullmatch(r'[0-9a-f]{32}', job.name):
        fail('Dossier de recette non conforme.')
    for directory in (root, folder, job):
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            fail('Dossier de recette non protégé.')
    path = folder / (key + '.json')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or st.st_nlink != 1 or not 0 < st.st_size <= 32768:
            fail('Reçu système de recette non protégé.')
        raw = f.read(32769)
        if len(raw) != st.st_size or json.loads(raw) != receipt:
            fail('Reçu système différent de la configuration de tâche.')
    def check():
        power = power_snapshot()
        if power.get('source') != 'ac' or power.get('source_quality') != 'confirmed':
            fail('Secteur confirmé requis pour commencer une recette.')
        fresh = current_disk(config['disk'], pwd.getpwuid(config['uid']).pw_name)
        validate_recipe_context(receipt, config, job.name, identity(fresh),
                                support_metadata(fresh).get('usb_port'), history_machine(), boot_id(),
                                fingerprint, time.time(), time.clock_gettime_ns(time.CLOCK_BOOTTIME))
        if source_identity(Path(config['iso'])) != config['iso_identity']:
            fail('Source ISO modifiée avant recette.')
    check()
    consume_recipe_marker(job)
    check()


def probe_creation_image(job, config):
    """Read-only probe using the immutable module shipped with this job."""
    import importlib.util
    module_path = job / 'hybrid_iso.py' if config.get('coordinated') else Path(__file__).with_name('hybrid_iso.py')
    spec = importlib.util.spec_from_file_location('mahal_hybrid_iso', module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fd = os.open(config['iso'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns] != config['iso_identity']:
            fail('Source ISO modifiée avant détection.')
        result = module.probe(stream)
        after = os.fstat(stream.fileno())
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
            fail('Source ISO modifiée pendant détection.')
        return result


def perform_raw_creation(job, config, report, guard, fingerprint):
    """Use the existing systemd reservation and an exclusive kernel descriptor."""
    import importlib.util
    metrics = report.metrics
    expected = config['disk']
    disk, selected, user = ensure_selected(config)
    if not config.get('coordinated') or not any(
            r['id'] == job.name and r['uid'] == config['uid'] for r in registry_entries()):
        fail('Réservation système RAW absente.')
    source = os.open(config['iso'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(source)
        if not stat.S_ISREG(st.st_mode) or [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns] != config['iso_identity']:
            fail('Source ISO modifiée.')
        source_not_on_target(Path(config['iso']), disk)
        if st.st_size > expected['size'] or st.st_size % 512:
            fail('Capacité ou alignement RAW incompatible.')
        raw = load_raw_integrity()
        spec = importlib.util.spec_from_file_location('mahal_raw_iso', job / 'raw_iso.py')
        module = importlib.util.module_from_spec(spec)
        # Explicit dependency injection for isolated systemd Python (-I).
        module.__dict__['raw_integrity'] = raw
        spec.loader.exec_module(module)
        metrics.metadata.update(creation_engine='RAW', logical_bytes=st.st_size, planned_bytes=st.st_size,
                                filesystem='image hybride', partition_table='image ISO')
        report.state['raw_creation'] = {'status':'running', 'sha256':fingerprint, 'bytes':st.st_size}
        raw_timing = {}
        metrics.metadata['raw_timing'] = raw_timing
        def observe(kind, elapsed):
            key = metrics.phase + ':' + kind
            row = raw_timing.setdefault(key, {'calls':0,'seconds':0.0})
            row['calls'] += 1
            row['seconds'] += elapsed
        report.state['verification_method'] = 'Relecture bloc O_DIRECT et SHA-256 de l’image entière après fsync ciblé ; cache interne non garanti.'
        metrics.switch('raw_preflight')
        report.emit(1, 40, 'ISO hybride : écriture RAW du disque entier.', force=True)
        require_job_storage(config, job)
        no_active_swap(disk)
        unmount_user_volumes(disk)
        selected_before_write = volume_identity(selected)
        destructive_boundary(expected, user, selected_before_write)
        guard.cancel(force_power=True)
        fd = raw.open_target(sys.modules[__name__], expected, user)
        try:
            def stage(kind, done, total):
                if kind == 'preflight':
                    report.emit(1, 40 + 59*done/max(total,1),
                                'Contrôle SHA-256 de la source RAW : ' + gib(done) + ' / ' + gib(total))
                elif kind == 'copy':
                    metrics.switch('copy')
                    report.state['bars'][0] = 100
                    report.emit(2, 0, 'Écriture RAW du disque entier.', force=True)
                elif kind == 'verify':
                    metrics.switch('verify')
                    report.state['bars'][1] = 100
                    report.state['creation_status'] = 'terminée'
                    report.state['integrity'] = 'vérification incomplète'
                    report.emit(3, 0, 'Relecture SHA-256 RAW du support.', force=True)
            def sync_target(reason, **details):
                final = reason == 'raw_final'
                before = metrics.sync_seconds
                metrics.final_sync_active = final
                if reason == 'raw_exit':
                    report.state['raw_creation']['exit_sync'] = 'pending'
                try:
                    phase = report.state.get('phase', 1)
                    if reason != 'raw_exit':
                        percent = report.state.get('percent', 0)
                        if phase == 2:
                            percent = 100*metrics.counts['written_bytes']/max(st.st_size,1)
                        elif phase == 3:
                            percent = min(99,100*metrics.counts['target_read_bytes']/max(st.st_size,1))
                        report.emit(phase, percent,
                                    ('Synchronisation finale RAW' if final else 'Synchronisation RAW') +
                                    ' en cours — ne retirez pas la clé.', force=True)
                    with metrics.sync('raw_fsync', reason, **details):
                        os.fsync(fd)
                except BaseException:
                    if final:
                        metrics.final_sync_success = False
                    if reason == 'raw_exit':
                        report.state['raw_creation']['exit_sync'] = 'failed'
                    raise
                else:
                    if final:
                        metrics.final_sync_success = True
                    if reason == 'raw_exit':
                        report.state['raw_creation']['exit_sync'] = 'confirmed'
                finally:
                    if final:
                        metrics.final_sync_seconds = max(0.0, metrics.sync_seconds-before)
                    metrics.final_sync_active = False
                return max(0.0, metrics.sync_seconds-before)
            def check():
                guard.check(flush=lambda: sync_target('raw_pause'))
                raw.check_target(sys.modules[__name__], expected, user)
                require_job_storage(config, job)
            def emit(kind, done, total):
                if kind == 'write':
                    metrics.counts['written_bytes'] = done
                elif kind == 'verify':
                    metrics.counts['target_read_bytes'] = done
                phase = 3 if kind == 'verify' else 2
                report.emit(phase, min(99, 100*done/max(total,1)) if kind == 'verify' else 100*done/max(total,1),
                            {'write':'Écriture RAW', 'sync':'Synchronisation RAW terminée', 'verify':'Vérification SHA-256 RAW'}[kind]
                            + ' : ' + gib(done) + ' / ' + gib(total), force=kind=='sync')
            def authorize_recipe():
                require_job_storage(config, job)
                guard.cancel(force_power=True)
                fresh = destructive_boundary(expected, user, selected_before_write)
                raw.check_target(sys.modules[__name__], expected, user)
                recipe_write_boundary(job, config, fresh, fingerprint)
                destructive_boundary(expected, user, selected_before_write)
                guard.cancel(force_power=True)
                report.emit(1, 99, 'RECETTE UNIQUEMENT — autorisation consommée ; historique conservé.', force=True)
            report.emit(1, 40, 'Contrôle de la source avant écriture RAW.', force=True)
            result = module.transfer(source, fd, expected, fingerprint, check, emit,
                                     before_write=authorize_recipe if config.get('recipe_authorization') is not None else None,
                                     stage=stage, sync_target=sync_target, observe=observe)
        finally:
            os.close(fd)
        metrics.counts['verified_bytes'] = result['verified_bytes']
        report.state['raw_creation'].update(result, status='verified')
        report.state['integrity'] = 'verified'
        report.emit(3, 100, 'Image RAW identique à la source ; démarrage à tester.', force=True)
    finally:
        os.close(source)


def perform_raw_verification(job, config, report, guard, fingerprint):
    """Independent image-prefix verification: no mount, write or flush to USB."""
    import importlib.util
    metrics = report.metrics
    expected = config['disk']
    disk, selected, user = ensure_selected(config)
    if not raw_verify_selection(config) or selected is not disk or not config.get('coordinated') or not any(
            r['id'] == job.name and r['uid'] == config['uid'] for r in registry_entries()):
        fail('Sélection ou réservation RAW en lecture seule absente.')
    size = config['iso_identity'][2]
    require_job_storage(config, job)
    raw = load_raw_integrity()
    spec = importlib.util.spec_from_file_location('mahal_raw_iso', job / 'raw_iso.py')
    module = importlib.util.module_from_spec(spec)
    module.__dict__['raw_integrity'] = raw
    spec.loader.exec_module(module)
    metrics.metadata.update(creation_engine='RAW', logical_bytes=size, filesystem='image hybride', partition_table='image ISO')
    report.state['raw_verification'] = dict(status='running', sha256=fingerprint, bytes=size)
    report.state['verification_method'] = ('Lecture du disque entier O_RDONLY | O_EXCL | O_DIRECT, limitée à la taille de l’ISO ; '
                                           'SHA-256 comparé à la source. Aucun montage ni écriture. Cache interne non garanti.')
    report.state['integrity'] = 'vérification incomplète'
    metrics.switch('raw_preflight')
    report.emit(1, 90, 'Contrôles RAW en lecture seule ; support démonté requis.', force=True)
    guard.check(force=True)
    raw.check_target(sys.modules[__name__], expected, user)
    fd = os.open(expected['path'], os.O_RDONLY | os.O_EXCL | os.O_DIRECT | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        def check():
            guard.check()
            raw.check_target(sys.modules[__name__], expected, user)
            require_job_storage(config, job)
            if source_identity(Path(config['iso'])) != config['iso_identity']:
                fail('Source ISO modifiée pendant la vérification.')
        def emit(done, total):
            metrics.counts['target_read_bytes'] = done
            report.emit(3, min(99, 100*done/max(total,1)), 'Lecture RAW : '+gib(done)+' / '+gib(total))
        check()
        report.state['bars'][0] = 100
        # No copy phase: the GUI labels this bar as not applicable.
        metrics.switch('verify')
        report.emit(3, 0, 'Vérification SHA-256 RAW, sans écriture.', force=True)
        try:
            actual = module.readonly_digest(fd, expected, size, check, emit)
        except module.RawReadError as exc:
            report.state['read_alert'] = dict(classification='target_raw_read_error', error_side='target',
                                              message=str(exc), timestamp=time.time())
            report.state['write_inhibited'] = True
            raise
        check()
        report.state['raw_verification']['target_sha256'] = actual
        if actual != fingerprint:
            report.state['raw_verification']['status'] = 'mismatch'
            report.state['integrity'] = 'échec — empreinte RAW différente de l’ISO'
            fail('Empreinte SHA-256 RAW différente de l’ISO ; aucune écriture effectuée.')
        metrics.counts['verified_bytes'] = size
        report.state['raw_verification']['status'] = 'verified'
        report.state['integrity'] = 'verified'
        report.emit(3, 100, 'Image RAW identique à l’ISO ; démarrage non testé.', force=True)
    finally:
        os.close(fd)


def perform(job, config, report, guard):
    require_job_storage(config,job)
    if config.get('file_diagnostic'):
        return load_file_diagnostic().perform(sys.modules[__name__], job, config, report, guard)
    mode = config['mode']
    repair_plan = config.get('repair_plan')
    if repair_plan is not None and (mode != 'resume' or config.get('prior_read_alert')):
        fail('Configuration de réparation non autorisée.')
    metrics = report.metrics
    disk, selected, user = ensure_selected(config)
    if mode == 'create':
        creation_partition_args(disk)  # capacity limit before any USB mutation
    metrics.metadata['support'] = support_metadata(disk)
    speed = metrics.metadata['support'].get('negotiated_mbps')
    if speed is None:
        metrics.metadata['warnings'] = ['Vitesse USB négociée non disponible.']
    elif speed <= 480:
        metrics.metadata['warnings'] = ['Liaison USB 2.0 ou inférieure : vérifier le port, le câble et le support ; ne prouve pas la capacité maximale du port.']
    expected = config['disk']
    dev = disk['path']
    iso = Path(config['iso'])
    src, dst = job / 'iso', job / 'usb'
    src.mkdir(mode=0o700)
    dst.mkdir(mode=0o700)
    cp = load_checkpoint(job) or initial_checkpoint(config)
    guard.check(force=True)
    iso_size = config['iso_identity'][2]
    hashed = 0
    started = time.monotonic()
    metrics.switch('iso_hash')
    report.emit(1, 0, 'Empreinte SHA-256 de l’image ISO (avant toute écriture USB).', force=True)

    def hashing(n):
        nonlocal hashed
        hashed += n
        report.emit(1, min(9, 9 * hashed / max(iso_size, 1)),
                    f'Empreinte ISO : {gib(hashed)} / {gib(iso_size)} ; '
                    f'{hashed/max(time.monotonic()-started,.001)/2**20:.1f} Mio/s.')

    fingerprint = digest_file(iso, iso_size, guard, hashing).hex()
    if source_identity(iso) != config['iso_identity']:
        fail('L’image ISO a changé pendant le calcul de son empreinte.')
    if config.get('expected_sha256') and fingerprint != config['expected_sha256']:
        fail('L’empreinte SHA-256 de l’ISO diffère de celle de la tâche interrompue. Aucune écriture USB.')
    cp['iso_sha256'] = fingerprint
    metrics.metadata['iso_sha256'] = fingerprint
    checkpoint_save(job, cp, config['gid'])
    if raw_verify_selection(config):
        probe = probe_creation_image(job, config)
        metrics.metadata['hybrid_iso_probe'] = probe
        if not probe['raw_candidate']:
            fail('La vérification RAW exige une ISO hybride reconnue ; aucune écriture.')
        return perform_raw_verification(job, config, report, guard, fingerprint)
    if mode == 'create' and (job / 'hybrid_iso.py').is_file():
        probe = probe_creation_image(job, config)
        metrics.metadata['hybrid_iso_probe'] = probe
        if probe['raw_candidate']:
            return perform_raw_creation(job, config, report, guard, fingerprint)
    metrics.switch('inventory')
    report.emit(1, 9, 'Empreinte ISO enregistrée ; montage en lecture seule.', force=True)
    if config.get('coordinated'):
        fd = os.open(BASE/'loop.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as loop_lock:
            fcntl.flock(loop_lock,fcntl.LOCK_EX)
            resources = record_loop_before(job, config['iso_identity'])
            cmd('mount', '-o', 'loop,ro,nosuid,nodev,noexec', iso, src)
            record_loop_after(job, resources)
    else:
        resources = record_loop_before(job, config['iso_identity'])
        cmd('mount', '-o', 'loop,ro,nosuid,nodev,noexec', iso, src)
        record_loop_after(job, resources)
    report.emit(1, 10, 'Inventaire et contrôle FAT32 / UEFI.', force=True)
    dirs, files = inventory(src, guard, lambda n, d: report.emit(
        1, 10, f'Inventaire : {n} fichiers, {d} dossiers recensés.'))
    total = sum(size for _, size in files)
    metrics.metadata.update(logical_bytes=total, file_count=len(files), directory_count=len(dirs))
    memory = meminfo()
    report.emit(1, 20, f'{len(files)} fichiers ; {gib(total)} de données ; SWAP total {gib(memory.get("SwapTotal", 0))}.',
                force=True, total=total, files=len(files))
    capacity_preflight(disk, dirs, files, iso_size, report)
    label = volume_label(src, files, iso)
    boot = next(src / rel for rel, _ in files if rel.as_posix().casefold() == 'sources/boot.wim')
    metrics.switch('winpe')
    report.emit(1, 25, 'Contrôle WinPE (boot.wim).', force=True)
    run_wim_verify(boot, job, guard)
    guard.check(force=True)
    disk, selected, user = ensure_selected(config)
    if mode != 'create':
        p = partition(disk, selected['path'])
        if p.get('fstype') != 'vfat':
            fail('Reprise / vérification : la partition existante doit être FAT32.')
        if (p.get('label') or '').upper() != label.upper():
            fail(f'Étiquette USB différente : attendu {label}, trouvé {p.get("label")}. Aucun changement.')
    metrics.switch('unmount_initial')
    report.emit(1, 40, 'Démontage des volumes USB.', force=True)
    selected_before_unmount = volume_identity(selected)
    require_job_storage(config,job)
    no_active_swap(disk)
    unmount_user_volumes(disk)
    disk = destructive_boundary(expected, user, selected_before_unmount)
    guard.cancel()
    if mode == 'create':
        metrics.switch('partition')
        report.emit(1, 50, 'Création MBR / FAT32 LBA (effacement confirmé).', force=True)
        source_not_on_target(iso, disk)
        require_job_storage(config,job)
        guard.cancel(force_power=True)  # last safe battery stop before the MBR/FAT32 transaction
        disk = destructive_boundary(expected, user, selected_before_unmount)
        if config.get('recipe_authorization') is not None:
            recipe_write_boundary(job, config, disk, fingerprint)
            disk = destructive_boundary(expected, user, selected_before_unmount)
            report.emit(1, 50, 'RECETTE UNIQUEMENT — autorisation consommée ; historique conservé.', force=True)
        cmd(*creation_partition_args(disk))
        current_disk(expected, user)
        cmd('partprobe', dev)
        cmd('udevadm', 'settle')
        for _ in range(40):
            disk = current_disk(expected, user)
            try:
                p = partition(disk, require_mbr=True)
                if Path(p['path']).exists():
                    break
            except RuntimeError:
                pass
            time.sleep(.25)
        else:
            fail('Nouvelle partition MBR FAT32 LBA non détectée ; aucun formatage.')
        no_active_swap(disk)
        prepared_partition = volume_identity(partition(disk, require_mbr=True))
        unmount_user_volumes(disk)
        disk = destructive_boundary(expected, user, prepared_partition)
        part = partition(disk, require_mbr=True)['path']
        # Battery stop is deferred until the minimal MBR/FAT32 preparation and
        # checkpoint are complete. Manual cancellation and SIGTERM still apply.
        guard.cancel(check_power=False)
        metrics.switch('format')
        report.emit(1, 75, 'Formatage FAT32.', force=True)
        require_job_storage(config,job)
        guard.cancel(check_power=False)
        disk = destructive_boundary(expected, user, prepared_partition)
        partition(disk, part, require_mbr=True)
        cmd('mkfs.fat', '-F', '32', '-n', label, part)
        cmd('udevadm', 'settle')
        disk = current_disk(expected, user)
        no_active_swap(disk)
        formatted_partition = volume_identity(partition(disk, part, require_mbr=True))
        unmount_user_volumes(disk)
        disk = destructive_boundary(expected, user, formatted_partition)
        p = partition(disk, part, require_mbr=True)
    else:
        p = partition(disk, selected['path'])
        part = p['path']
    metrics.switch('mount')
    if p.get('fstype') != 'vfat':
        fail('Système de fichiers FAT non détecté.')
    # FAT32 is required, not just FAT16: boot sector BPB RootEntCnt=0 and FATSz16=0.
    with open(part, 'rb', buffering=0) as f:
        bpb = f.read(512)
    if len(bpb) != 512 or bpb[17:19] != b'\x00\x00' or bpb[22:24] != b'\x00\x00' or bpb[510:512] != b'\x55\xaa':
        fail('Le secteur de démarrage ne correspond pas à FAT32.')
    part_uuid = p.get('uuid')
    part_device = os.stat(part).st_rdev
    seq = Path('/sys/class/block') / disk['kname'] / 'diskseq'
    def device_check():
        if expected.get('diskseq') is not None:
            if not seq.exists() or seq.read_text().strip() != expected['diskseq']:
                fail('La clé USB a changé ou a été déconnectée.')
    if not part_uuid or not p.get('partuuid'):
        fail('UUID FAT ou PARTUUID introuvable.')
    if (p.get('label') or '').upper() != label.upper():
        fail('Étiquette inattendue après préparation de la clé.')
    metrics.metadata['filesystem'] = 'FAT32'
    metrics.metadata['partition_table'] = disk['pttype']
    metrics.metadata['partition_type'] = p['parttype']
    metrics.metadata['windows_visibility'] = ('à qualifier sous Windows' if disk['pttype'] == 'dos'
                                               else 'GPT/EFI historique : peut être masquée sous Windows')
    def preparation_flush_check():
        fresh = current_disk(expected, user)
        fresh_part = partition(fresh, part, require_mbr=True)
        if (fresh_part.get('uuid') != part_uuid or fresh_part.get('partuuid') != p.get('partuuid') or
                any(mounts(n) for n in walk(fresh)) or os.stat(part).st_rdev != part_device):
            fail('Partition modifiée ou remontée avant synchronisation de la préparation.')
    if mode == 'create':
        # Complete minimal preparation durably before accepting a deferred
        # battery stop. Never flush a device identified only by its path.
        fresh_disk = current_disk(expected, user)
        fresh_part = partition(fresh_disk, part, require_mbr=True)
        if fresh_part.get('uuid') != part_uuid or fresh_part.get('partuuid') != p.get('partuuid') or any(mounts(n) for n in walk(fresh_disk)):
            fail('Partition modifiée ou remontée avant synchronisation de la préparation.')
        with metrics.sync('block_flush', 'preparation_partition', validate=preparation_flush_check):
            cmd('blockdev', '--flushbufs', part)
        fresh_disk = current_disk(expected, user)
        if any(mounts(n) for n in walk(fresh_disk)) or partition(fresh_disk, part, require_mbr=True).get('partuuid') != p.get('partuuid'):
            fail('Partition modifiée ou remontée avant synchronisation de la table MBR.')
        with metrics.sync('block_flush', 'preparation_disk', validate=preparation_flush_check):
            cmd('blockdev', '--flushbufs', fresh_disk['path'])
        device_check()
    cp['target'] = {'uuid': part_uuid, 'partuuid': p['partuuid'],
                    'label': label, 'path': part}
    checkpoint_save(job, cp, config['gid'])

    mount_mode = 'rw' if mode == 'create' else 'ro'

    def mount_check():
        device_check()
        if not os.path.ismount(dst) or dst.stat().st_dev != part_device:
            fail('La destination USB n’est plus montée sur le périphérique attendu.')
        if not Path(part).exists() or os.stat(part).st_rdev != part_device:
            fail('La destination USB a été déconnectée.')
        if bool(os.statvfs(dst).f_flag & os.ST_RDONLY) != (mount_mode == 'ro'):
            fail('Mode de montage USB inattendu ; traitement interrompu.')

    selected_partition = volume_identity(p)

    def checked_boundary():
        fresh_disk = destructive_boundary(expected, user, selected_partition)
        fresh = partition(fresh_disk, part)
        if volume_identity(fresh) != selected_partition or os.stat(part).st_rdev != part_device:
            fail('Identité de partition USB modifiée ; remontage refusé.')
        return fresh

    def pause_flush():
        reason = ('battery_stop' if report.state.get('battery_stop') else 'user_cancel') if metrics.phase=='cleanup' else 'pause_mount'
        with metrics.sync('syncfs', reason, validate=mount_check):
            cmd('sync', '-f', dst)

    def reopen_usb(new_mode):
        nonlocal mount_mode
        guard.cancel(force_power=True)
        mount_check()
        guard.pause_flush = None
        guard.mount_check = None
        cmd('umount', '--', dst)
        checked_boundary()
        with metrics.sync('block_flush', 'remount_'+new_mode, validate=checked_boundary):
            cmd('blockdev', '--flushbufs', part)
        checked_boundary()
        guard.cancel(force_power=True)
        if source_identity(iso) != config['iso_identity']:
            fail('L’image ISO a changé ; remontage refusé.')
        if new_mode=='rw':
            require_job_storage(config,job)
            checked_boundary()
            guard.cancel(force_power=True)
        mount_mode = new_mode
        cmd('mount', '-o', new_mode + ',nosuid,nodev,noexec,umask=077', part, dst)
        mount_check()
        guard.mount_check = mount_check
        guard.pause_flush = pause_flush if new_mode == 'rw' else None

    def recheck_hash():
        if mount_mode != 'ro':
            fail('Confirmation SHA-256 refusée : montage non RO.')
        reopen_usb('ro')

    def prepare_resume_write():
        if mount_mode != 'ro' or report.state.get('write_inhibited'):
            fail('Reprise en écriture refusée : contrôles non validés.')
        reopen_usb('rw')

    if mode != 'create':
        fat_preflight(job, expected, user, volume_identity(p), report, guard, config['gid'])
        metrics.switch('mount')
    guard.cancel(force_power=True)
    if mode != 'create':
        checked_boundary()
        with metrics.sync('block_flush', 'initial_readonly', validate=checked_boundary):
            cmd('blockdev', '--flushbufs', part)
        checked_boundary()
        guard.cancel(force_power=True)
    cmd('mount', '-o', mount_mode + ',nosuid,nodev,noexec,umask=077', part, dst)
    mount_check()
    guard.mount_check = mount_check
    guard.pause_flush = pause_flush if mount_mode == 'rw' else None
    if mode == 'create':
        free = shutil.disk_usage(dst).free
        metrics.metadata['capacity_free_after_format_bytes'] = free
        if free < total:
            raise CapacityInsufficient('Capacité FAT32 insuffisante après formatage.',
                                       'after_format', free, total)
    layout = 'MBR / FAT32 LBA' if disk['pttype'] == 'dos' else 'GPT / EFI FAT32 historique'
    report.emit(1, 100, f'Partition {layout} prête ({label}).', force=True)
    if mode != 'verify':
        if repair_plan is not None:
            stage_repair(src, dst, dirs, files, guard, report, FlushBatch(dst, mount_check, metrics),
                         repair_plan, prepare_write=prepare_resume_write, recheck=recheck_hash)
        else:
            stage_copy(src, dst, dirs, files, guard, report, FlushBatch(dst, mount_check, metrics, adaptive_guard=guard),
                       mode == 'resume', prepare_write=prepare_resume_write if mode == 'resume' else None,
                       recheck=recheck_hash)
        cp['copy_complete'] = True
        checkpoint_save(job, cp, config['gid'])
        reopen_usb('ro')
    else:
        metrics.metadata.update(planned_files=0, planned_bytes=0)
        report.emit(2, 100, 'Mode vérification : aucune copie.', force=True)
    report.emit(3, 0, 'Vérification SHA-256 après purge des buffers bloc et montage en lecture seule.',
                force=True, verification_method='Démontage normal, blockdev --flushbufs, montage ro, SHA-256 par fichier ; lecture tamponnée, fadvise best-effort ; cache interne du support non garanti.',
                iso_sha256=fingerprint)
    stage_verify(src, dst, dirs, files, guard, report, recheck=recheck_hash)
    if source_identity(iso) != config['iso_identity']:
        fail('L’ISO a changé pendant le traitement.')
    report.state['integrity'] = 'verified'
    guard.cancel()
    mount_check()
    guard.mount_check = None
    cmd('umount', '--', dst)
    cmd('umount', '--', src)
    if repair_plan is not None:
        report.state['repair'].update(status='verified', final_verified=True, finished_at=time.time())
    report.emit(3, 99, 'Vérification terminée ; volumes démontés. Retrait non encore confirmé.',
                force=True, unmounted=True, integrity='verified', boot_validation='UEFI à tester')


def report_watcher(job, config):
    """Independent unprivileged exporter; the protected engine log remains authoritative."""
    script = Path('/opt/mahal/reports.py')
    if not script.is_file():
        return None
    uid, gid = int(config['uid']), int(config['gid'])
    if uid <= 0 or gid < 0:
        return None
    try:
        return subprocess.Popen(['/usr/bin/setpriv', '--reuid=' + str(uid), '--regid=' + str(gid),
            '--init-groups', '--no-new-privs', '--inh-caps=-all', '--ambient-caps=-all',
            '--bounding-set=-all', '--reset-env', '/usr/bin/python3', '-I', '-B',
            str(script), '--watch-job', str(job)], stdin=subprocess.DEVNULL)
    except OSError as exc:
        print('Export des rapports non démarré ; journal système conservé : ' + str(exc), flush=True)
        return None


def finish_report_watcher(proc):
    if proc is not None:
        try:
            if proc.wait(timeout=8):
                print('Export incomplet ; rattrapage au prochain lancement.', flush=True)
        except subprocess.TimeoutExpired:
            proc.terminate()
            print('Export non terminé ; rattrapage au prochain lancement.', flush=True)


# UDisks2 PowerOff is distinct from a successful file verification. It can
# deactivate all LUNs of a USB device, so refuse shared or ambiguous devices.
UDISKS = 'org.freedesktop.UDisks2'
BLOCK_IF = UDISKS + '.Block'
DRIVE_IF = UDISKS + '.Drive'
SAFE_REMOVE = 'Vous pouvez retirer la clé USB en toute sécurité.'
UNSAFE_REMOVE = 'Ne retirez pas la clé USB — éjection non confirmée.'


def usb_single_storage(disk, sys_block=Path('/sys/class/block')):
    physical = (sys_block / disk['kname']).resolve(strict=True)
    usb = None
    for parent in physical.parents:
        try:
            if 'DEVTYPE=usb_device' in (parent / 'uevent').read_text().splitlines():
                usb = parent
                break
        except FileNotFoundError:
            continue
    if usb is None:
        fail('Périphérique USB physique non identifié.')
    interfaces = [p for p in usb.iterdir() if (p / 'bInterfaceClass').is_file()]
    if len(interfaces) != 1 or (interfaces[0] / 'bInterfaceClass').read_text().strip().lower() != '08':
        fail('Périphérique USB composite, hub ou interfaces ambiguës : éjection refusée.')
    disks_here = []
    for node in sys_block.iterdir():
        real = node.resolve(strict=True)
        if usb in real.parents and not (real / 'partition').exists():
            disks_here.append(real)
    if disks_here != [physical]:
        fail('Plusieurs unités bloc sur ce périphérique USB, ou identité ambiguë.')
    return usb


def udisks_target(objects, number):
    blocks = [(path, data[BLOCK_IF]) for path, data in objects.items() if BLOCK_IF in data]
    selected = [(path, b) for path, b in blocks if b.get('DeviceNumber') == number]
    if len(selected) != 1:
        fail('Périphérique bloc UDisks2 absent ou ambigu.')
    path, block = selected[0]
    drive_path = block.get('Drive')
    drive = objects.get(drive_path, {}).get(DRIVE_IF, {})
    if not drive.get('CanPowerOff') or drive.get('ConnectionBus') != 'usb':
        fail('UDisks2 ne confirme pas la prise en charge du retrait de ce disque USB.')
    if any(b.get('HintSystem', True) for _, b in blocks if b.get('Drive') == drive_path):
        fail('UDisks2 signale un volume système ou une classification inconnue.')
    # More than one whole block device on the drive is not an ordinary USB stick.
    whole = [p for p, b in blocks if b.get('Drive') == drive_path and
             UDISKS + '.Partition' not in objects[p]]
    if whole != [path]:
        fail('Plusieurs périphériques bloc associés au même lecteur.')
    sibling = drive.get('SiblingId')
    if sibling and any(p != drive_path and d.get(DRIVE_IF, {}).get('SiblingId') == sibling
                       for p, d in objects.items()):
        fail('Lecteur partagé avec un autre lecteur UDisks2.')
    return drive_path


def udisks_connection():
    from gi.repository import Gio, GLib
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    def objects():
        return bus.call_sync(UDISKS, '/org/freedesktop/UDisks2',
            'org.freedesktop.DBus.ObjectManager', 'GetManagedObjects', None,
            GLib.VariantType.new('(a{oa{sa{sv}}})'), Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]
    def action(path, interface, method):
        # pkexec has already authorised the operation. Do not trigger a second prompt.
        bus.call_sync(UDISKS, path, interface, method,
            GLib.Variant('(a{sv})', ({'auth.no_user_interaction': GLib.Variant('b', True)},)),
            GLib.VariantType.new('()'), Gio.DBusCallFlags.NONE, 120000, None)
    return objects, lambda path: action(path, DRIVE_IF, 'PowerOff'), \
        lambda path: action(path, UDISKS + '.Filesystem', 'Unmount')


def no_active_swap(disk, *, text=None, stat_fn=None):
    numbers = {n['maj:min'] for n in walk(disk)}
    text = Path('/proc/swaps').read_text(errors='surrogateescape') if text is None else text
    stat_fn = os.stat if stat_fn is None else stat_fn
    lines = text.splitlines()
    if not lines or not lines[0].split() or lines[0].split()[0] != 'Filename':
        fail('Inventaire SWAP indisponible ou illisible ; opération refusée.')
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != 5:
            fail('Inventaire SWAP incomplet ; opération refusée.')
        # /proc/swaps escapes whitespace in file names.
        filename = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), fields[0])
        try:
            st = stat_fn(filename)
        except OSError as exc:
            fail('Identité du SWAP actif non vérifiable ; opération refusée : ' + str(exc))
        dev = st.st_rdev if stat.S_ISBLK(st.st_mode) else st.st_dev
        if f'{os.major(dev)}:{os.minor(dev)}' in numbers:
            fail('SWAP actif sur le support USB.')


def require_unmounted_target(disk, text=None):
    """Independent check of visible kernel mountpoints, including bind mounts.

    This is a conservative boundary check, not an exclusive kernel claim.
    Other mount namespaces and external hotplug races remain outside the proof.
    """
    if any(mounts(n) for n in walk(disk)):
        fail('Un volume USB est encore monté ou a été remonté.')
    numbers = {n['maj:min'] for n in walk(disk)}
    text = Path('/proc/self/mountinfo').read_text(errors='surrogateescape') if text is None else text
    if not text.strip():
        fail('Table des montages indisponible ; opération refusée.')
    for line in text.splitlines():
        fields = line.split(' ')
        if len(fields) < 10 or '-' not in fields or not re.fullmatch(r'\d+:\d+', fields[2]):
            fail('Table des montages illisible ; opération refusée.')
        if fields[2] in numbers:
            fail('Montage bloc résiduel ou bind mount détecté ; opération refusée.')


def destructive_boundary(expected, user, selected=None):
    """Reidentify immediately before a destructive command; never guess a path."""
    disk = current_disk(expected, user)
    no_active_swap(disk)
    require_unmounted_target(disk)
    if selected is not None:
        if sum(volume_identity(n) == selected for n in walk(disk)) != 1:
            fail('Le volume sélectionné a changé avant écriture ; opération refusée.')
    return disk


def eject_disk(expected, user, *, allow_unmount=False, progress=None):
    """Only a positive PowerOff reply AND disappearance of this instance count."""
    progress = progress or (lambda message: None)
    if not expected.get('diskseq'):
        fail('Identifiant d’instance du noyau indisponible : retrait non confirmé.')
    disk = current_disk(expected, user)
    usb = usb_single_storage(disk)
    no_active_swap(disk)
    major, minor = map(int, expected['major_minor'].split(':'))
    number = os.makedev(major, minor)
    objects, power_off, unmount = udisks_connection()
    drive = udisks_target(objects(), number)
    progress('Identité, topologie, lecteur UDisks2 et SWAP contrôlés.')
    if any(mounts(n) for n in walk(disk)):
        if not allow_unmount:
            fail('Montage résiduel ou remontage automatique détecté.')
        # Normal unmount only, limited to verified session mounts. No force/lazy.
        # Revalidate identity and the selected mount before each unmount.
        for node in [n for n in walk(disk) if mounts(n)]:
            disk = current_disk(expected, user)
            current = [n for n in walk(disk) if n['maj:min'] == node['maj:min'] and
                       n.get('uuid') == node.get('uuid') and n.get('partuuid') == node.get('partuuid') and
                       mounts(n) == mounts(node)]
            if len(current) != 1:
                fail('Montage modifié pendant le retrait sécurisé.')
            obj = objects()
            if udisks_target(obj, number) != drive:
                fail('Le lecteur UDisks2 a changé.')
            device_number = os.makedev(*map(int, node['maj:min'].split(':')))
            candidates = [p for p, d in obj.items() if UDISKS + '.Filesystem' in d and
                          d.get(BLOCK_IF, {}).get('DeviceNumber') == device_number and
                          d.get(BLOCK_IF, {}).get('Drive') == drive]
            if len(candidates) != 1:
                fail('Montage UDisks2 absent ou ambigu.')
            current_disk(expected, user)
            unmount(candidates[0])
    disk = current_disk(expected, user)
    if any(mounts(n) for n in walk(disk)):
        fail('Des volumes USB sont encore montés ou ont été remontés.')
    if usb_single_storage(disk) != usb:
        fail('Topologie USB modifiée.')
    no_active_swap(disk)
    if udisks_target(objects(), number) != drive:
        fail('Le lecteur UDisks2 a changé.')
    # Revalidate immediately before using the stable D-Bus drive object.
    disk = current_disk(expected, user)
    if any(mounts(n) for n in walk(disk)):
        fail('Remontage automatique détecté avant éjection.')
    progress('Démontage contrôlé ; UDisks2 : synchronisation et mise hors service.')
    power_off(drive)  # checks use and flushes caches; never infer success from disappearance alone
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not usb.exists() and not Path(expected['sysfs']).exists():
            return {'status': 'confirmed', 'message': SAFE_REMOVE,
                    'method': 'UDisks2.Drive.PowerOff + disparition du périphérique USB et bloc',
                    'confirmed_at': time.time(), 'boot_id': boot_id(), 'usb_path': str(usb), 'disk': expected}
        time.sleep(.2)
    fail('UDisks2 a répondu mais la disparition du support n’est pas confirmée.')


def privileged_eject(payload):
    uid = auth_uid()
    if not installed_location():
        fail('Retrait réservé au paquet Debian installé.')
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    protected_dir(BASE)
    fd = os.open(BASE / 'launch.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        st = os.fstat(lock.fileno())
        if st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022:
            fail('Verrou système non sûr.')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('Une opération ou une mise à jour Mahal est déjà en cours.')
        ensure_idle()
        expected = json.loads(payload)
        def announce(message):
            print(json.dumps({'event': 'progress', 'message': message}, ensure_ascii=False), flush=True)
        result = eject_disk(expected, pwd.getpwuid(uid).pw_name,
                            allow_unmount=True, progress=announce)
        print(json.dumps({'event': 'result', 'removal': result}, ensure_ascii=False), flush=True)


def removal_is_current(removal):
    disk = removal.get('disk', {})
    try:
        if removal.get('boot_id') != boot_id() or not all(disk.get(k) for k in ('sysfs', 'path')) or not removal.get('usb_path'):
            return False
        if any(Path(path).exists() for path in (disk['sysfs'], disk['path'], removal['usb_path'])):
            return False
        # A reinserted drive may acquire another block name and another port.
        for connected in disks():
            if connected.get('type') != 'disk' or connected.get('tran') != 'usb':
                continue
            if disk.get('serial') and connected.get('serial') == disk['serial']:
                return False
            if (not disk.get('serial') or not connected.get('serial')) and connected.get('model') == disk.get('model') and connected.get('size') == disk.get('size'):
                return False
        return True
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return False


def removal_label(state, status, busy):
    removal = state.get('removal') or {}
    if busy:
        return ('Synchronisation et éjection en cours — ne retirez pas la clé USB.'
                if removal.get('status') in ('running', 'confirmed') else 'Opération en cours — ne retirez pas la clé USB.')
    if removal.get('status') == 'confirmed':
        if not removal_is_current(removal):
            return 'Éjection précédente confirmée ; connexion actuelle non validée. Nouvelle éjection nécessaire si la clé a été rebranchée.'
        when = time.strftime('%d/%m/%Y %H:%M:%S', time.localtime(removal['confirmed_at']))
        disk = removal['disk']
        target = (disk.get('model') or 'USB') + ' — ' + disk['path']
        if disk.get('serial'):
            target += ' — série ' + str(disk['serial'])[-8:]
        return SAFE_REMOVE + ' (' + target + ' ; ' + when + ' ; ne vaut pas pour une nouvelle connexion.)'
    return UNSAFE_REMOVE + (' ' + str(removal['message']) if removal.get('message') else '')


def service_worker(job):
    if os.geteuid() != 0:
        fail('Service système root requis.')
    config = read_json(job / 'config.json')
    report = Reporter(job, config)
    report.begin_session(config)
    guard = Guard(job, report)
    guard.coordinated = bool(config.get('coordinated'))
    guard.power_monitor = BatteryMonitor(on_event=report.power_event)
    global stop_requested

    def terminate(*_):
        global stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, terminate)
    status, message = 'error', 'Traitement interrompu.'
    exporter = report_watcher(job, config)
    capacity_failure = None
    user_cancelled = False
    battery_stop = None
    try:
        report.start_monitor(config)
        perform(job, config, report, guard)
        status = 'success'
        message = ('Diagnostic ciblé terminé : deux lectures conformes du seul fichier. Intégrité globale non évaluée ; alertes antérieures conservées.'
                   if config.get('file_diagnostic') else 'Fichiers identiques à l’ISO ; clé démontée. Démarrage UEFI à tester sur la cible.')
    except Cancelled as exc:
        # Only a cooperative, acknowledged UI cancellation permits automatic
        # removal. A SIGTERM is an external interruption even if a marker exists.
        user_cancelled = (job / 'cancel').exists() and not stop_requested
        status = 'cancelled' if user_cancelled else 'interrupted'
        message = str(exc) if user_cancelled else 'Service arrêté par un signal ; reprise possible si le point de contrôle existe.'
    except BatteryStop as exc:
        battery_stop = dict(exc.reading, clean=None, sync_status='pending')
        report.state['battery_stop'] = battery_stop
        status, message = 'interrupted', str(exc)
    except CapacityInsufficient as exc:
        capacity_failure = exc.detail
        report.state['capacity_failure'] = capacity_failure
        status, message = 'error', str(exc)
    except Exception as exc:
        status, message = 'error', record_usb_failure(report, config, exc)
    finally:
        report.state.update(guard.power_monitor.audit())
        if report.metrics:
            if user_cancelled or battery_stop is not None:
                report.metrics.mark_pause()  # a paused writer is now finalizing
            report.metrics.switch('cleanup')
        sync_error = None
        if user_cancelled or battery_stop is not None:
            # perform() has unwound; file descriptors and WinPE child are closed.
            # The callback exists only while a validated RW target mount may be
            # present. Do not sync a guessed device, a stale path or the host FS.
            cancellation = {'clean': None, 'sync_status': 'pending',
                            'sync_seconds': None, 'sync_message': 'En cours.'}
            if battery_stop is not None:
                cancellation = battery_stop
                cancellation.update(sync_seconds=None, sync_message='En cours.')
            else:
                report.state['cancellation'] = cancellation
            phase, percent = report.state.get('phase', 1), report.state.get('percent', 0)
            reason = ('BATTERIE CRITIQUE — ' + power_text(battery_stop) if battery_stop is not None else 'Annulation demandée')
            report.emit(phase, percent, reason + ' : synchronisation et démontage en cours — ne retirez pas la clé USB.',
                        force=True, removal={'status': 'running'})
            if guard.pause_flush is not None:
                started = time.monotonic()
                try:
                    guard.pause_flush()  # mount_check + sync -f on this target only
                    cancellation.update(sync_status='confirmed', sync_message='Synchronisation ciblée réussie.')
                except Exception as exc:
                    sync_error = str(exc) or type(exc).__name__
                    cancellation.update(sync_status='failed', sync_message='Échec : ' + sync_error)
                finally:
                    cancellation['sync_seconds'] = max(0.0, time.monotonic() - started)
            elif report.state.get('raw_creation', {}).get('exit_sync') == 'confirmed':
                cancellation.update(sync_status='confirmed', sync_message='Synchronisation finale RAW sur le descripteur exclusif réussie ; retrait automatique non autorisé.')
            else:
                cancellation.update(sync_status='not_needed', sync_message='Pas de montage en écriture de Mahal à synchroniser explicitement ; démontage normal requis.' + (' UDisks2 requis avant retrait.' if user_cancelled else ''))
            report.emit(phase, percent, cancellation['sync_message'], force=True, removal={'status': 'running'})
        errors = unmount_owned(job)
        report.state['cleanup_unmount_ok'] = not errors
        if errors:
            status = 'error'
            message += ' Démontage incomplet : ' + '; '.join(errors)
        if sync_error is not None:
            status = 'error'
            message += ' Synchronisation de l’arrêt échouée : ' + sync_error
        if user_cancelled:
            cancellation['clean'] = not errors and sync_error is None and not stop_requested
            if stop_requested and status == 'cancelled':
                status = 'interrupted'
                message += ' Finalisation interrompue par un signal externe.'
            if cancellation['clean']:
                message = ('Vérification annulée ; aucune écriture RAW effectuée.' if raw_verify_selection(config) else
                           'Annulation propre terminée ; éventuels fichiers partiels et point de reprise conservés. Création non validée.')
        if battery_stop is not None:
            battery_stop['clean'] = not errors and sync_error is None and not stop_requested
            battery_stop['finished_at'] = time.time()
            if battery_stop['clean']:
                message = 'Arrêt préventif batterie terminé ; clé démontée, données et checkpoint éventuel conservés. Branche le secteur puis reprends depuis cet onglet si un point de reprise est disponible.'
            else:
                message += ' Arrêt batterie non confirmé comme propre ; vérifier le journal avant reprise.'
        removal = {'status': 'not_confirmed', 'message': 'Finalisation non validée pour le retrait automatique ; utilisez le bouton d’éjection après contrôle.'}
        if battery_stop is not None:
            removal['message'] = 'Arrêt batterie : pas de mise hors service automatique. Laisse la clé branchée pour la reprise ou utilise l’éjection sécurisée après contrôle.'
        # Success (including a late cancel marker after all checks), explicit
        # capacity refusal, or clean voluntary cancellation. Generic failures,
        # sync failures and external interruptions must not route to PowerOff.
        clean_cancel = (user_cancelled and status == 'cancelled' and not report.state.get('raw_creation')
                        and not raw_verify_selection(config))
        capacity_eject = capacity_failure is not None and not (job / 'cancel').exists()
        if config.get('file_diagnostic') and battery_stop is None:
            removal['message'] = 'Diagnostic ciblé : aucune éjection automatique. Utilise le bouton d’éjection sécurisée avant retrait.'
        if (not config.get('file_diagnostic') and (status == 'success' or capacity_eject or clean_cancel)
                and not errors and sync_error is None and not stop_requested):
            if report.metrics:
                report.metrics.switch('eject')
            def announce(text):
                phase, percent = (report.state.get('phase', 1), report.state.get('percent', 0)) if capacity_failure or clean_cancel else (3, 100 if any(report.state.get(k, {}).get('status') == 'verified' for k in ('raw_creation','raw_verification')) else 99)
                report.emit(phase, percent, text, force=True, removal={'status': 'running'})
            try:
                if clean_cancel:
                    announce(message + ' Retrait sécurisé automatique — ne retirez pas la clé USB.')
                elif capacity_failure:
                    announce(message + ' Retrait sécurisé automatique du support refusé — ne retirez pas la clé USB.')
                else:
                    announce('Retrait sécurisé en cours — ne retirez pas la clé USB.')
                # During early cancellation or preflight refusal, an original
                # session volume can still be mounted. Only normal, validated
                # UDisks unmounts are permitted, then PowerOff of this disk.
                if clean_cancel or capacity_failure:
                    removal = eject_disk(config['disk'], pwd.getpwuid(config['uid']).pw_name,
                                         allow_unmount=True, progress=announce)
                else:
                    removal = eject_disk(config['disk'], pwd.getpwuid(config['uid']).pw_name, progress=announce)
            except Exception as exc:
                removal = {'status': 'not_confirmed', 'message': str(exc)}
        if report.state.get('raw_creation'):
            if status != 'success':
                report.state['raw_creation']['status'] = 'incomplete'
                message = 'Création RAW non validée ; aucune reprise partielle RAW, recommencer intégralement. ' + message
            else:
                message = 'Image RAW vérifiée par SHA-256 ; démarrage à tester.'
        if report.state.get('raw_verification'):
            if status == 'success':
                message = 'Image RAW vérifiée par SHA-256 ; aucune écriture ; démarrage à tester.'
            elif report.state['raw_verification']['status'] == 'running':
                report.state['raw_verification']['status'] = 'incomplete'
        report.state['removal'] = removal
        if config.get('recipe_authorization'):
            report.state['write_inhibited'] = True
            message = 'RECETTE UNIQUEMENT — aucune réhabilitation, pas de déploiement client. ' + message
        message += ' | ' + ('Éjection confirmée à la fin de cette tâche.' if removal['status'] == 'confirmed' else UNSAFE_REMOVE + ' ' + removal['message'])
        try:
            monitor_stopped = report.stop_monitor()
            collect_usb_kernel_evidence(report)
            cleanup = cleanup_result(job, errors, monitor_stopped, raw=True) if report.state.get('raw_creation') or raw_verify_selection(config) else cleanup_result(job, errors, monitor_stopped)
            report.state['resource_cleanup'] = cleanup
            message += ' | ' + cleanup['message']
            report.finish(status, message)
        finally:
            finish_report_watcher(exporter)
    return 0 if status == 'success' else 1


def auth_uid():
    if os.geteuid() != 0 or not os.environ.get('PKEXEC_UID'):
        fail('Cette action doit être autorisée par pkexec.')
    uid = int(os.environ['PKEXEC_UID'])
    if uid == 0:
        fail('L’interface ne doit pas être exécutée en root.')
    return uid


def require_system_storage(uid):
    guard=load_storage_guard().Guard()
    # Do not scan BASE recursively: active jobs may intentionally contain
    # mounted ISO and USB working directories.
    guard.directory(BASE); guard.directory(user_dir(uid))


def require_report_storage(uid):
    # Resolve XDG Documents with exactly the same nonprivileged environment
    # and fallback as the independent report watcher. Never execute a command
    # or open a destination supplied by an archive as root.
    if type(uid) is not int or uid<=0:
        fail('Identité utilisateur invalide pour le contrôle des rapports.')
    entry=pwd.getpwuid(uid)
    try:
        result=subprocess.run(['/usr/bin/setpriv','--reuid='+str(uid),'--regid='+str(entry.pw_gid),
            '--init-groups','--no-new-privs','--inh-caps=-all','--ambient-caps=-all',
            '--bounding-set=-all','--reset-env','/usr/bin/python3','-I','-B',
            '/opt/mahal/reports.py','--check-storage'],stdin=subprocess.DEVNULL,
            capture_output=True,text=True,errors='replace',timeout=15,check=False)
    except (OSError,subprocess.SubprocessError) as exc:
        fail('Stockage des rapports non confirmé : '+str(exc))
    if result.returncode!=0:
        fail('Stockage des rapports non confirmé : '+(result.stderr or result.stdout or str(result.returncode))[-1600:].strip())


def require_job_storage(config, job=None):
    require_system_storage(config['uid'])
    if job is not None: load_storage_guard().Guard().directory(job)
    require_report_storage(config['uid'])


def prepare_launch(uid):
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    controllers = Path('/sys/fs/cgroup/cgroup.controllers')
    if not controllers.exists() or 'memory' not in controllers.read_text().split():
        fail('La V2 nécessite systemd et le contrôleur mémoire cgroups v2.')
    gid = pwd.getpwuid(uid).pw_gid
    require_system_storage(uid)
    protected_dir(BASE)
    protected_dir(user_dir(uid), 0o750, gid)
    return gid


def job_by_id(uid, ident):
    if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{32}', ident):
        fail('Identifiant de tâche invalide.')
    job = user_dir(uid) / ident
    if not job.is_dir():
        fail('Tâche absente ou inaccessible.')
    return job


def registry_entries():
    """Immutable atomic public index; no untrusted disk or file paths."""
    path = BASE / 'active-tasks.json'
    try:
        data = read_json(path)
    except FileNotFoundError:
        return []
    if data.get('schema') != 1 or not isinstance(data.get('tasks'), list):
        fail('Registre des tâches illisible ; aucune nouvelle opération autorisée.')
    rows = data['tasks']
    seen = set()
    for r in rows:
        if not isinstance(r,dict):
            fail('Registre des tâches invalide.')
        if (not isinstance(r.get('id'), str) or not re.fullmatch(r'[0-9a-f]{32}', r['id'])
                or type(r.get('uid')) is not int or r['uid'] <= 0
                or r.get('unit') != UNIT_PREFIX + r['id'] + '.service'
                or not isinstance(r.get('started'), (int, float)) or r['id'] in seen):
            fail('Registre des tâches invalide.')
        seen.add(r['id'])
    return rows


def active_entries(rows=None, state_fn=None):
    state_fn = state_fn or unit_state
    return [dict(r, service=state_fn(r['unit'])) for r in (registry_entries() if rows is None else rows)]


def live_entries(rows=None, state_fn=None):
    return [r for r in active_entries(rows, state_fn) if r['service'] not in INACTIVE_UNITS]



def user_jobs(uid, recent=20):
    """Read-only tab inventory: recent tasks plus all active reservations."""
    root = user_dir(uid)
    try:
        directories = [p for p in root.iterdir() if re.fullmatch(r'[0-9a-f]{32}',p.name) and (p/'state.json').is_file()]
    except FileNotFoundError:
        directories = []
    directories.sort(key=lambda p: (p/'state.json').stat().st_mtime,reverse=True)
    result = {p.name:p for p in directories[:recent]}
    for r in registry_entries():
        if r['uid']==uid:
            result[r['id']] = root/r['id']
    latest = latest_job(uid)
    if latest:
        result[latest.name] = latest
    return list(result.values())


def attempt_inventory(jobs):
    """Read the privileged per-attempt records; never infer lineage from a disk name.

    Historical damaged records cannot be used to hide a different attempt.
    The regular tab refresh still reports errors for any displayed record.
    """
    states, reusable = {}, set()
    for job in jobs:
        if not re.fullmatch(r'[0-9a-f]{32}', job.name):
            continue
        try:
            state = read_json(job / 'state.json')
            if not isinstance(state, dict) or not state.get('unit'):
                continue
            states[job.name] = state
            if state.get('previous_job') and (state.get('status') == 'success' or
                    recovery_mode(load_checkpoint(job))):
                reusable.add(job.name)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            continue
    return states, reusable


def recovery_successors(states, reusable):
    """Map a superseded attempt to the sole proven descendant at its chain tip.

    Each edge is a root-written previous_job link and the descendant must have
    a usable checkpoint or be successful. A branch/cycle is ambiguous: do not
    collapse any ancestor whose path passes through it. Independent attempts
    with identical disk model, serial, path or ISO are not merged.
    """
    children = {}
    for ident, state in states.items():
        parent = state.get('previous_job')
        if (ident not in reusable or not isinstance(parent, str) or
                parent not in states):
            continue
        children.setdefault(parent, set()).add(ident)
    result = {}
    for start in children:
        seen = {start}
        tip = start
        while tip in children:
            options = children[tip]
            if len(options) != 1:
                break
            next_id = next(iter(options))
            if next_id in seen:
                break
            seen.add(next_id)
            tip = next_id
        else:
            if tip != start:
                result[start] = tip
    return result


def replacement_tabs(successors, rows):
    """Only hide a stopped ancestor with no unresolved mount cleanup."""
    return {old: new for old, new in successors.items()
            if old in rows and new in rows and not rows[old][4]
            and not rows[old][6] and rows[old][1].get('cleanup_unmount_ok') is not False}


def page_task_id(pages, page):
    return next((ident for ident, data in pages.items() if data['page'] == page), None)


def rebind_task_page(pages, old, new, *, show_new, remove_page, new_estimator):
    """Reuse a visible ancestor widget, or remove it if the tip already has one."""
    data = pages.pop(old, None)
    if data is None:
        return
    if data.get('graph_window') is not None:
        data['graph_window'].destroy()
        data.pop('graph_window', None)
    if show_new and new not in pages:
        data.update(estimator=new_estimator(), absence_since=None, restored=False)
        pages[new] = data
    else:
        remove_page(data['page'])


TAB_CLOSE_DELAY = 6.0


def capacity_problem_text(state):
    failure = state.get('capacity_failure')
    if not failure:
        cap = (state.get('metrics') or {}).get('metadata', {}).get('capacity_preflight') or {}
        if cap.get('sufficient') is False:
            failure = dict(stage='preflight', available_bytes=cap.get('disk_bytes'),
                           required_bytes=cap.get('required_bytes'))
        else:
            return ''
    stage = failure.get('stage')
    if stage == 'preflight':
        headline = 'CAPACITÉ USB INSUFFISANTE — opération refusée avant partitionnement / formatage.'
        available_label = 'Capacité de la clé'
        required_label = 'Requis (marge FAT/GPT comprise)'
    elif stage == 'after_format':
        headline = 'CAPACITÉ FAT32 INSUFFISANTE — formatage déjà effectué, copie refusée.'
        available_label = 'Espace libre'
        required_label = 'Requis'
    else:
        headline = 'ESPACE LIBRE INSUFFISANT — copie / reprise refusée.'
        available_label = 'Espace libre'
        required_label = 'Requis pour les fichiers restants'
    available, required = failure.get('available_bytes'), failure.get('required_bytes')
    if type(available) is int and type(required) is int and 0 <= available < required:
        headline += f'\n{available_label} : {gib(available)} | {required_label} : {gib(required)} | Manque : {gib(required-available)}.'
    return headline


def tab_needs_attention(state, status, checkpoint, residual_mount=False):
    # A voluntary cancellation is terminal just like success for the tab UI.
    # Retain its checkpoint for explicit recovery, not automatic restoration.
    # Always keep a task whose mounts still need attention.
    return (residual_mount or state.get('cleanup_unmount_ok') is False or
            status == 'interrupted' or
            (status == 'error' and bool(state.get('battery_stop'))) or
            (status == 'error' and not capacity_problem_text(state)
             and bool(recovery_mode(checkpoint))))


def archived_cancellations(uid):
    """List this user's inactive, cancelled jobs with a recovery checkpoint.

    This is only a UI inventory. The privileged --recover path revalidates the
    exact job, its service, disk/partition identity and ISO before any writes.
    Include older jobs outside the recent-tab window, without creating tabs.
    """
    result = []
    jobs = user_jobs(uid, recent=None)
    states, reusable = attempt_inventory(jobs)
    superseded = recovery_successors(states, reusable)
    for job in jobs:
        try:
            state = states.get(job.name) or read_json(job / 'state.json')
            if job.name in superseded or state.get('status') != 'cancelled':
                continue
            cp = load_checkpoint(job)
            if not recovery_mode(cp) or not isinstance(cp.get('disk'), dict):
                continue
            if unit_state(state['unit']) not in INACTIVE_UNITS:
                continue
            result.append((job, state, cp))
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            # Unreadable records remain on disk; never offer an unvalidated one.
            continue
    return result


def tab_visible(busy, status, *, initial, hidden, attention):
    if busy or status not in TERMINAL:
        return True
    if hidden:
        return False
    return not initial or attention


def tab_archive_blocker(state, unit, residual):
    """UI archive only; never authorizes disk access, cleanup or recovery."""
    if unit not in INACTIVE_UNITS:
        return 'Service actif ou ind\u00e9termin\u00e9 : fermeture refus\u00e9e.'
    if recovery_status(state, unit) not in TERMINAL:
        return 'T\u00e2che non terminale.'
    if residual or state.get('cleanup_unmount_ok') is False:
        return 'Montage r\u00e9siduel ou nettoyage non termin\u00e9.'
    cleanup = state.get('resource_cleanup')
    if not isinstance(cleanup, dict):
        return 'Nettoyage des ressources non document\u00e9.'
    if cleanup.get('status') == 'confirmed':
        return None
    # Some preflight/legacy attempts never established a loop. The UI can
    # archive these only after clean mount/temporary/monitor observations.
    # This is not a declaration of full cleanup or safe USB removal.
    loop = cleanup.get('loop') or {}
    temporary = cleanup.get('temporary') or {}
    if (state.get('cleanup_unmount_ok') is True and
            cleanup.get('mount_errors') == [] and
            cleanup.get('monitor_stopped') is True and
            temporary.get('errors') == [] and
            loop.get('status') in ('not_tracked', 'not_observed')):
        return None
    return 'Nettoyage des ressources non confirm\u00e9 ; consulter le bilan.'


def closed_tab_ids(value):
    if (not isinstance(value, dict) or type(value.get('schema')) is not int or
            value['schema'] != 1 or not isinstance(value.get('ids'), list)):
        fail('Archives des onglets : format invalide.')
    ids = value['ids']
    if any(not isinstance(i, str) or not re.fullmatch(r'[0-9a-f]{32}', i) for i in ids):
        fail('Archives des onglets : identifiant invalide.')
    if len(set(ids)) != len(ids):
        fail('Archives des onglets : doublon.')
    return set(ids)


def read_closed_tabs(path, *, guard=None):
    guard = load_storage_guard().Guard() if guard is None else guard
    try:
        fd = guard.open_file(path, os.O_RDONLY)
    except FileNotFoundError:
        return set()
    with os.fdopen(fd, 'r', encoding='utf-8') as stream:
        return closed_tab_ids(json.load(stream))


def write_closed_tabs(path, ids, *, guard=None):
    guard = load_storage_guard().Guard() if guard is None else guard
    value = {'schema': 1, 'ids': sorted(ids)}
    closed_tab_ids(value)
    guard.atomic_text(path, json.dumps(value, ensure_ascii=False) + '\n')


def tab_disk_present(expected, available):
    """Tri-state observation for UI only. Never authorizes an ejection.

    PowerOff makes the disk disappear logically before physical unplugging;
    reused paths, indistinguishable serials or incomplete observations are
    deliberately conservative. A failed inventory is not absence.
    """
    if not isinstance(available, list) or not isinstance(expected, dict) or not all(expected.get(k) for k in ('path','sysfs','size')):
        return None
    try:
        if Path(expected['path']).exists() or Path(expected['sysfs']).exists():
            return True
        serial = (expected.get('serial') or '').strip()
        for disk in available:
            if disk.get('type') != 'disk':
                continue
            if disk.get('path') == expected['path']:
                return True
            if disk.get('tran') != 'usb':
                continue
            other_serial = (disk.get('serial') or '').strip()
            if serial and serial == other_serial:
                return True
            if (not serial or not other_serial) and disk.get('model') == expected.get('model') and disk.get('size') == expected['size']:
                return True
        return False
    except (OSError, RuntimeError, TypeError, ValueError, KeyError, AttributeError):
        return None


def tab_close_after_absence(busy, status, presence, since, now, *, protected=False):
    # A grace interval permits reading the result, and rejects one transient
    # inventory gap. Never close a service with an unknown/active unit state.
    if busy or status not in TERMINAL or protected or presence is not False:
        return None, False
    since = now if since is None else since
    return since, now - since >= TAB_CLOSE_DELAY


def legacy_busy(known):
    # The single-task pointer is retained for old versions. A live legacy
    # service not yet registered is incompatible with parallel operation.
    try:
        unit = read_json(BASE / 'active.json')['unit']
    except FileNotFoundError:
        return False
    return unit not in known and unit_state(unit) not in INACTIVE_UNITS


def ensure_idle():
    rows = registry_entries()
    if live_entries(rows) or legacy_busy({r['unit'] for r in rows}):
        fail('Une tâche Mahal est active ou son état est indéterminé.')


def disk_conflict(first, second):
    # Replug and /dev name reuse are conservatively considered conflicts
    # while the original task is still alive.
    for key in ('path', 'major_minor', 'sysfs', 'diskseq'):
        if first.get(key) and first.get(key) == second.get(key):
            return True
    if first.get('serial') and first.get('serial') == second.get('serial'):
        return True
    return False


def usb_parent(disk):
    physical = Path(disk['sysfs'])
    for parent in physical.parents:
        try:
            if 'DEVTYPE=usb_device' in (parent / 'uevent').read_text().splitlines():
                return str(parent)
        except FileNotFoundError:
            continue
    fail('Périphérique USB physique non identifié ; parallélisme refusé.')


def local_block_path(path):
    """Conservative parallel-mode policy: positively identify local non-USB backing.

    Resolve direct block storage and device-mapper slaves. Ambiguous FUSE,
    network, overlay, loop or multi-device filesystems are not admitted to
    parallel mode. This does not change the single-task engine.
    """
    path = Path(path).resolve(strict=True)
    dev = path.stat().st_dev
    # Require a known block-backed filesystem and inspect all backing devices.
    mount_type = None
    longest = -1
    for line in Path('/proc/self/mountinfo').read_text(errors='surrogateescape').splitlines():
        fields = line.split(' ')
        sep = fields.index('-')
        location = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), fields[4])
        if (str(path) == location or str(path).startswith(location.rstrip('/') + '/')) and len(location) >= longest:
            longest = len(location)
            mount_type = fields[sep+1]
    if mount_type not in ('ext2','ext3','ext4','xfs','f2fs','vfat','exfat','ntfs3'):
        fail('Source ou Documents sur un montage non vérifiable en mode parallèle : ' + str(path))
    visited = set()
    def walk_back(node):
        real = node.resolve(strict=True)
        if real in visited:
            return
        visited.add(real)
        if any(re.fullmatch(r'usb\d+', part) for part in real.parts):
            fail('Source ISO ou Documents sur un disque USB : parallélisme refusé.')
        if (real / 'partition').exists():
            walk_back(real.parent)
            return
        slaves = real / 'slaves'
        children = list(slaves.iterdir()) if slaves.is_dir() else []
        if children:
            for child in children:
                walk_back(child)
        elif '/virtual/' in str(real) or real.name.startswith(('loop','ram','zram')):
            fail('Stockage virtuel non vérifiable en mode parallèle : ' + str(path))
    walk_back(Path('/sys/dev/block') / f'{os.major(dev)}:{os.minor(dev)}')
    return True


def documents_for_uid(uid):
    entry = pwd.getpwuid(uid)
    result = subprocess.run(['/usr/bin/setpriv','--reuid='+str(uid),'--regid='+str(entry.pw_gid),
        '--init-groups','--no-new-privs','--inh-caps=-all','--ambient-caps=-all',
        '--bounding-set=-all','--reset-env','/usr/bin/xdg-user-dir','DOCUMENTS'],
        capture_output=True,text=True,timeout=5,check=True)
    path = Path(result.stdout.strip()) / 'Mahal'
    if not path.is_absolute():
        fail('Dossier Documents non vérifiable.')
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def parallel_sources(config):
    local_block_path(config['iso'])
    local_block_path(documents_for_uid(config['uid']))


def admit_task(config, disk):
    """Called under launch.lock before publishing a reservation or running systemd."""
    rows = registry_entries()
    if legacy_busy({r['unit'] for r in rows}):
        fail('Une tâche antérieure à DEV11 est encore active ; attendre sa fin.')
    live = live_entries(rows)
    if live and config.get('file_diagnostic'):
        fail('Le diagnostic ciblé nécessite une réservation exclusive ; termine les tâches actives.')
    if any(r['service'] not in ('active','activating','reloading','deactivating') for r in live):
        fail('État indéterminé d’un service Mahal ; lancement refusé.')
    if live and any(r['uid'] != config['uid'] for r in live):
        fail('Parallélisme réservé à une seule session utilisateur.')
    if live:
        m, psi = meminfo(), memory_pressure()
        if memory_bytes(m.get('MemAvailable')) is None or memory_psi_value(psi) is None:
            fail('Mesures mémoire indisponibles ; nouvelle tâche parallèle refusée.')
        if not parallel_memory_ok(m, psi):
            fail('Pression mémoire critique ; nouvelle tâche refusée.')
    if len(live) >= MAX_PARALLEL:
        fail('Deux tâches Mahal sont déjà actives. Terminez-en une avant un nouveau lancement.')
    expected = config['disk']
    for r in live:
        old = read_json(job_by_id(r['uid'], r['id']) / 'config.json')
        if old.get('file_diagnostic'):
            fail('Un diagnostic ciblé détient la réservation exclusive.')
        if disk_conflict(old['disk'], expected):
            fail('Cette clé USB est déjà réservée par une tâche Mahal.')
        if not old['disk'].get('diskseq') or not expected.get('diskseq'):
            fail('Identifiant d’instance USB manquant ; parallélisme refusé.')
        if usb_parent(old['disk']) == usb_parent(expected):
            fail('Même périphérique USB physique ; parallélisme refusé.')
        # Never destroy the ISO or report storage of another active job.
        parallel_sources(old)
    if live:
        parallel_sources(config)
        no_active_swap(disk)
    return [{k:r[k] for k in ('id','uid','unit','started')} for r in live]


def preferred_task():
    try:
        ident = read_json(BASE / 'priority.json').get('id')
        return ident if isinstance(ident,str) and re.fullmatch(r'[0-9a-f]{32}', ident) else None
    except (OSError,ValueError,TypeError):
        return None


def schedule_policy(rows, available, psi, previous, preferred, now=None, *, sample=None):
    """Pure policy; the paused flag is the existing durable safe-point ACK."""
    decision = memory_policy(available, psi, previous, now, sample=sample)
    level = decision['level']
    severe = level == 'critical'
    eligible = sorted((r for r in rows if not r['manual'] and not r['cancel'] and not r['terminal']),
                      key=lambda r:(r['started'],r['id']))
    ids = {r['id'] for r in eligible}
    winner = preferred if preferred in ids else (eligible[0]['id'] if eligible else None)
    reasons = {}
    for row in rows:
        ident = row['id']
        if row['cancel'] or row['terminal']:
            reason = 'run'
        elif row['manual']:
            reason = 'manual'
        elif severe:
            reason = 'critical'
        elif level == 'limited' and ident != winner:
            reason = 'priority'
        elif level == 'limited' and any(r['id'] != ident and not r['terminal'] and not r['paused'] for r in rows):
            reason = 'handover'
        else:
            reason = 'run'
        reasons[ident] = reason
    decision['winner'] = winner if level != 'normal' else None
    return decision, reasons


@contextlib.contextmanager
def scheduler_lock():
    fd = os.open(BASE / 'scheduler.lock', os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def scheduler_state():
    try:
        value = read_json(BASE/'scheduler.json')
    except FileNotFoundError:
        return {}
    if value.get('boot_id') != boot_id():
        return {}
    if value.get('level') not in ('normal','limited','critical') or not isinstance(value.get('grants'),list):
        fail('État ordonnanceur invalide.')
    return value


def acknowledge_pause(ident):
    with scheduler_lock():
        previous = scheduler_state()
        if ident in previous.get('grants', []):
            previous['grants'] = [i for i in previous['grants'] if i != ident]
            atomic_json(BASE/'scheduler.json',previous,0o644)


def coordinated_reason(job, available, psi, *, sample=None):
    """Workers elect the same winner under a short root-only scheduler lock."""
    with scheduler_lock():
        previous = scheduler_state()
        grants = set(previous.get('grants', []))
        rows = []
        for r in live_entries():
            other = job_by_id(r['uid'], r['id'])
            st = read_json(other / 'state.json')
            rows.append(dict(id=r['id'],started=r['started'],
                manual=st.get('phase') in (2,3) and (other/'pause').exists(),
                cancel=(other/'cancel').exists(),terminal=False,
                paused=st.get('status') == 'paused' and r['id'] not in grants))
        ids = {r['id'] for r in rows}
        if job.name not in ids:
            fail('Réservation de tâche absente ; arrêt prudent.')
        decision, reasons = schedule_policy(rows,available,psi,previous,preferred_task(),sample=sample)
        if sample is not None:
            sample['policy'] = dict(decision)
        grants &= ids
        if reasons[job.name] == 'run':
            grants.add(job.name)
        decision.update(boot_id=boot_id(),grants=sorted(grants))
        if decision != previous:
            atomic_json(BASE/'scheduler.json',decision,0o644)
        return reasons[job.name]


def launch_locked(config, previous_checkpoint=None, *, recipe_request=None):
    uid, gid = config['uid'], config['gid']
    ident = uuid.uuid4().hex
    unit = 'thorinux-cle-usb-v2-' + ident + '.service'
    config['unit'] = unit
    require_safe_power()
    disk, _, _ = ensure_selected(config)
    require_job_storage(config)
    reservations = admit_task(config, disk)
    config['initial_support'] = support_metadata(disk)
    if recipe_request is None:
        load_qualification_history().protected_launch_guard(config, config['initial_support'], user_dir(uid))
    else:
        if config['mode'] != 'create' or previous_checkpoint is not None or config.get('previous_job') or config.get('repair_plan') is not None or config.get('file_diagnostic'):
            fail('Une autorisation de recette ne concerne qu’une création neuve.')
        rq = load_qualification_history().load_requalification()
        load_requalification_recipe().authorize(sys.modules[__name__], rq, config, disk, ident, recipe_request)
    config['initial_environment'] = dict(kernel=os.uname().release, machine=history_machine())
    config['coordinated'] = True
    job = user_dir(uid) / ident
    protected_dir(job, 0o750, gid)
    atomic_json(job / 'config.json', config)
    cp = initial_checkpoint(config, previous_checkpoint)
    checkpoint_save(job, cp, gid)
    # Root-owned immutable snapshot for this job; no dependency on later GUI edits.
    snapshot = job / 'worker.py'
    shutil.copyfile(Path(__file__).resolve(), snapshot)
    os.chmod(snapshot, 0o700)
    # Telemetry belongs to the immutable task version, not a future installed module.
    shutil.copyfile(Path(__file__).with_name('io_monitor.py'), job / 'io_monitor.py')
    os.chmod(job / 'io_monitor.py', 0o600)
    shutil.copyfile(Path(__file__).with_name('storage_guard.py'),job/'storage_guard.py')
    os.chmod(job/'storage_guard.py',0o600)
    if (config['mode'] == 'create' or raw_verify_selection(config)) and not config.get('file_diagnostic'):
        for name in ('hybrid_iso.py', 'raw_iso.py', 'raw_integrity.py'):
            shutil.copyfile(Path(__file__).with_name(name), job / name)
            os.chmod(job / name, 0o600)
    if config.get('file_diagnostic'):
        shutil.copyfile(Path(__file__).with_name('file_diagnostic.py'), job / 'file_diagnostic.py')
        os.chmod(job / 'file_diagnostic.py', 0o600)
    report = Reporter(job, config)
    message = ('Demande de diagnostic ciblé RO de ' + config['diagnostic_of'] if config.get('file_diagnostic') else
               'Demande de reprise de ' + config['previous_job'] if config.get('previous_job') else 'Demande de démarrage du service.')
    report.emit(1, 0, message, status='queued', force=True)
    pointer = user_dir(uid) / '.latest-new'
    pointer.write_text(ident + '\n')
    os.chown(pointer, 0, gid)
    os.chmod(pointer, 0o640)
    with pointer.open('rb') as f:
        os.fsync(f.fileno())
    os.replace(pointer, user_dir(uid) / 'latest')
    fsync_dir(user_dir(uid))
    # Publish before systemd-run, while launch.lock excludes other launchers.
    # A missing unit after a crash is not a running reservation.
    reservations.append({'id':ident,'uid':uid,'unit':unit,'started':time.time()})
    atomic_json(BASE / 'active-tasks.json', {'schema':1,'tasks':reservations}, 0o644)
    atomic_json(BASE / 'active.json', {'unit': reservations[0]['unit']})
    try:
        cmd('systemd-run', '--unit=' + unit, '--property=Type=exec',
            '--property=Nice=10', '--property=MemoryAccounting=yes',
            '--property=MemoryHigh=' + str(memory_high()),
            '--property=TimeoutStopSec=180', '--property=UMask=0027',
            '/usr/bin/python3', '-I', '-B', snapshot, '--service', job)
    except Exception as exc:
        report.finish('error', str(exc))
        raise
    print(json.dumps({'job_id': ident}), flush=True)


def launch(mode, iso_name, expected_json, selected_major, selected_uuid, volume_json=None):
    uid = auth_uid()
    if mode not in ('create', 'resume', 'verify'):
        fail('Mode invalide.')
    gid = prepare_launch(uid)
    with (BASE / 'launch.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous_job = latest_job(uid)
        if previous_job:
            previous_state = read_json(previous_job / 'state.json')
            if unit_state(previous_state['unit']) in INACTIVE_UNITS and any(mount_entries(previous_job / name) for name in ('iso', 'usb')):
                fail('La tâche précédente laisse des montages résiduels. Utilise Nettoyer cette tâche.')
        iso = Path(iso_name).resolve(strict=True)
        if iso.suffix.lower() != '.iso':
            fail('Sélectionne une image ISO.')
        config = {'uid': uid, 'gid': gid, 'mode': mode, 'iso': str(iso),
                  'iso_identity': source_identity(iso), 'disk': json.loads(expected_json),
                  'selected_major': selected_major, 'selected_uuid': selected_uuid}
        if volume_json is not None:
            volume = json.loads(volume_json)
            if (not isinstance(volume, dict) or volume.get('maj:min') != selected_major or
                    (volume.get('uuid') or '') != selected_uuid):
                fail('Sélection de volume incohérente.')
            config['selected_volume'] = volume
            config['allow_unmounted'] = True
        launch_locked(config)


def safe_recovery_mode(mode, state):
    return 'verify' if mode == 'resume' and (state.get('recipe_only') or state.get('write_inhibited') or state.get('repair_attempted') or unresolved_read_alert(state)) else mode


def recover_latest(ident, *, repair=False):
    uid = auth_uid()
    gid = prepare_launch(uid)
    with (BASE / 'launch.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require_safe_power()
        job = job_by_id(uid, ident)
        old = read_json(job / 'config.json')
        state = read_json(job / 'state.json')
        if old['uid'] != uid or unit_state(old['unit']) not in ('inactive', 'failed'):
            fail('La tâche n’est pas récupérable ou son service est encore actif.')
        if state['status'] == 'success':
            fail('Cette tâche est déjà terminée avec succès.')
        cp = load_checkpoint(job)
        mode = recovery_mode(cp)
        if not mode:
            fail('Aucun point de reprise sûr (préparation interrompue ou ancienne RC1). Aucun formatage automatique.')
        diagnostic_alert = load_file_diagnostic().linked_alert(sys.modules[__name__], uid, job.name)
        if diagnostic_alert and repair:
            fail('Réparation refusée : un diagnostic ciblé lié signale une alerte non levée.')
        authorization = None
        if old.get('recipe_authorization'):
            if repair:
                fail('Réparation interdite pour une création de recette ; vérification seule.')
            mode = 'verify'
        if repair:
            states, reusable = attempt_inventory(user_jobs(uid, recent=None))
            if any(v.get('previous_job') == job.name for v in states.values()):
                fail('Tentative déjà reprise ; sélectionner la dernière tentative.')
            # Refuse another dedicated repair anywhere in this linked chain.
            related = {job.name}
            previous = state.get('previous_job')
            while previous in states and previous not in related:
                related.add(previous)
                previous = states[previous].get('previous_job')
            changed = True
            while changed:
                before = len(related)
                related.update(k for k, v in states.items() if v.get('previous_job') in related)
                changed = len(related) != before
            if any(states.get(k, {}).get('repair_attempted') for k in related):
                fail('Une réparation dédiée a déjà été tentée dans cette chaîne ; vérification seule.')
            authorization = repair_authorization(job, state)
            mode = 'resume'  # same validated selection, RO preflight, no partitioning/mkfs
        else:
            gate_state = dict(state, write_inhibited=True, prior_read_alert=diagnostic_alert) if diagnostic_alert else state
            mode = safe_recovery_mode(mode, gate_state)
        iso = Path(cp['iso']).resolve(strict=True)
        if iso.suffix.lower() != '.iso' or iso.stat().st_size != cp['iso_identity'][2]:
            fail('L’ISO d’origine est absente ou a changé de taille.')
        disk, part = locate_recovery_disk(cp)
        user = pwd.getpwuid(uid).pw_name
        check_disk(disk, user, (str(job / 'usb'),))
        no_active_swap(disk)
        source_not_on_target(iso, disk)
        # Only clean this root-owned job's mounts, and only with the service stopped.
        errors = unmount_owned(job)
        if errors:
            fail('Nettoyage impossible : ' + '; '.join(errors))
        disk, part = locate_recovery_disk(cp)
        check_disk(disk, user)
        no_active_swap(disk)
        report = Reporter(job, old)
        report.state = state
        report.state['resource_cleanup'] = cleanup_result(job, errors)
        report.state['cleanup_unmount_ok'] = not errors
        status = recovery_status(state, unit_state(old['unit']))
        detail = failure_detail(old['unit'], cp) if status == 'interrupted' else state['message']
        report.finish(status, state['message'] + ' | Reprise demandée. ' + detail)
        config = dict(uid=uid, gid=gid, mode=mode, iso=str(iso),
                      iso_identity=source_identity(iso), disk=identity(disk),
                      selected_major=part['maj:min'], selected_uuid=part['uuid'],
                      selected_partuuid=part['partuuid'], allow_unmounted=True,
                      expected_sha256=cp['iso_sha256'], previous_job=job.name)
        alert = diagnostic_alert or unresolved_read_alert(state)
        if alert:
            config['prior_read_alert'] = alert
        if state.get('repair_attempted'):
            config['repair_attempted'] = True
        if authorization is not None:
            config['repair_plan'] = authorization
            config['repair_attempted'] = True
        launch_locked(config, cp)


def launch_file_diagnostic(ident, relative_path):
    uid = auth_uid()
    gid = prepare_launch(uid)
    with (BASE / 'launch.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require_safe_power()
        ensure_idle()
        job = job_by_id(uid, ident)
        config = load_file_diagnostic().build_config(sys.modules[__name__], uid, gid, job, relative_path)
        # No previous checkpoint: a one-file diagnostic has no recovery mode
        # and cannot supersede the archived creation/verification attempt.
        launch_locked(config)


def control(action, ident=None):
    uid = auth_uid()
    if not BASE.exists():
        fail('Aucune tâche précédente.')
    with (BASE / 'launch.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return control_locked(action, uid, ident)


def control_locked(action, uid, ident=None):
    if ident is None and len(live_entries()) > 1:
        fail('Plusieurs tâches actives : identifiant explicite obligatoire.')
    job = job_by_id(uid, ident) if ident else latest_job(uid)
    if not job:
        fail('Aucune tâche précédente.')
    config = read_json(job / 'config.json')
    if config['uid'] != uid:
        fail('Tâche appartenant à un autre utilisateur.')
    state = unit_state(config['unit'])
    if action in ('cancel', 'pause') and (read_json(job / 'state.json').get('removal') or {}).get('status') in ('running', 'confirmed'):
        fail('Finalisation en cours ou terminée : ne pas interrompre le retrait sécurisé.')
    if action == 'priority':
        if state not in ('active', 'activating', 'reloading'):
            fail('Aucune tâche active à prioriser.')
        if not any(r['id'] == job.name and r['uid'] == uid for r in registry_entries()):
            fail('Tâche antérieure au parallélisme.')
        atomic_json(BASE / 'priority.json', {'id': None if preferred_task() == job.name else job.name}, 0o644)
    elif action == 'cancel':
        if state not in ('active', 'activating', 'reloading'):
            fail('Aucune tâche active à annuler.')
        (job / 'cancel').touch(mode=0o600)
    elif action == 'pause':
        if state not in ('active', 'activating', 'reloading'):
            fail('Aucune tâche active à suspendre.')
        current = read_json(job / 'state.json')
        if current['phase'] not in (2, 3):
            fail('La préparation et le formatage ne peuvent pas être mis en pause.')
        flag = job / 'pause'
        if flag.exists():
            flag.unlink()
        else:
            flag.touch(mode=0o600)
    elif action == 'cleanup':
        if state not in ('inactive', 'failed'):
            fail(f'Nettoyage refusé : état du service {state}.')
        errors = unmount_owned(job)
        old = read_json(job / 'state.json')
        report = Reporter(job, config)
        report.state = old
        cleanup = cleanup_result(job, errors)
        report.state['resource_cleanup'] = cleanup
        report.state['cleanup_unmount_ok'] = not errors
        status = recovery_status(old, state)
        reason = failure_detail(config['unit'], load_checkpoint(job)) if status == 'interrupted' else ''
        report.finish(status, old['message'] + ' | ' + cleanup['message'] + ' ' + reason)
        if errors:
            fail('; '.join(errors))


def load_raw_integrity():
    import importlib.util
    name = 'mahal_raw_integrity'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('raw_integrity.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_f3_cold():
    import importlib.util
    name='mahal_f3_cold'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('f3_cold.py'))
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None); raise
    return sys.modules[name]


def load_test_volume_prepare():
    import importlib.util
    name='mahal_test_volume_prepare'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('test_volume_prepare.py'))
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None); raise
    return sys.modules[name]


def load_reconnect_check():
    import importlib.util
    name = 'mahal_reconnect_check'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('reconnect_check.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_qualification_history():
    import importlib.util
    name = 'mahal_qualification_history'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('qualification_history.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_requalification_recipe():
    import importlib.util
    name = 'mahal_requalification_recipe'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('requalification_recipe.py'))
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


def load_comparison():
    import importlib.util
    name = 'mahal_comparison'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('comparison.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_progress():
    import importlib.util
    name = 'mahal_progress_view'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('progress_view.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_io_monitor():
    import importlib.util
    name = 'mahal_io_monitor'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('io_monitor.py'))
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


def load_incidents():
    import importlib.util
    name='mahal_qualification_incidents'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('qualification_incidents.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException: sys.modules.pop(name,None);raise
    return sys.modules[name]


def load_archive_usage():
    import importlib.util
    import sys
    name = 'mahal_archive_usage'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('archive_usage.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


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


def load_reports():
    import importlib.util
    name = 'mahal_reports'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('reports.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_file_diagnostic():
    import importlib.util
    name = 'mahal_file_diagnostic'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('file_diagnostic.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_diagnostics():
    import importlib.util
    name = 'mahal_usb_diagnostics'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('usb_diagnostics.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_ports():
    import importlib.util
    name = 'mahal_usb_ports'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('usb_ports.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_benchmark():
    import importlib.util
    name = 'mahal_usb_benchmark'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('usb_benchmark.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def load_updates():
    import importlib.util
    name = 'mahal_updates'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('updates.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def installed_location():
    return Path(__file__).resolve() == Path('/opt/mahal/mahal.py')


def privileged_update(tag, channel, release_id, asset_id, sums_id):
    auth_uid()
    if not installed_location():
        fail('Mise à jour réservée au paquet Debian installé.')
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    protected_dir(BASE)
    # Same lock as the engine, including previous RC2 and dev1 installations.
    fd = os.open(BASE / 'launch.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('Une opération ou une mise à jour est déjà en cours.')
        ensure_idle()
        require_safe_power()
        load_updates().install_release(tag, channel, int(release_id), int(asset_id), int(sums_id),
                                       before_install=require_safe_power)


def privileged_benchmark(payload, size):
    """Authorize and serialize the operation, then discard privileges before file I/O."""
    uid = auth_uid()
    if not installed_location():
        fail('Benchmark réservé au paquet Debian installé.')
    kind, total = load_benchmark().profile(size)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    require_system_storage(uid)
    protected_dir(BASE)
    gid = pwd.getpwuid(uid).pw_gid
    fd = os.open(BASE / 'launch.lock', os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022:
            fail('Verrou système non sûr.')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('Une opération ou une mise à jour Mahal est déjà en cours.')
        ensure_idle()
        require_safe_power()
        require_report_storage(uid)
        if size == 'f3-cold':
            return load_f3_cold().supervise(sys.modules[__name__],uid,gid,json.loads(payload),fd)
        if kind == 'f3-clean':
            local_block_path(documents_for_uid(uid))
            local_block_path(pwd.getpwuid(uid).pw_dir)
            load_f3_cold().cleanup_request(sys.modules[__name__],json.loads(payload),pwd.getpwuid(uid).pw_name)
        if kind == 'raw-read':
            request = json.loads(payload)
            load_reconnect_check().request_check(sys.modules[__name__], request, kind)
            local_block_path(documents_for_uid(uid))
            local_block_path(pwd.getpwuid(uid).pw_dir)
            rawfd = load_reconnect_check().open_raw(sys.modules[__name__], request, pwd.getpwuid(uid).pw_name)
            try:
                argv = ['/usr/bin/setpriv', '--reuid=' + str(uid), '--regid=' + str(gid),
                        '--init-groups', '--no-new-privs', '--inh-caps=-all', '--ambient-caps=-all',
                        '--bounding-set=-all', '--reset-env', '/usr/bin/python3', '-I', '-B',
                        str(Path(__file__).resolve()), '--raw-read-worker', json.dumps(request), str(rawfd), str(fd)]
                require_safe_power()
                return subprocess.run(argv, pass_fds=(rawfd,fd), check=False).returncode
            finally:
                os.close(rawfd)
        if kind == 'f3-read':
            load_reconnect_check().request_check(sys.modules[__name__], json.loads(payload), kind)
        if kind in ('raw-full', 'f3probe'):
            request = json.loads(payload)
            required_confirmation = 'F3PROBE' if kind == 'f3probe' else 'EFFACER'
            if request.get('confirmation') != required_confirmation or request.get('boot_id') != boot_id():
                fail('Confirmation destructive ou identité de démarrage manquante.')
            # Never write privileged reports to user-controlled paths. Keep user
            # files on a verified non-USB filesystem during this destructive test.
            local_block_path(documents_for_uid(uid))
            local_block_path(pwd.getpwuid(uid).pw_dir)
            if kind == 'f3probe':
                load_benchmark().load_probe().prerequisites()
            expected = request['disk']
            rawfd = load_raw_integrity().open_target(sys.modules[__name__], expected, pwd.getpwuid(uid).pw_name)
            try:
                argv = ['/usr/bin/setpriv', '--reuid=' + str(uid), '--regid=' + str(gid),
                        '--init-groups', '--no-new-privs', '--inh-caps=-all', '--ambient-caps=-all',
                        '--bounding-set=-all', '--reset-env', '/usr/bin/python3', '-I', '-B',
                        str(Path(__file__).resolve()), '--probe-worker' if kind == 'f3probe' else '--raw-worker',
                        json.dumps(expected), str(rawfd), str(fd)]
                require_safe_power()
                return load_incidents().run(sys.modules[__name__],uid,gid,kind,expected,argv,(rawfd,fd))
            finally:
                os.close(rawfd)
        # Pass only the read-only lock fd: even if this supervisor exits, the worker
        # retains the same locked file description until its cleanup has completed.
        argv = ['/usr/bin/setpriv', '--reuid=' + str(uid), '--regid=' + str(gid),
                '--init-groups', '--no-new-privs', '--inh-caps=-all', '--ambient-caps=-all',
                '--bounding-set=-all', '--reset-env', '/usr/bin/python3', '-I', '-B',
                str(Path(__file__).resolve()), '--benchmark-worker', payload, size, str(fd)]
        if kind in ('sequential','prolonged','small-files','f3-free-space'):
            incidents=load_incidents()
            expected,volume=incidents.volume_selection(sys.modules[__name__],uid,json.loads(payload))
            return incidents.run(sys.modules[__name__],uid,gid,kind,expected,argv,(fd,),volume=volume,total=total)
        return subprocess.run(argv, pass_fds=(fd,), check=False).returncode
    finally:
        os.close(fd)


def benchmark_worker(payload, size, fd_text):
    module = load_benchmark()
    module.require_user()
    if not installed_location():
        fail('Worker réservé au paquet Debian installé.')
    fd = int(fd_text)
    st = os.fstat(fd)
    expected = (BASE / 'launch.lock').stat()
    if (st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or
            (st.st_dev, st.st_ino) != (expected.st_dev, expected.st_ino)):
        fail('Verrou de benchmark absent ou invalide.')
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        load_reports().require_storage()
        if size == 'f3-clean':
            return load_f3_cold().clean_worker(sys.modules[__name__],json.loads(payload),fd)
        if size == 'f3-read':
            return load_reconnect_check().worker(sys.modules[__name__], json.loads(payload), fd)
        return module.worker(sys.modules[__name__], json.loads(payload), size, lock_fd=fd)
    finally:
        os.close(fd)


def f3_cold_worker(payload, fd_text, socket_text):
    import socket
    load_benchmark().require_user()
    if not installed_location(): fail('Worker réservé au paquet Debian installé.')
    fd,sfd=int(fd_text),int(socket_text)
    if fd==sfd: fail('Descripteurs invalides.')
    st=os.fstat(fd); expected=(BASE/'launch.lock').stat()
    if (st.st_uid!=0 or not stat.S_ISREG(st.st_mode) or st.st_mode&0o022 or
            (st.st_dev,st.st_ino)!=(expected.st_dev,expected.st_ino)):
        fail('Verrou système absent ou invalide.')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    try:
        with socket.socket(fileno=sfd) as channel:
            load_reports().require_storage()
            if channel.family!=socket.AF_UNIX or channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_SEQPACKET:
                fail('Canal de transition invalide.')
            return load_f3_cold().worker(sys.modules[__name__],json.loads(payload),fd,channel)
    finally: os.close(fd)


def raw_worker(payload, raw_fd_text, lock_fd_text, *, probe=False, reread=False):
    load_benchmark().require_user()
    if not installed_location():
        fail('Worker réservé au paquet Debian installé.')
    fd, lock_fd = int(raw_fd_text), int(lock_fd_text)
    if fd == lock_fd:
        fail('Descripteurs invalides.')
    st = os.fstat(lock_fd)
    expected_lock = (BASE / 'launch.lock').stat()
    if (st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022 or
            (st.st_dev, st.st_ino) != (expected_lock.st_dev, expected_lock.st_ino)):
        fail('Verrou système absent ou invalide.')
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        load_reports().require_storage()
        if reread:
            return load_reconnect_check().worker(sys.modules[__name__], json.loads(payload), lock_fd, raw_fd=fd)
        if probe:
            module=load_benchmark().load_probe()
            result=module.run(sys.modules[__name__], json.loads(payload), fd, lock_fd,
                lambda phase,n,total,speed,message: load_benchmark().emit_json(dict(event='progress',phase=phase,bytes=n,total=total,mib_s=speed,message=message)))
            load_benchmark().emit_json(dict(event='result',report=result))
            return 0 if result['status']=='success' else 1
        return load_raw_integrity().worker(sys.modules[__name__], json.loads(payload), fd)
    finally:
        os.close(fd)
        os.close(lock_fd)


def qualification_worker(action,payload,fd1,fd2,receipt_fd):
    # This entry point receives a new private socket from the supervisor, never
    # a file path or instructions from a report. Keep existing lock validation.
    b=load_benchmark();b.require_user()
    if action not in ('--benchmark-worker','--raw-worker','--probe-worker','--f3-cold-worker'):
        fail('Worker de qualification inconnu.')
    sink=load_incidents().Sink(receipt_fd)
    raw=load_raw_integrity()
    b.result_sink=raw.result_sink=sink
    try:
        if action=='--benchmark-worker': return benchmark_worker(payload,fd1,fd2)
        if action=='--f3-cold-worker': return f3_cold_worker(payload,fd1,fd2)
        return raw_worker(payload,fd1,fd2,probe=action=='--probe-worker')
    finally:
        b.result_sink=raw.result_sink=None
        sink.close()


def gui():
    if os.geteuid() == 0:
        fail('Lance l’interface sans sudo.')
    state_home = Path(os.environ.get('XDG_STATE_HOME') or (Path.home() / '.local/state'))
    legacy = state_home / 'thorinux-cle-usb-v2'
    # Canonical GUI state, while holding the old lock if a legacy RC2 exists.
    local = state_home / 'mahal'
    storage=load_storage_guard().Guard()
    storage.tree(local);storage.tree(legacy)
    local.mkdir(mode=0o700, parents=True, exist_ok=True)
    with contextlib.ExitStack() as stack:
        try:
            for path in ([legacy, local] if legacy.is_dir() else [local]):
                lock=stack.enter_context(os.fdopen(load_storage_guard().Guard().open_file(path/'gui.lock',os.O_CREAT|os.O_RDWR),'a'))
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('Une interface Mahal ou RC2 est déjà ouverte.')
        marker = local / 'gui-session.json'
        storage=load_storage_guard().Guard();storage.file(marker)
        if legacy.is_dir() and not marker.exists():
            with contextlib.suppress(OSError, ValueError):
                storage.file(legacy/'gui-session.json')
                storage.atomic_text(marker,json.dumps(read_json(legacy/'gui-session.json'),ensure_ascii=False)+'\n')
            # The original legacy logs are preserved, not moved.
        previous = None
        try:
            previous = read_json(marker)
        except (FileNotFoundError, ValueError, OSError):
            pass
        abnormal = bool(previous and previous.get('status') == 'open')
        session = dict(status='open', pid=os.getpid(), started=time.time(), boot_id=boot_id())
        load_storage_guard().Guard().atomic_text(marker,json.dumps(session,ensure_ascii=False)+'\n')
        def log_event(message):
            fd=load_storage_guard().Guard().open_file(local/'gui-events.log',os.O_CREAT|os.O_APPEND|os.O_WRONLY)
            with os.fdopen(fd,'a',encoding='utf-8') as f:
                f.write(time.strftime('%Y-%m-%d %H:%M:%S') + ' ' + message + '\n')
                f.flush()
                os.fsync(f.fileno())
        if abnormal:
            log_event('Fermeture anormale précédente détectée : ' + str(previous.get('started')))
        log_event('Ouverture interface ' + VERSION)
        restart = gui_main(abnormal, log_event)
        session.update(status='closed', closed=time.time())
        load_storage_guard().Guard().atomic_text(marker,json.dumps(session,ensure_ascii=False)+'\n')
        log_event('Fermeture normale de l’interface (service indépendant).')
    if restart:
        os.execv('/usr/bin/mahal', ['mahal'])


def gui_main(abnormal, log_event):
    import gi
    gi.require_version('Gtk', '3.0')
    from gi.repository import Gtk, GLib
    if os.geteuid() == 0:
        fail('Lance l’interface sans sudo.')
    uid = os.getuid()
    user = pwd.getpwuid(uid).pw_name
    window = Gtk.Window(title=f'Mahal — USB Forge & Diagnostics {VERSION}')
    window.set_icon_name('mahal')
    window.set_default_size(980, 620)
    window.set_border_width(14)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    window.add(box)
    heading = Gtk.Label(label='Mahal — Création USB et diagnostics', xalign=0)
    heading.get_style_context().add_class('title')
    box.pack_start(heading, False, False, 0)
    status_line = Gtk.Label(xalign=0, wrap=True)
    box.pack_start(status_line, False, False, 0)
    mem = Gtk.Label(xalign=0, wrap=True, selectable=True)

    def action_menu(parent, title, widgets):
        # Reuse the original Gtk.Button instances: refresh() and all action
        # handlers still operate on exactly the same controls.
        trigger = Gtk.MenuButton(label=title)
        panel = Gtk.Popover.new(trigger)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        content.set_border_width(12)
        for widget in widgets:
            content.pack_start(widget, False, False, 0)
            if isinstance(widget, Gtk.Button):
                widget.connect('clicked', lambda _button: panel.popdown())
        panel.add(content)
        trigger.set_popover(panel)
        content.show_all()
        parent.pack_start(trigger, False, False, 0)
        return trigger

    action_box = Gtk.Box(spacing=8)
    box.pack_start(action_box, False, False, 0)
    buttons = {}
    for mode, title in [('create', 'Créer une clé USB (effacer)'), ('resume', 'Reprendre'), ('verify', 'Vérifier')]:
        b = Gtk.Button(label=title)
        action_box.pack_start(b, True, True, 0)
        buttons[mode] = b
    buttons['create'].get_style_context().add_class('suggested-action')
    navigation = Gtk.Box(spacing=8)
    box.pack_start(navigation, False, False, 0)
    diagnostics_button = Gtk.Button(label='Diagnostic USB')
    file_diag_button = Gtk.Button(label='Diagnostiquer un fichier')
    ports_button = Gtk.Button(label='Tester les ports USB')
    action_menu(navigation, 'Diagnostics', (diagnostics_button, ports_button, file_diag_button))
    benchmark_button = Gtk.Button(label='Benchmark USB / Intégrité F3')
    recipe_button = Gtk.Button(label='Création exceptionnelle — recette uniquement (effacer)')
    raw_button = Gtk.Button(label='Capacité / disque entier (effacer)')
    reread_button = Gtk.Button(label='Relire après reconnexion')
    f3_clean_button = Gtk.Button(label='Nettoyer F3')
    prep_button = Gtk.Button(label='Préparer un volume de test (effacer)')
    prep_button.set_tooltip_text('GPT / FAT32 ou exFAT ; efface tout le disque USB sélectionné après confirmation.')
    prep_note = Gtk.Label(label='Préparation distincte avant F3 — aucun test automatique', xalign=0, wrap=True)
    action_menu(navigation, 'Qualification', (benchmark_button, raw_button, prep_button, prep_note, reread_button, f3_clean_button, recipe_button))
    recover_button = Gtk.Button(label='Reprendre cette tâche')
    journal_button = Gtk.Button(label='Consulter le journal')
    notebook = Gtk.Notebook()
    notebook.set_scrollable(True)
    box.pack_start(notebook, True, True, 0)
    pages = {}
    hidden_tabs = set()
    closed_notices = {}
    archive_path = Path(os.environ.get('XDG_STATE_HOME') or (Path.home() / '.local/state')) / 'mahal' / 'closed-tabs.json'
    archive_error = None
    try:
        manually_closed = read_closed_tabs(archive_path)
    except Exception as exc:
        manually_closed = set()
        archive_error = str(exc)
        with contextlib.suppress(Exception):
            log_event('Archives des onglets indisponibles : ' + archive_error)
    pending_archive = set()
    progress_view = load_progress()
    def add_page(ident, label):
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=7)
        page.set_border_width(10)
        tab = Gtk.Label(label=label)
        bars = []
        if ident is not None:
            for title in ('1. Préparation', '2. Copie / reprise', '3. Vérification SHA-256'):
                page.pack_start(Gtk.Label(label=title, xalign=0), False, False, 0)
                b = Gtk.ProgressBar(show_text=True)
                b.set_text('0 %')
                bars.append(b)
                page.pack_start(b, False, False, 0)
        else:
            welcome = Gtk.Label(label='Que souhaitez-vous faire ?', xalign=0)
            welcome.get_style_context().add_class('title')
            page.pack_start(welcome, False, False, 8)
        capacity_label = Gtk.Label(xalign=0)
        capacity_label.set_line_wrap(True)
        capacity_label.set_selectable(True)
        capacity_label.set_no_show_all(True)
        page.pack_start(capacity_label, False, False, 0)
        info = Gtk.Label(label='Choisis Créer, Reprendre ou Vérifier pour ouvrir un nouvel onglet.', xalign=0)
        info.set_line_wrap(True)
        info.set_selectable(True)
        # Keep the new detailed text usable even on smaller displays.
        detail_scroll = Gtk.ScrolledWindow()
        detail_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        detail_scroll.set_min_content_height(120)
        info.set_yalign(0)
        detail_scroll.add(info)
        page.pack_start(detail_scroll, True, True, 0)
        graph = Gtk.Button(label='Graphique des débits USB')
        if ident is not None:
            page.pack_start(graph, False, False, 0)
            def open_graph(*_):
                # The same widget can be rebound to a new service on recovery.
                current = page_task_id(pages, page)
                if current is None:
                    return
                data = pages[current]
                if data.get('graph_window') is not None:
                    data['graph_window'].present()
                    return
                try:
                    d = load_graph_archive().show_graph(window, user_dir(uid)/current/'io-samples.jsonl', current, tab.get_text(), reports.documents_root(), Gtk, GLib, live=True)
                    data['graph_window'] = d
                    d.connect('destroy', lambda *_: data.pop('graph_window', None))
                except Exception as exc:
                    dialog('Graphique indisponible', str(exc), Gtk.MessageType.WARNING)
            graph.connect('clicked', open_graph)
        removal = Gtk.Label(xalign=0)
        removal.set_line_wrap(True)
        removal.set_selectable(True)
        page.pack_start(removal, False, False, 0)
        tab_widget = tab
        if ident is not None:
            # Resolve the current ID at click time: a recovery can rebind a page.
            from gi.repository import Gdk
            tab_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            tab_box.pack_start(tab, True, True, 0)
            cross = Gtk.Button.new_from_icon_name('window-close-symbolic', Gtk.IconSize.MENU)
            cross.set_relief(Gtk.ReliefStyle.NONE)
            cross.set_focus_on_click(False)
            cross.set_tooltip_text('Fermer / abandonner cette t\u00e2che')
            cross.connect('clicked', lambda *_: archive_one(page_task_id(pages, page)))
            tab_box.pack_start(cross, False, False, 0)
            tab_widget = Gtk.EventBox()
            tab_widget.add(tab_box)
            tab_widget.add_events(Gdk.EventMask.BUTTON_PRESS_MASK)
            tab_widget.connect('button-press-event', lambda _w, event: tab_menu(page_task_id(pages, page), event))
        notebook.append_page(page, tab_widget)
        tab_widget.show_all()
        pages[ident] = dict(page=page, tab=tab, bars=bars, info=info, removal=removal, capacity_label=capacity_label, estimator=progress_view.Estimate(), absence_since=None, restored=False)
        page.show_all()
        return pages[ident]
    add_page(None, 'Accueil / nouvelle tâche')
    # This banner survives automatic tab closure; no popup interrupts another job.
    notice = Gtk.Label(xalign=0)
    notice.set_line_wrap(True)
    notice.set_selectable(True)
    notice.set_no_show_all(True)
    box.pack_start(notice, False, False, 0)
    def bold(text, color):
        return '<span foreground="'+color+'" weight="bold">'+GLib.markup_escape_text(text)+'</span>'

    def close_task_tab(ident, state, status, removal, *, manual=False):
        data = pages.pop(ident)
        hidden_tabs.add(ident)
        if data.get('graph_window') is not None:
            data['graph_window'].destroy()
        notebook.remove_page(notebook.page_num(data['page']))
        closed_notices[ident] = (state, status, removal, manual)
        # Bound only the banner; all reports and logs remain archived.
        while len(closed_notices) > 2:
            closed_notices.pop(next(iter(closed_notices)))

    def refresh_notices():
        lines = []
        for state, status, removal, manual in closed_notices.values():
            target = str(state.get('model') or 'USB') + ' — ' + str(state.get('disk') or '')
            warning = capacity_problem_text(state)
            title = target + ' : ' + {'success':'tâche terminée','error':'échec','interrupted':'interruption','cancelled':'annulation'}.get(status,status)
            if manual:
                title += ' - onglet archiv\u00e9'
            lines.append(GLib.markup_escape_text(title) + (('\n' + bold(warning, '#b00020')) if warning else ''))
            if (removal or {}).get('status') == 'confirmed':
                rtext = removal_label({'removal':removal}, status, False)
            elif manual:
                rtext = 'Onglet archiv\u00e9 ; retrait s\u00e9curis\u00e9 non confirm\u00e9. Utilisez le bouton d\'\u00e9jection si la cl\u00e9 est connect\u00e9e.'
            else:
                rtext = 'Support non d\u00e9tect\u00e9 ; retrait s\u00e9curis\u00e9 non confirm\u00e9. Consultez le rapport archiv\u00e9.'
            lines.append(bold(rtext, '#18783a' if rtext.startswith(SAFE_REMOVE) else '#a14b00'))
        notice.set_markup('\n'.join(lines))
        notice.set_visible(bool(lines))

    def selected_id():
        page = notebook.get_nth_page(notebook.get_current_page())
        return page_task_id(pages, page)
    def selected_job():
        ident = selected_id()
        return user_dir(uid)/ident if ident else None
    def select_id(ident):
        if ident in pages:
            number = notebook.page_num(pages[ident]['page'])
            if number != notebook.get_current_page():
                notebook.set_current_page(number)
    controls = Gtk.Box(spacing=8)
    box.pack_end(controls, False, False, 0)
    pause = Gtk.Button(label='Pause / reprendre')
    cancel = Gtk.Button(label='Annuler proprement')
    clean = Gtk.Button(label='Nettoyer cette tâche')
    priority = Gtk.Button(label='Prioritaire')
    eject_button = Gtk.Button(label='Éjecter la clé USB')
    close = Gtk.Button(label='Fermer Mahal')
    for b in (pause, cancel):
        b.set_no_show_all(True)
        controls.pack_start(b, True, True, 0)
    action_menu(controls, 'Actions de tâche', (recover_button, clean, priority, journal_button))
    for b in (eject_button, close):
        controls.pack_start(b, True, True, 0)
    manual_results = {}
    manual_ejecting = False
    manual_ejecting_for = None
    refreshing = False
    initialized_tabs = False
    task_count = 0
    global_busy = False
    launching = False
    restart_required = False
    update_candidate = None
    update_idle = False
    updater = load_updates()
    update_flow = updater.UpdateFlow()
    running_deb_version = updater.version_info('v' + VERSION)[0]
    update_row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    update_row.pack_start(Gtk.Label(label='Canal :'), False, False, 0)
    channel = Gtk.ComboBoxText()
    channel.append('stable', 'STABLE')
    channel.append('dev', 'DEV (préversions incluses)')
    selected_channel = updater.channel_for(updater.version_info('v' + VERSION)[0])
    channel.set_active_id(selected_channel)
    with contextlib.suppress(OSError):
        updater.save_channel(selected_channel)
    update_row.pack_start(channel, False, False, 0)
    check_button = Gtk.Button(label='Vérifier les mises à jour')
    install_button = Gtk.Button(label='Installer la mise à jour')
    install_button.set_sensitive(False)
    update_row.pack_start(check_button, False, False, 0)
    update_row.pack_start(install_button, False, False, 0)
    update_info = Gtk.Label(label='Mises à jour : vérification au démarrage.', xalign=0)
    update_info.set_line_wrap(True)
    update_info.set_selectable(True)
    box.pack_start(update_info, False, False, 0)
    reports = load_reports()
    open_folder = Gtk.Button(label='Ouvrir le dossier Mahal')
    reports_info = Gtk.Label(label='Rapports et journaux : enregistrement automatique.', xalign=0)
    reports_info.set_line_wrap(True)
    reports_info.set_selectable(True)
    summary_button = Gtk.Button(label='Bilan de la tâche')
    summary_button.set_sensitive(False)
    comparison_button = Gtk.Button(label='Comparatif des performances')
    qualification_button = Gtk.Button(label='Historique USB')
    qualification_button.set_tooltip_text('Historique de qualification et incidents par support USB')
    archived_tabs_button = Gtk.Button(label='T\u00e2ches archiv\u00e9es')
    archived_tabs_button.set_tooltip_text('Consulter les journaux des onglets ferm\u00e9s volontairement')
    action_menu(navigation, 'Historique et rapports', (summary_button, open_folder, comparison_button, qualification_button, archived_tabs_button))
    settings_menu = action_menu(navigation, 'Réglages et système', (update_row, mem))
    for b in (check_button, install_button):
        b.connect('clicked', lambda _button: settings_menu.get_popover().popdown())
    box.pack_start(reports_info, False, False, 0)
    storage_info = Gtk.Label(label='Stockage Mahal : inventaire non encore mesuré.', xalign=0)
    storage_info.set_line_wrap(True)
    storage_info.set_selectable(True)
    box.pack_start(storage_info, False, False, 0)
    report_storage_next = 0.0
    report_sync_busy = False
    report_sync_initial = True
    report_recovery_notice = ''

    def sync_reports():
        nonlocal report_sync_busy, report_sync_initial, report_storage_next
        if report_sync_busy:
            return True
        report_sync_busy = True
        initial = report_sync_initial
        report_sync_initial = False
        measure_due = time.monotonic() >= report_storage_next
        def finished_sync(root, errors, notice, usage):
            nonlocal report_sync_busy, report_recovery_notice, report_storage_next
            report_sync_busy = False
            if notice is not None: report_recovery_notice=notice
            text=('Rapports : ' + str(root)) if not errors else 'Rapports : export incomplet, journaux internes conservés. ' + errors[0]
            reports_info.set_text(text+('\n'+report_recovery_notice if report_recovery_notice else ''))
            if usage is not None:
                report_storage_next = time.monotonic()+usage[2]
                storage_info.set_text(usage[0])
                storage_info.set_tooltip_text(usage[1])
            return False
        def work():
            root, errors, notice = None, [], None
            try:
                root = reports.ensure_folders()
                if initial:
                    errors += reports.reconcile_user(root)
                    errors += reports.reconcile_engine(uid, unit_state, root)
                    recovered=load_tool_output().reconcile(sys.modules[__name__])
                    errors += recovered['errors']
                    if recovered['recovered'] or recovered['active']:
                        notice=(f"Archives récupérées/vérifiées : {recovered['recovered']} ; partielles : {recovered['partial_archives']} ; actives ignorées : {recovered['active']}. "
                                'Voir Journaux/Archives recuperees ; aucun verdict modifié.')
                else:
                    for job in user_jobs(uid, recent=2):
                        reports.engine_sync(job, root=root, unit_state=unit_state)
            except Exception as exc:
                errors.append(str(exc))
            # Measure independently of report writing: a full disk or a
            # protected store that cannot be read must still be visible.
            usage = None
            if measure_due:
                try:
                    module=load_archive_usage()
                    result=module.measure(sys.modules[__name__])
                    usage=(module.short_text(result),module.detail_text(result),module.REFRESH_SECONDS)
                except Exception as exc:
                    usage=('Stockage Mahal : mesure non confirmée.',str(exc)[:1000],300)
            GLib.idle_add(finished_sync, root, errors, notice, usage)
        threading.Thread(target=work, daemon=True).start()
        return True

    def open_reports_folder(*_):
        try:
            root = reports.ensure_folders()
            subprocess.Popen(['/usr/bin/xdg-open', str(root)], stdin=subprocess.DEVNULL)
        except Exception as exc:
            dialog('Dossier Mahal indisponible', str(exc), Gtk.MessageType.ERROR)

    open_folder.connect('clicked', open_reports_folder)

    def open_comparison(*_):
        nonlocal launching
        if update_flow.blocked or launching:
            return
        launching = True
        refresh()
        try:
            legacy = Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')/'mahal'/'benchmarks'
            load_comparison().show_dialog(window, reports.documents_root(), legacy)
        except Exception as exc:
            dialog('Comparatif indisponible', str(exc), Gtk.MessageType.ERROR)
        finally:
            launching = False
            refresh()

    comparison_button.connect('clicked', open_comparison)

    def open_qualification_history(*_):
        nonlocal launching
        if update_flow.blocked or launching:
            return
        launching = True
        refresh()
        try:
            module = load_qualification_history()
            module.show_dialog(window, reports.documents_root(), *module.legacy_paths(),storage_check=reports.require_storage)
        except Exception as exc:
            dialog('Historique de qualification indisponible', str(exc), Gtk.MessageType.ERROR)
        finally:
            launching = False
            refresh()

    qualification_button.connect('clicked', open_qualification_history)

    def dialog(message, secondary='', kind=Gtk.MessageType.INFO, confirm=False):
        d = Gtk.MessageDialog(transient_for=window, modal=True, message_type=kind,
                              buttons=Gtk.ButtonsType.OK_CANCEL if confirm else Gtk.ButtonsType.OK,
                              text=message)
        d.format_secondary_text(secondary)
        if confirm:
            d.set_default_response(Gtk.ResponseType.CANCEL)
        result = d.run()
        d.destroy()
        return result == Gtk.ResponseType.OK

    def chooser(title, action, initial, iso_filter=False):
        d = Gtk.FileChooserDialog(title=title, transient_for=window, action=action)
        d.add_buttons('Annuler', Gtk.ResponseType.CANCEL, 'Sélectionner', Gtk.ResponseType.OK)
        d.set_local_only(True)
        if initial.is_dir():
            d.set_current_folder(str(initial))
        if iso_filter:
            f = Gtk.FileFilter()
            f.set_name('Images ISO (*.iso)')
            for ext in ('iso', 'isO', 'iSo', 'iSO', 'Iso', 'IsO', 'ISo', 'ISO'):
                f.add_pattern('*.' + ext)
            d.add_filter(f)
        result = d.run()
        value = d.get_filename() if result == Gtk.ResponseType.OK else None
        d.destroy()
        return value

    def choose_usb_volume(mode):
        titles = {'create': 'Choisir la clé à créer', 'resume': 'Choisir le volume à reprendre',
                  'verify': 'Choisir le volume à vérifier', 'benchmark': 'Choisir le volume à tester',
                  'raw': 'Choisir le disque USB entier — TEST DESTRUCTIF (F3probe / intégral)',
                  'prepare': 'Choisir le disque USB entier — PRÉPARATION DE TEST (EFFACER)',
                  'recipe': 'Choisir le disque USB — RECETTE EXCEPTIONNELLE (EFFACER)'}
        selection_mode = 'raw' if mode == 'recipe' else mode
        d = Gtk.Dialog(title=titles[mode], transient_for=window, modal=True)
        d.set_default_size(850, 380)
        d.add_button('Annuler', Gtk.ResponseType.CANCEL)
        d.add_button('Actualiser', 1)
        accept = d.add_button('Sélectionner', Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.CANCEL)
        area = d.get_content_area()
        intro = Gtk.Label(xalign=0, wrap=True)
        if mode == 'create':
            intro.set_text('Choisissez un volume ou un disque USB non partitionné. La création effacera le DISQUE ENTIER après confirmation et contrôles.')
        elif mode == 'recipe':
            intro.set_text('Recette uniquement sur support suspect, sans réhabilitation ni déploiement. Démontez toutes les partitions dans Disques, sans éjecter. Effacement intégral soumis à autorisation unique.')
        elif mode == 'prepare':
            intro.set_text('Préparation destructive du disque entier. Démontez toutes les partitions dans Disques, sans éjecter. Sauvegardez toutes les données. Le formatage ne lance aucun test F3.')
        elif mode == 'raw':
            intro.set_text('Test destructif du disque entier. Démontez toutes les partitions dans Disques, sans éjecter la clé. Sauvegardez toutes les données. F3probe estime la capacité ; le test intégral écrit puis relit toute la capacité. Aucun formatage automatique.')
        elif mode == 'benchmark':
            intro.set_text('Benchmark par fichiers / F3 : volume monté en écriture requis. ISO9660 est incompatible. Pour une image hybride, utilisez Vérifier (lecture RAW avec ISO de référence). Pour un test destructif, utilisez Qualification.')
        elif mode == 'verify':
            intro.set_text('Vérification sans écriture : disque entier ISO9660 (RAW) ou partition FAT32 Windows/SCCM. Démontez toutes les partitions de la clé RAW dans Disques, sans éjecter.')
        else:
            intro.set_text('Choisissez une partition FAT32 MBR/LBA ou GPT/EFI historique, montée ou non. Aucun formatage.')
        area.pack_start(intro, False, False, 8)
        model = Gtk.ListStore(str, str, str, str, str, str, bool)
        tree = Gtk.TreeView(model=model)
        for index, title in enumerate(('Support (modèle / série)', 'Périphérique', 'Capacité', 'Étiquette', 'Format', 'Montage')):
            column = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=index)
            column.set_resizable(True)
            tree.append_column(column)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroller.add(tree)
        area.pack_start(scroller, True, True, 6)
        notice = Gtk.Label(xalign=0, wrap=True)
        area.pack_start(notice, False, False, 8)
        selection = tree.get_selection()
        selection.set_mode(Gtk.SelectionMode.SINGLE)
        def changed(*_):
            _, it = selection.get_selected()
            accept.set_sensitive(it is not None and model.get_value(it, 6))
        selection.connect('changed', changed)
        def populate():
            model.clear()
            accept.set_sensitive(False)
            reserved = []
            for reservation in live_entries():
                if reservation['uid'] != uid:
                    fail('Une autre session utilise Mahal.')
                cp = load_checkpoint(user_dir(uid)/reservation['id'])
                if not cp or not cp.get('disk'):
                    fail('Identité de la clé réservée indisponible.')
                reserved.append(cp['disk'])
            choices = usb_volume_choices(user, selection_mode, reserved=reserved)
            for row in choices:
                expected, volume = row['disk'], row['volume']
                model.append([f"{expected.get('model') or 'USB'} / {expected.get('serial') or 'série inconnue'}",
                              f"{volume['path']} ({expected['path']})" if volume['type']=='part' else volume['path'] + (' — RAW (disque entier)' if mode=='verify' else ''),
                              f"{gib(volume['size'])} / disque {gib(expected['size'])}",
                              volume.get('label') or '—', volume.get('fstype') or 'Non formaté',
                              ', '.join(row['mounts']) if row['mounts'] else 'Non monté', True])
            count = len(choices)
            if mode == 'benchmark':
                available = {r['disk']['path'] for r in choices}
                seen = usb_volume_choices(user, 'create', reserved=reserved)
                for row in seen:
                    expected, volume = row['disk'], row['volume']
                    if expected['path'] in available:
                        continue
                    available.add(expected['path'])
                    model.append([expected.get('model') or 'USB', expected['path'], gib(expected['size']),
                                  volume.get('label') or '—', volume.get('fstype') or 'Non formaté',
                                  'Incompatible : aucun volume RW admissible', False])
                    choices.append(None)
                notice.set_text(f'{count} volume(s) compatible(s). Les supports incompatibles sont affichés mais leur test est désactivé. ISO9660 : utiliser Vérifier.')
            else:
                notice.set_text(f'{count} volume(s) disponible(s).' if choices else
                                'Aucun volume USB compatible disponible. Vérifiez le branchement, les réservations et le montage, puis actualisez.')
            return choices
        try:
            d.show_all()
            choices = populate()
            while True:
                response = d.run()
                if response == 1:
                    choices = populate()
                    continue
                if response != Gtk.ResponseType.OK:
                    return None
                _, it = selection.get_selected()
                if it is None:
                    continue
                row = choices[model.get_path(it).get_indices()[0]]
                if row is None:
                    continue
                # Preserve the identity of the *displayed* selection, not a
                # replacement device occupying the same /dev path.
                try:
                    disk, _, _ = resolve_usb_volume(row['disk'], row['volume'], user, selection_mode)
                    if not load_qualification_history().show_selection_warning(d, reports, support_metadata(disk), 'diagnostic' if mode=='recipe' else 'raw' if mode=='prepare' else mode, user_dir(uid)):
                        continue
                    resolve_usb_volume(row['disk'], row['volume'], user, selection_mode)
                except (RuntimeError, OSError, ValueError, KeyError) as exc:
                    choices = populate()
                    notice.set_text(str(exc) + ' — sélectionnez de nouveau.')
                    continue
                return row
        finally:
            d.destroy()

    def finished(error, new_id=None, on_success=None):
        nonlocal launching
        launching = False
        if error:
            dialog('Action refusée ou interrompue', error, Gtk.MessageType.ERROR)
        refresh()
        if new_id:
            select_id(new_id)
            refresh()
        if not error and on_success is not None:
            on_success()
            refresh()
        return False

    def invoke(args, on_success=None):
        nonlocal launching
        if launching:
            return
        launching = True
        if args[0] in ('--launch', '--recover', '--diagnose-file', '--urgent-recipe-create'):
            try:
                refresh()
                reports.require_storage()
                if not confirm_power(window):
                    launching = False
                    refresh()
                    return
            except Exception as exc:
                launching = False
                refresh()
                dialog('Précontrôles indisponibles', str(exc), Gtk.MessageType.WARNING)
                return
            manual_results.pop(None, None)
        refresh()

        def thread():
            previous_job = None
            new_id = None
            try:
                if args[0] == '--launch':
                    previous_job = latest_job(uid)
                result = subprocess.run(['/usr/bin/pkexec', '/usr/bin/python3', '-I', '-B',
                                         str(Path(__file__).resolve()), *args],
                                        capture_output=True, text=True, errors='replace')
                error = (result.stdout + result.stderr).strip() or f'Code {result.returncode}' if result.returncode else None
                if not error and args[0] in ('--launch', '--recover', '--diagnose-file', '--urgent-recipe-create'):
                    for line in result.stdout.splitlines():
                        try:
                            candidate = json.loads(line).get('job_id')
                            if isinstance(candidate,str) and re.fullmatch(r'[0-9a-f]{32}',candidate):
                                new_id = candidate
                        except (ValueError,TypeError,AttributeError):
                            pass
            except Exception as exc:
                error = str(exc)
            if error and args[0] == '--launch':
                try:
                    if latest_job(uid) == previous_job:
                        mode = {'create': 'creation', 'resume': 'reprise', 'verify': 'verification'}[args[1]]
                        op = reports.Operation(mode, json.loads(args[3]).get('model'), Path(args[2]).name)
                        op.event('Demande de lancement confirmée.')
                        op.event(error, 'error')
                except Exception as exc:
                    error += '\nRapport non enregistré : ' + str(exc)
            GLib.idle_add(finished, error, new_id, on_success)
        threading.Thread(target=thread, daemon=True).start()

    def fresh_archive_row(ident):
        job = job_by_id(uid, ident)
        state = read_json(job / 'state.json')
        if state.get('unit') != UNIT_PREFIX + ident + '.service':
            fail('Identit\u00e9 du service non confirm\u00e9e.')
        unit = unit_state(state['unit'])
        status = recovery_status(state, unit)
        residual = any(mount_entries(job/name) for name in ('iso', 'usb'))
        return job, state, unit, status, residual

    def archive_commit(entries):
        # The GUI lock serializes writers. Persist before removing widgets;
        # never modify privileged job records or qualification history.
        if archive_error:
            fail('Archives des onglets indisponibles : ' + archive_error)
        ids = manually_closed | {ident for ident, _, _, _ in entries}
        write_closed_tabs(archive_path, ids)
        manually_closed.update(ids)
        for ident, state, status, removal in entries:
            if ident in pages:
                close_task_tab(ident, state, status, removal, manual=True)
        refresh_notices()

    def archive_one(ident, *, confirm=True, allow_cleanup=True):
        if not ident or launching or update_flow.blocked:
            return
        try:
            if archive_error:
                fail(archive_error)
            job, state, unit, status, residual = fresh_archive_row(ident)
            if manual_ejecting and manual_ejecting_for == ident:
                fail('Retrait s\u00e9curis\u00e9 en cours ; fermeture refus\u00e9e.')
            if unit not in INACTIVE_UNITS:
                if (unit in ('active', 'activating', 'reloading') and
                        state.get('status') not in TERMINAL and
                        (state.get('removal') or {}).get('status') not in ('running', 'confirmed')):
                    if confirm and dialog('Annuler proprement avant de fermer ?',
                            'T\u00e2che ' + ident[:8] + ' : cette confirmation demande une annulation coop\u00e9rative. '
                            'Les \u00e9critures seront synchronis\u00e9es et Mahal tentera le retrait s\u00e9curis\u00e9 selon la proc\u00e9dure existante. '
                            'L\'onglet ne sera archiv\u00e9 qu\'apr\u00e8s arr\u00eat et nettoyage contr\u00f4l\u00e9s. Les autres t\u00e2ches continuent.',
                            Gtk.MessageType.WARNING, True):
                        invoke(['--cancel', ident], on_success=lambda: pending_archive.add(ident))
                    return
                fail('Service encore actif, en finalisation ou ind\u00e9termin\u00e9 ; onglet conserv\u00e9.')
            reason = tab_archive_blocker(state, unit, residual)
            if reason:
                if allow_cleanup and dialog('Nettoyer avant de fermer ?', reason + '\n\n'
                        'Seules les ressources internes de cette t\u00e2che seront nettoy\u00e9es via la proc\u00e9dure existante. '
                        'Aucun formatage, aucune \u00e9jection, aucun effacement des journaux.', Gtk.MessageType.WARNING, True):
                    invoke(['--cleanup', ident], on_success=lambda: archive_one(ident, confirm=confirm, allow_cleanup=False))
                    return
                if not allow_cleanup:
                    fail(reason)
                return
            if confirm and status in ('error', 'interrupted'):
                if not dialog('Abandonner cette t\u00e2che ?',
                        'T\u00e2che ' + ident[:8] + ' : l\'onglet sera ferm\u00e9 et ne sera pas restaur\u00e9 au prochain lancement. '
                        'L\'\u00e9chec, les journaux, les rapports et les points de reprise restent conserv\u00e9s. '
                        'La cl\u00e9 n\'est ni modifi\u00e9e, ni requalifi\u00e9e, ni \u00e9ject\u00e9e.', Gtk.MessageType.WARNING, True):
                    return
            # Gtk.Dialog.run executes a nested event loop: revalidate after it.
            job, state, unit, status, residual = fresh_archive_row(ident)
            reason = tab_archive_blocker(state, unit, residual)
            if reason or launching or update_flow.blocked or (manual_ejecting and manual_ejecting_for == ident):
                fail(reason or 'Action en cours ; onglet conserv\u00e9.')
            archive_commit([(ident, state, status, manual_results.get(ident) or state.get('removal') or {})])
            refresh()
        except Exception as exc:
            dialog('Fermeture de l\'onglet refus\u00e9e', str(exc), Gtk.MessageType.WARNING)

    def archive_batch(mode, current=None):
        if launching or update_flow.blocked:
            return
        if archive_error:
            dialog('Archives indisponibles', archive_error, Gtk.MessageType.WARNING)
            return
        ids = tuple(i for i in pages if i is not None and (mode != 'others' or i != current))
        accepted = {'success', 'cancelled'} if mode == 'done' else {'error', 'interrupted'} if mode == 'failed' else TERMINAL
        def eligible():
            entries, skipped = [], 0
            for ident in ids:
                try:
                    _, state, unit, status, residual = fresh_archive_row(ident)
                    if status not in accepted:
                        continue
                    if (tab_archive_blocker(state, unit, residual) or
                            (manual_ejecting and manual_ejecting_for == ident)):
                        skipped += 1
                        continue
                    entries.append((ident, state, status, manual_results.get(ident) or state.get('removal') or {}))
                except Exception:
                    skipped += 1
            return entries, skipped
        entries, skipped = eligible()
        if not entries:
            dialog('Aucun onglet fermable', 'Les t\u00e2ches actives ou non nettoy\u00e9es restent visibles.', Gtk.MessageType.INFO)
            return
        if not dialog('Archiver les onglets s\u00e9lectionn\u00e9s ?',
                f'{len(entries)} onglet(s) actuellement fermable(s). Aucun arr\u00eat de service, effacement ou retrait USB. '
                'Les rapports restent accessibles. Les autres onglets sont conserv\u00e9s.', Gtk.MessageType.WARNING, True):
            return
        try:
            if launching or update_flow.blocked:
                fail('Action en cours.')
            confirmed = {item[0] for item in entries}
            entries, skipped = eligible()
            entries = [item for item in entries if item[0] in confirmed]
            if entries:
                archive_commit(entries)
            refresh()
            if skipped or len(entries) != len(confirmed):
                dialog('Archivage partiel', f'{len(entries)} onglet(s) archiv\u00e9(s) ; les t\u00e2ches non fermables restent visibles.', Gtk.MessageType.WARNING)
        except Exception as exc:
            dialog('Archivage refus\u00e9', str(exc), Gtk.MessageType.WARNING)

    def tab_menu(ident, event):
        if getattr(event, 'button', None) != 3 or not ident:
            return False
        menu = Gtk.Menu()
        for title, action in (
                ('Fermer / abandonner cet onglet', lambda: archive_one(ident)),
                ('Fermer les autres onglets termin\u00e9s', lambda: archive_batch('others', ident)),
                ('Fermer toutes les t\u00e2ches termin\u00e9es / annul\u00e9es', lambda: archive_batch('done')),
                ('Abandonner toutes les t\u00e2ches en \u00e9chec / interrompues', lambda: archive_batch('failed')),
                ('Consulter le journal', lambda: show_journal(job_by_id(uid, ident))),
                ('Ouvrir le dossier Mahal', lambda: open_reports_folder()),
                ('T\u00e2ches archiv\u00e9es', lambda: show_archived_tabs())):
            item = Gtk.MenuItem(label=title)
            item.connect('activate', lambda _item, action=action: action())
            menu.append(item)
        menu.connect('selection-done', lambda *_: menu.destroy())
        menu.show_all()
        menu.popup_at_pointer(event)
        return True

    def show_archived_tabs(*_):
        if archive_error:
            dialog('Archives indisponibles', archive_error, Gtk.MessageType.WARNING)
            return
        entries = []
        for ident in manually_closed:
            try:
                job = job_by_id(uid, ident)
                state = read_json(job/'state.json')
                if state.get('unit') != UNIT_PREFIX + ident + '.service':
                    continue
                entries.append((float(state.get('updated', 0)), ident, job, state))
            except (OSError, RuntimeError, ValueError, TypeError, KeyError):
                continue
        if not entries:
            dialog('Aucun onglet archiv\u00e9 accessible', 'Les rapports restent dans le dossier Mahal.')
            return
        d = Gtk.Dialog(title='T\u00e2ches archiv\u00e9es', transient_for=window, modal=True)
        d.set_default_size(850, 150)
        d.add_buttons('Fermer', Gtk.ResponseType.CLOSE, 'Consulter le journal', 1)
        d.set_default_response(Gtk.ResponseType.CLOSE)
        combo = Gtk.ComboBoxText()
        jobs = {}
        for updated, ident, job, state in sorted(entries, reverse=True):
            jobs[ident] = job
            combo.append(ident, f'{time.strftime("%d/%m/%Y %H:%M", time.localtime(updated))} | {state.get("model") or "USB"} | {state.get("status")} | {ident[:8]}')
        combo.set_active(0)
        d.get_content_area().pack_start(combo, False, False, 12)
        d.show_all()
        try:
            while d.run() == 1:
                job = jobs.get(combo.get_active_id())
                if job:
                    show_journal(job)
        finally:
            d.destroy()

    def start(mode):
        nonlocal launching
        refresh()
        if update_flow.blocked or launching or task_count >= MAX_PARALLEL:
            return
        args = None
        launching = True
        refresh()
        try:
            missing = [x for x in DEPS if not shutil.which(x)]
            if missing:
                fail('Utilitaires manquants : ' + ', '.join(missing))
            choice = choose_usb_volume(mode)
            if not choice:
                return
            expected, volume = choice['disk'], choice['volume']
            disk, node, _ = resolve_usb_volume(expected, volume, user, mode)
            desktop = Path.home() / 'Bureau'
            filename = chooser('Sélectionne l’image ISO de référence', Gtk.FileChooserAction.OPEN,
                               desktop if desktop.is_dir() else Path.home(), True)
            if not filename:
                return
            iso = Path(filename).resolve(strict=True)
            disk, node, _ = resolve_usb_volume(expected, volume, user, mode)
            source_not_on_target(iso, disk)
            # Check all managed paths in the actual GTK session environment.
            reports.ensure_folders()
            detail = (f"Disque : {disk['path']} — {disk.get('model') or 'USB'} — {gib(disk['size'])}\n"
                      f"Série : {expected.get('serial') or 'inconnue'}\n"
                      f"Volume : {node['path']} — {node.get('label') or 'sans étiquette'} — {gib(node['size'])}\nISO : {iso.name}\n")
            if mode == 'create':
                detail += '\nToutes les données de ce disque USB seront effacées après contrôle de l’ISO.'
                title = 'Confirmer l’effacement intégral ?'
            elif mode == 'resume':
                detail += '\nUtilise exclusivement la même ISO. Les fichiers absents ou incorrects seront copiés ; aucun formatage.'
                title = 'Reprendre cette clé ?'
            else:
                if volume['type'] == 'disk':
                    require_unmounted_target(disk)
                    detail += '\nLecture RAW du disque entier, limitée à la taille de l’ISO. Aucune écriture ni montage. La copie est sans objet.'
                else:
                    detail += '\nMontage en lecture seule ; aucun fichier ne sera modifié.'
                title = 'Vérifier cette clé ?'
            m = meminfo()
            if not m.get('SwapTotal'):
                detail += '\n\nATTENTION : aucun SWAP actif. Recommandé pour une opération volumineuse.'
            detail += '\n\nAprès réussite, refus explicite de capacité ou annulation propre, Mahal tentera le retrait sécurisé du support. Attendez la confirmation explicite.'
            if dialog(title, detail, Gtk.MessageType.WARNING, True):
                args = ['--launch', mode, str(iso), json.dumps(expected),
                        volume['maj:min'], volume.get('uuid') or '', json.dumps(volume)]
        except Exception as exc:
            dialog('Sélection invalide', str(exc), Gtk.MessageType.ERROR)
        finally:
            launching = False
            refresh()
        if args is not None:
            invoke(args)

    def urgent_plan(device, iso):
        # Hash the ISO in an unprivileged process; cancellation never writes USB.
        proc = subprocess.Popen(['/usr/bin/python3','-I','-B',str(Path(__file__).resolve()),
                                 '--urgent-recipe-plan-json',device,str(iso)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors='replace')
        d = Gtk.Dialog(title='Précontrôle de recette exceptionnelle', transient_for=window, modal=True)
        d.add_button('Annuler', Gtk.ResponseType.CANCEL)
        area = d.get_content_area(); area.set_border_width(12)
        area.pack_start(Gtk.Label(label='Vérification de l’historique protégé et SHA-256 de l’ISO…', wrap=True),False,False,6)
        spinner = Gtk.Spinner(); area.pack_start(spinner,False,False,6)
        result = {'alive':True}
        def done(out, err, rc):
            if result['alive']:
                result.update(out=out, err=err, rc=rc)
                d.response(Gtk.ResponseType.OK)
            return False
        def work():
            try:
                out,err = proc.communicate()
                GLib.idle_add(done,out,err,proc.returncode)
            except Exception as exc:
                GLib.idle_add(done,'',str(exc),1)
        d.show_all(); spinner.start()
        threading.Thread(target=work,daemon=True).start()
        try:
            if d.run() != Gtk.ResponseType.OK or 'rc' not in result:
                return None
            if result['rc']:
                fail((result['err'] or result['out'])[:1000])
            return json.loads(result['out'])
        finally:
            result['alive'] = False
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.terminate()
            d.destroy()

    def start_urgent(*_):
        nonlocal launching
        refresh()
        if update_flow.blocked or not update_idle or launching:
            return
        args = None
        launching = True
        refresh()
        try:
            choice = choose_usb_volume('recipe')
            if not choice:
                return
            expected, volume = choice['disk'], choice['volume']
            disk, _, _ = resolve_usb_volume(expected, volume, user, 'raw')
            filename = chooser('ISO de la recette exceptionnelle',Gtk.FileChooserAction.OPEN,Path.home(),True)
            if not filename:
                return
            iso = Path(filename).resolve(strict=True)
            source_not_on_target(iso,disk)
            reports.require_storage()
            plan = urgent_plan(expected['path'],iso)
            if plan is None:
                return
            src = plan.get('source') or {}
            token = plan.get('confirmation_token')
            phrase = load_requalification_recipe().URGENT_PHRASE
            if (plan.get('status') != 'recipe_ready' or plan.get('candidate') is not True or
                    plan.get('recipe_only') is not True or plan.get('deployment_authorization') is not False or
                    plan.get('confirmation_phrase') != phrase or
                    (plan.get('selection') or {}).get('disk') != expected or
                    src.get('iso') != str(iso) or src.get('iso_identity') != source_identity(iso) or
                    not re.fullmatch(r'[0-9a-f]{64}', str(src.get('iso_sha256') or '')) or
                    not re.fullmatch(r'[0-9a-f]{64}', str(token or '')) or
                    plan.get('expires_at',0) <= time.time()):
                reasons = {'review_already_used':'Autorisation déjà consommée.',
                           'retry_already_used':'La nouvelle tentative unique a déjà été utilisée.',
                           'retry_review_required':'Nouvelle tentative refusée : annulation propre ou historique non confirmé. Qualification du support nécessaire.'}
                fail(reasons.get(plan.get('status'), 'Recette exceptionnelle refusée : '+str(plan.get('status'))) +
                     ('\n'+str(plan['reason']) if plan.get('reason') else ''))
            d = Gtk.Dialog(title='EFFACER LE DISQUE — RECETTE UNIQUEMENT',transient_for=window,modal=True)
            d.add_button('Annuler',Gtk.ResponseType.CANCEL)
            accept = d.add_button('Confirmer la recette',Gtk.ResponseType.OK)
            accept.set_sensitive(False); d.set_default_response(Gtk.ResponseType.CANCEL)
            area = d.get_content_area(); area.set_border_width(12)
            text = (f"{expected['path']} — {expected.get('model') or 'USB'} — {gib(expected['size'])}\n"
                    f"Série : {expected.get('serial')}\nISO : {iso.name}\n\n"
                    "Effacement intégral. Support suspect non requalifié ; aucun déploiement client. "
                    "Risque de corruption ou de perte. Historique intégralement conservé.\n\n"
                    "Saisissez exactement :\n"+phrase)
            if plan.get('retry_of'):
                text = ('Nouvelle tentative unique après annulation volontaire. Ancien reçu conservé.\n'
                        'Le superviseur vérifiera les preuves protégées avant toute autorisation.\n\n') + text
            area.pack_start(Gtk.Label(label=text, xalign=0, wrap=True, selectable=True),False,False,8)
            entry = Gtk.Entry(); area.pack_start(entry,False,False,8)
            entry.connect('changed',lambda e:accept.set_sensitive(e.get_text()==phrase))
            d.show_all()
            try:
                confirmed = d.run()==Gtk.ResponseType.OK and entry.get_text()==phrase
            finally:
                d.destroy()
            if not confirmed:
                return
            resolve_usb_volume(expected,volume,user,'raw')
            if source_identity(iso)!=src['iso_identity'] or plan['expires_at']<=time.time():
                fail('Source modifiée ou plan expiré ; recommencez le précontrôle.')
            args = ['--urgent-recipe-create',expected['path'],str(iso),src['iso_sha256'],token,phrase]
        except Exception as exc:
            dialog('Recette exceptionnelle indisponible',str(exc),Gtk.MessageType.ERROR)
        finally:
            launching = False
            refresh()
        if args is not None:
            invoke(args)

    recipe_button.connect('clicked',start_urgent)

    def show_journal(job):
        d = Gtk.Dialog(title='Journal de la tâche', transient_for=window, modal=True)
        d.add_button('Copier le journal', 1)
        d.add_button('Fermer', Gtk.ResponseType.CLOSE)
        d.set_default_size(780, 420)
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True)
        scroll.add(view)
        d.get_content_area().pack_start(scroll, True, True, 0)
        from collections import deque
        history = []
        seen = set()
        current = job
        while current and current.name not in seen and len(seen) < 10:
            seen.add(current.name)
            try:
                with (current / 'operations.log').open(encoding='utf-8', errors='replace') as f:
                    history.append(str(current) + '\n' + ''.join(deque(f, maxlen=250)))
                cp = load_checkpoint(current) or {}
                previous = cp.get('previous_job') or ''
                current = current.parent / previous if re.fullmatch(r'[0-9a-f]{32}', previous) else None
            except (OSError, ValueError) as exc:
                history.append(str(exc))
                break
        view.get_buffer().set_text('Dernières tentatives (la plus récente en premier)\n\n' + '\n\n'.join(history))
        d.show_all()
        while d.run() == 1:
            from gi.repository import Gdk
            buffer = view.get_buffer()
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(
                buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), True), -1)
        d.destroy()

    def show_summary(*_):
        try:
            job = selected_job()
            if not job:
                return
            state = read_json(job / 'state.json')
            state['status'] = recovery_status(state, unit_state(state['unit']))
            text = task_summary(state)
            io = load_io_monitor().read_summary(job)
            if io:
                text += '\n\n' + io['text']
            elif state.get('io_monitor_error'):
                text += '\n\nSurveillance E/S indisponible : ' + state['io_monitor_error']
        except Exception as exc:
            dialog('Bilan indisponible', str(exc), Gtk.MessageType.WARNING)
            return
        d = Gtk.Dialog(title='Bilan technique de la tâche sélectionnée', transient_for=window, modal=True)
        d.add_button('Copier le bilan', 1)
        d.add_button('Fermer', Gtk.ResponseType.CLOSE)
        d.set_default_size(850, 600)
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.get_buffer().set_text(text)
        scroll.add(view)
        d.get_content_area().pack_start(scroll, True, True, 0)
        d.show_all()
        while d.run() == 1:
            from gi.repository import Gdk
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)
        d.destroy()

    def offer_file_diagnostic(*_):
        if launching:
            return
        module = load_file_diagnostic()
        try:
            archived = {}
            selected = selected_job()
            jobs = user_jobs(uid, recent=None)
            for j in jobs:
                try:
                    module.check_job(j)
                    state = module.protected_json(j / 'state.json')
                    if unit_state(state['unit']) not in INACTIVE_UNITS:
                        continue
                    if state.get('file_diagnostic'):
                        if not state['file_diagnostic'].get('reference'):
                            continue
                    elif (state.get('status') == 'success' or not recovery_mode(load_checkpoint(j)) or
                          not (state.get('hash_incidents') or (state.get('verification_audit') or {}).get('issue_records'))):
                        continue
                    archived[j.name] = (j, state)
                except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                    continue
            if not archived:
                dialog('Diagnostic ciblé indisponible', 'Aucune anomalie de fichier archivée avec identité et référence exploitables.')
                return
            d = Gtk.Dialog(title='Choisir une tâche archivée', transient_for=window, modal=True)
            d.add_buttons('Annuler', Gtk.ResponseType.CANCEL, 'Consulter les fichiers', Gtk.ResponseType.OK)
            d.set_default_size(850, 150)
            combo = Gtk.ComboBoxText()
            for ident, (j, state) in archived.items():
                date = time.strftime('%d/%m/%Y %H:%M', time.localtime(state['updated']))
                combo.append(ident, f'{date} | {state.get("model") or "USB"} | {state.get("iso")} | {ident[:8]}')
            d.get_content_area().pack_start(combo, False, False, 8)
            if selected and selected.name in archived:
                combo.set_active_id(selected.name)
            else:
                combo.set_active(0)
            d.show_all()
            response = d.run()
            chosen = archived.get(combo.get_active_id()) if response == Gtk.ResponseType.OK else None
            d.destroy()
            if not chosen:
                return
            job, old = chosen
            refs = module.archived_refs(sys.modules[__name__], job)
            if not refs:
                dialog('Aucun fichier diagnostiquable', 'Ce journal ne contient pas de référence de fichier exploitable.')
                return
            # The journal may be large: searchable list instead of one button per defect.
            d = Gtk.Dialog(title='Diagnostiquer un fichier — lecture seule', transient_for=window, modal=True)
            d.set_default_size(930, 580)
            d.add_button('Fermer', Gtk.ResponseType.CLOSE)
            d.add_button('Copier les paramètres', 1)
            d.add_button('Enregistrer la référence', 2)
            d.add_button('Exporter pour un autre PC', 3)
            d.add_button('Lancer deux lectures RO', Gtk.ResponseType.OK)
            d.set_default_response(Gtk.ResponseType.CLOSE)
            area = d.get_content_area()
            note = Gtk.Label(label='Sélectionnez un fichier. La clé peut être absente pour consulter ou exporter la référence. Aucun résultat ne valide la clé entière.', xalign=0)
            note.set_line_wrap(True)
            area.pack_start(note, False, False, 6)
            store = Gtk.ListStore(int, str, str, str)
            for i, ref in enumerate(refs):
                store.append([i, ref['path'], str(ref['expected_bytes']), 'SHA-256 disponible' if ref.get('expected_sha256') else 'ISO originale nécessaire'])
            tree = Gtk.TreeView(model=store)
            for col, title in ((1, 'Fichier relatif'), (2, 'Octets attendus'), (3, 'Référence')):
                tree.append_column(Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=col))
            tree.set_search_column(1)
            scroll = Gtk.ScrolledWindow()
            scroll.add(tree)
            area.pack_start(scroll, True, True, 0)
            view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
            details = Gtk.ScrolledWindow()
            details.set_size_request(-1, 200)
            details.add(view)
            area.pack_start(details, True, True, 6)
            def current_ref():
                model, it = tree.get_selection().get_selected()
                return refs[model[it][0]] if it is not None else None
            def changed(*unused):
                ref = current_ref()
                view.get_buffer().set_text(module.reference_text(ref) if ref else '')
                d.set_response_sensitive(1, ref is not None)
                d.set_response_sensitive(2, ref is not None)
                d.set_response_sensitive(3, bool(ref and ref.get('expected_sha256')))
                d.set_response_sensitive(Gtk.ResponseType.OK, ref is not None and not global_busy)
            tree.get_selection().connect('changed', changed)
            tree.get_selection().select_path(Gtk.TreePath.new_from_indices([0]))
            changed()
            d.show_all()
            try:
                while True:
                    response = d.run()
                    ref = current_ref()
                    if response == 1 and ref:
                        from gi.repository import Gdk
                        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(module.reference_text(ref), -1)
                    elif response == 2 and ref:
                        # User-owned export, never a privileged authorization.
                        folder = load_reports().ensure_folders() / 'Rapports'
                        dest = folder / ('reference-fichier-' + job.name[:8] + '-' + uuid.uuid4().hex[:12] + '.txt')
                        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                        with os.fdopen(fd, 'w', encoding='utf-8') as f:
                            f.write(module.reference_text(ref))
                            f.flush()
                            os.fsync(f.fileno())
                        dialog('Référence enregistrée', str(dest))
                    elif response == 3 and ref:
                        try:
                            dest = load_qualification_history().load_exchange().export_bundle(reports.ensure_folders(), ref)
                            dialog('Kit de diagnostic exporté', str(dest) + '\n\nCopier ce dossier sur le disque interne du second ordinateur. Voir LISEZ-MOI.txt. Les identifiants USB et empreintes sont des données de diagnostic ; ne pas les publier.')
                        except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
                            dialog('Export refusé', str(exc), Gtk.MessageType.WARNING)
                    elif response == Gtk.ResponseType.OK and ref:
                        if not load_qualification_history().show_selection_warning(d, reports, ref['support'], 'file-diagnostic', user_dir(uid)):
                            continue
                        confirm = Gtk.MessageDialog(transient_for=window, modal=True,
                                message_type=Gtk.MessageType.WARNING, buttons=Gtk.ButtonsType.NONE,
                                text='Autoriser le diagnostic ciblé en lecture seule ?')
                        confirm.format_secondary_text(ref['path'] + '\n\nRebranchez la clé d’origine. Fermez les applications qui l’utilisent. Le démontage normal peut synchroniser des écritures préexistantes ; Mahal ne copiera ni ne modifiera de fichier. FAT32 sera contrôlé sans réparation, puis deux lectures RO séparées par démontage et purge ciblée. ' +
                                ('L’ISO n’est pas nécessaire.' if ref.get('expected_sha256') else 'L’ISO originale est nécessaire pour recalculer la référence.') +
                                ' Aucun verdict global, aucune éjection automatique.')
                        confirm.add_buttons('Annuler', Gtk.ResponseType.CANCEL, 'Diagnostiquer en RO', Gtk.ResponseType.OK)
                        confirm.set_default_response(Gtk.ResponseType.CANCEL)
                        answer = confirm.run()
                        confirm.destroy()
                        if answer == Gtk.ResponseType.OK:
                            invoke(['--diagnose-file', job.name, ref['path']])
                            break
                    else:
                        break
            finally:
                d.destroy()
        except Exception as exc:
            dialog('Diagnostic ciblé indisponible', str(exc), Gtk.MessageType.WARNING)

    def choose_archived_cancellation():
        entries = archived_cancellations(uid)
        if not entries:
            dialog('Aucune annulation récupérable',
                   'Aucune ancienne tâche annulée avec point de reprise exploitable et service arrêté. Les rapports et journaux restent disponibles.')
            return None
        d = Gtk.Dialog(title='Reprendre une tâche annulée', transient_for=window, modal=True)
        d.add_buttons('Annuler', Gtk.ResponseType.CANCEL, 'Sélectionner', Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.CANCEL)
        d.set_default_size(700, 160)
        content = d.get_content_area()
        label = Gtk.Label(label='Rebranchez la clé concernée puis sélectionnez la tâche. Aucun formatage ne sera lancé par la reprise.', xalign=0)
        label.set_line_wrap(True)
        content.pack_start(label, False, False, 8)
        combo = Gtk.ComboBoxText()
        jobs = {}
        for job, state, cp in entries:
            try:
                date = time.strftime('%d/%m/%Y %H:%M', time.localtime(state.get('updated', 0)))
                model = cp['disk'].get('model') or 'USB'
                image = Path(cp['iso']).name
            except (TypeError, ValueError, OverflowError, OSError, KeyError):
                continue
            jobs[job.name] = job
            combo.append(job.name, f'{date} | {model} | {image} | {job.name[:8]}')
        content.pack_start(combo, False, False, 8)
        combo.set_active(0)
        d.set_response_sensitive(Gtk.ResponseType.OK, bool(jobs))
        d.show_all()
        response = d.run()
        chosen = jobs.get(combo.get_active_id()) if response == Gtk.ResponseType.OK else None
        d.destroy()
        return chosen

    def offer_recovery():
        # Only the user's click on the selected tab (or archived cancellation
        # selector) enters this path. Never propose one arbitrary job at startup.
        try:
            job = selected_job() or choose_archived_cancellation()
            if not job:
                return False
            state = read_json(job / 'state.json')
            unit = unit_state(state['unit'])
            if unit not in INACTIVE_UNITS:
                fail('Cette tâche est encore active ou son état est indéterminé.')
            states, reusable = attempt_inventory(user_jobs(uid, recent=None))
            if job.name in recovery_successors(states, reusable):
                fail('Cette tentative a déjà été reprise. Sélectionne son onglet de reprise actuel.')
            status = recovery_status(state, unit)
            if status == 'success':
                return False
            cp = load_checkpoint(job)
            diagnostic_alert = load_file_diagnostic().linked_alert(sys.modules[__name__], uid, job.name)
            if diagnostic_alert:
                state = dict(state, prior_read_alert=diagnostic_alert, write_inhibited=True)
            mode = safe_recovery_mode(recovery_mode(cp), state)
            if not mode:
                fail('Aucun point de reprise sûr. Aucun formatage automatique.')
            recovery_disk, _ = locate_recovery_disk(cp)
            if not load_qualification_history().show_selection_warning(window, reports, support_metadata(recovery_disk), mode, user_dir(uid)):
                return False
            detail = failure_detail(state['unit'], cp) if status == 'interrupted' else state['message']
            target = cp['target']
            title = 'Relancer la vérification' if mode == 'verify' else 'Reprendre sans formatage'
            body = (f'ISO : {cp["iso"]}\nClé : {cp["disk"].get("model") or "USB"} — '
                    f'{gib(cp["disk"]["size"])} — {target["label"]}\n'
                    f'UUID FAT : {target["uuid"]}\nDernière étape : {state["phase"]} / {state["percent"]} %\n'
                    f'Dernière activité : {time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(state["updated"]))}\n'
                    f'{state["message"]}\n{detail}\n\n'
                    'Le service contrôlera l’identité de la clé et l’empreinte de l’ISO. '
                    'Seuls les montages résiduels de cette tâche seront nettoyés. Aucun formatage. '
                     'Après réussite ou annulation propre, Mahal tentera le retrait sécurisé.')
            repair_info = repair_counts(state)
            if repair_info:
                body += (f'\n\nRéparation ciblée possible : {repair_info["files"]} fichiers, {repair_info["dirs"]} dossiers, '
                         f'{gib(repair_info["bytes"])}. Nouveau contrôle intégral RO puis remplacement uniquement de la liste autorisée. '
                         'Espace temporaire requis ; aucune tentative automatique.')
            elif unresolved_read_alert(state):
                body += '\n\nAnomalie de lecture non résolue : seule une vérification RO est autorisée pour cette reprise. Tester le support sur un autre ordinateur.'
            elif state.get('write_inhibited') or state.get('repair_attempted'):
                body += '\n\nÉcriture non autorisée pour cette reprise. Vérification seule.'
            while True:
                d = Gtk.MessageDialog(transient_for=window, modal=True, message_type=Gtk.MessageType.WARNING,
                                      buttons=Gtk.ButtonsType.NONE,
                                      text='Reprendre la tâche annulée ?' if status == 'cancelled' else 'Reprendre cette tâche ?')
                d.format_secondary_text(body)
                d.add_button('Ignorer', Gtk.ResponseType.CANCEL)
                d.add_button('Consulter le journal', 1)
                if repair_info:
                    d.add_button('Réparer les fichiers', 2)
                d.add_button(title, Gtk.ResponseType.OK)
                d.set_default_response(Gtk.ResponseType.CANCEL)
                response = d.run()
                d.destroy()
                if response == 1:
                    show_journal(job)
                    continue
                if response == 2 and repair_info:
                    recovery_disk, _ = locate_recovery_disk(cp)
                    if not load_qualification_history().show_selection_warning(window, reports, support_metadata(recovery_disk), 'repair', user_dir(uid)):
                        continue
                    confirm = Gtk.MessageDialog(transient_for=window, modal=True, message_type=Gtk.MessageType.WARNING,
                                                buttons=Gtk.ButtonsType.NONE, text='Autoriser la réparation ciblée ?')
                    confirm.format_secondary_text(
                        f'{repair_info["files"]} fichiers et {repair_info["dirs"]} dossiers au maximum, {gib(repair_info["bytes"])}. '
                        'La liste exacte issue du journal doit être confirmée par un nouveau contrôle RO. '
                        'Les fichiers conformes seront conservés ; aucun formatage. Les fichiers divergents seront remplacés '
                        'après vérification de leur copie temporaire. Une interruption peut laisser un résidu à examiner. '
                        'Une nouvelle vérification intégrale est obligatoire. Confirmer que les données utiles sont sauvegardées.')
                    confirm.add_button('Annuler', Gtk.ResponseType.CANCEL)
                    confirm.add_button('Autoriser cette réparation', Gtk.ResponseType.OK)
                    confirm.set_default_response(Gtk.ResponseType.CANCEL)
                    accepted = confirm.run() == Gtk.ResponseType.OK
                    confirm.destroy()
                    if accepted:
                        invoke(['--recover', job.name, 'repair'])
                        break
                    continue
                if response == Gtk.ResponseType.OK:
                    invoke(['--recover', job.name])
                break
        except Exception as exc:
            dialog('Récupération indisponible', str(exc), Gtk.MessageType.ERROR)
        return False

    def refresh():
        nonlocal update_idle, task_count, global_busy, refreshing, initialized_tabs
        if refreshing:
            return True
        refreshing = True
        status_by_id = {}
        successors = {}
        can_start = False
        error = None
        try:
            m = meminfo()
            power = power_snapshot()
            low_power = battery_low(power)
            memory_psi = psi_snapshot('memory')
            io_psi = psi_snapshot('io')
            psi = memory_pressure(memory_psi)
            def psi_display(value):
                return f'{value:.2f} %' if value is not None else 'n.d.'
            psi_text = psi_display(psi)
            some_text = psi_display(memory_psi.get('some_avg10'))
            io_text = psi_display(io_psi.get('full_avg10'))
            memory_note = (' — PSI élevé, RAM disponible suffisante' if psi is not None and psi >= PSI_LIMIT and
                           m.get('MemAvailable',0) >= pressure_band(m.get('MemTotal')) else '')
            active = active_entries()
            states_by_unit = {r['unit']: r['service'] for r in active}
            live = [r for r in active if r['service'] not in INACTIVE_UNITS]
            task_count = len(live)
            global_busy = bool(live)
            all_known = all(r['service'] in ('active','activating','reloading','deactivating') for r in live)
            own_tasks = all(r['uid'] == uid for r in live)
            latest = latest_job(uid)
            pref = preferred_task()
            # The full lineage prevents an old interrupted ancestor from
            # reappearing, even after its successor leaves the recent window.
            all_jobs = user_jobs(uid, recent=None)
            states, reusable = attempt_inventory(all_jobs)
            successors = recovery_successors(states, reusable)
            jobs = {p.name:p for p in user_jobs(uid)}
            jobs.update({ident:user_dir(uid)/ident for ident in pages if ident and (user_dir(uid)/ident/'state.json').is_file()})
            # Recover every unresolved interruption, not just the latest task.
            # Include residual mount work even outside the recent window.
            mount_table = Path('/proc/self/mountinfo').read_text(encoding='utf-8', errors='surrogateescape')
            for ident, state in states.items():
                job = user_dir(uid)/ident
                needs_cleanup = (state.get('cleanup_unmount_ok') is False or
                                 any(mount_entries(job/name, mount_table) for name in ('iso','usb')))
                if needs_cleanup or (ident not in successors and
                        (state.get('status') not in TERMINAL or state.get('status') == 'interrupted' or
                         (state.get('status') == 'error' and state.get('battery_stop')))):
                    jobs[ident] = job
            for ident in tuple(jobs):
                if ident in successors:
                    tip = successors[ident]
                    jobs[tip] = user_dir(uid)/tip
            available = None
            inventory_read = False
            selected_before = selected_id()
            rows = {}
            for job in jobs.values():
                s = read_json(job / 'state.json')
                u = states_by_unit.get(s['unit'])
                if u is None:
                    u = unit_state(s['unit']) if (s['status'] not in TERMINAL or job == latest or job.name in successors or
                                                   job.name in manually_closed or job.name in pending_archive) else 'inactive'
                busy = u not in INACTIVE_UNITS
                if busy and s['unit'] not in states_by_unit:
                    # A legacy worker cannot be admitted alongside a DEV11 task.
                    global_busy = True
                    task_count = MAX_PARALLEL
                status = recovery_status(s,u)
                cp = load_checkpoint(job) or {}
                residual = False
                attention = False
                if not busy:
                    residual = any(mount_entries(job/name, mount_table) for name in ('iso','usb'))
                    attention = tab_needs_attention(s, status, cp, residual)
                if job.name in manually_closed and tab_archive_blocker(s, u, residual):
                    # Safety dominates UI preferences even after restart.
                    hidden_tabs.discard(job.name)
                    attention = True
                rows[job.name] = (job,s,u,status,busy,cp,residual,attention)
            # Only a successfully requested cooperative cancellation can reach
            # this path; errors or unknown cleanup remain visible.
            for ident in tuple(pending_archive):
                row = rows.get(ident)
                if row is None or row[4]:
                    continue
                job, state, unit, status, busy, cp, residual, attention = row
                pending_archive.discard(ident)
                if status != 'cancelled' or tab_archive_blocker(state, unit, residual):
                    continue
                try:
                    archive_commit([(ident, state, status, manual_results.get(ident) or state.get('removal') or {})])
                except Exception as exc:
                    with contextlib.suppress(Exception):
                        log_event('Archivage apr\u00e8s annulation refus\u00e9 : ' + str(exc))
            replacements = replacement_tabs(successors, rows)
            replacements = {old: new for old, new in replacements.items()
                            if old not in manually_closed or not tab_archive_blocker(rows[old][1], rows[old][2], rows[old][6])}
            for old, new in replacements.items():
                if manual_ejecting and manual_ejecting_for == old:
                    continue
                hidden_tabs.add(old)
                target = rows[new]
                explicitly_hidden = new in manually_closed and not tab_archive_blocker(target[1], target[2], target[6])
                show_new = not explicitly_hidden and tab_visible(target[4], target[3], initial=not initialized_tabs,
                                        hidden=new in hidden_tabs, attention=target[7])
                rebind_task_page(pages, old, new, show_new=show_new,
                                 remove_page=lambda page: notebook.remove_page(notebook.page_num(page)),
                                 new_estimator=progress_view.Estimate)
                if selected_before == old:
                    selected_before = new
            for job,s,u,status,busy,cp,residual,attention in rows.values():
                if job.name in replacements and not (manual_ejecting and manual_ejecting_for == job.name):
                    continue
                if job.name in manually_closed and not tab_archive_blocker(s, u, residual):
                    if job.name in pages:
                        close_task_tab(job.name, s, status, manual_results.get(job.name) or s.get('removal') or {}, manual=True)
                    continue
                if busy or residual or s.get('cleanup_unmount_ok') is False or job.name in manually_closed:
                    hidden_tabs.discard(job.name)
                if not tab_visible(busy, status, initial=not initialized_tabs, hidden=job.name in hidden_tabs, attention=attention):
                    hidden_tabs.add(job.name)
                    continue
                if job.name not in pages:
                    data = add_page(job.name, s.get('model') or 'USB')
                    data['restored'] = not initialized_tabs and not busy and attention
                else:
                    data = pages[job.name]
                removal = manual_results.get(job.name) or s.get('removal') or {}
                if not busy and status in TERMINAL:
                    if not inventory_read:
                        inventory_read = True
                        try:
                            available = disks()
                        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                            available = None
                    present = tab_disk_present(cp.get('disk') or removal.get('disk'), available)
                    if present is True:
                        data['restored'] = False
                    # An interrupted task restored for recovery with no key
                    # connected remains available. A mount needing cleanup
                    # must not disappear, even if the device has gone away.
                    protected = (residual or s.get('cleanup_unmount_ok') is False or
                                 (job.name in manually_closed and bool(tab_archive_blocker(s, u, residual))) or
                                 (data['restored'] and attention) or
                                 (status in ('interrupted','error') and bool(s.get('battery_stop')) and job.name not in successors))
                    data['absence_since'], due = tab_close_after_absence(busy, status, present, data['absence_since'], time.monotonic(), protected=protected)
                    if due and not (manual_ejecting and manual_ejecting_for == job.name):
                        close_task_tab(job.name, s, status, removal)
                        continue
                else:
                    data['absence_since'] = None
                    data['restored'] = False
                status_by_id[job.name] = (job,s,u,status,busy)
                name = (s.get('model') or 'USB')[:24]
                cap = (s.get('metrics') or {}).get('metadata',{}).get('support',{}).get('capacity_bytes')
                if cap is None:
                    cap = (cp.get('disk') or {}).get('size')
                tag = {'paused':'Pause','running':'En cours','queued':'Attente','success':'Terminé','interrupted':'Interrompu','error':'Erreur','cancelled':'Annulé'}.get(status,status)
                if s.get('file_diagnostic'):
                    tag = 'Diagnostic terminé' if status == 'success' else 'Diagnostic ' + tag.lower()
                data['tab'].set_text(f'{name} {gib(cap) if cap else ""} · {job.name[:6]} · {tag}' + (' ★' if pref==job.name and busy else ''))
                text = s['message']
                if status == 'interrupted':
                    text += ('\nArrêt préventif batterie. ' if s.get('battery_stop') else '\nService arrêté sans résultat final. ') + ('Reprise disponible dans cet onglet.' if recovery_mode(cp) else 'Aucun point de reprise sûr ; aucun formatage automatique.')
                if job.name in successors:
                    text += '\nTentative remplacée ; cet onglet est conservé uniquement pour contrôle ou nettoyage.'
                elif s.get('previous_job'):
                    text += '\nReprise de la tentative ' + str(s['previous_job'])[:8] + ' ; anciens rapports et journaux archivés.'
                if abnormal and busy:
                    text += '\nFermeture anormale précédente ; service retrouvé.'
                if not busy and s.get('qualification'):
                    q = s['qualification']
                    text += '\nCréation : ' + q['creation'] + ' | Intégrité : ' + q['integrity'] + '\n' + q['support'] + '\nDémarrage : ' + q['boot']
                if not busy and s.get('metrics'):
                    metrics = s['metrics']; c = metrics['counts']
                    def short_rate(value):
                        return 'n/a' if value is None else f'{value/1e6:.2f} Mo/s'
                    if metrics.get('metadata',{}).get('creation_engine') == 'RAW':
                        text += (f"\nBilan RAW : {gib(c['written_bytes'])} écrits ; {gib(c['target_read_bytes'])} relus ; "
                                 f"{gib(c['verified_bytes'])} conformes après SHA-256.\n"
                                 f"Copie : {short_rate(metrics['copy_logical_bytes_per_second'])} ; "
                                 f"vérification logique : {short_rate(metrics['verified_logical_bytes_per_second'])}.")
                    else:
                        text += (f"\nBilan : {metrics['elapsed_seconds']:.1f} s ; {c['copied_files']} copiés, "
                             f"{c['retained_files']} conservés, {c['verified_files']} vérifiés.\n"
                             f"Copie : {short_rate(metrics['copy_logical_bytes_per_second'])} ; "
                             f"vérification logique : {short_rate(metrics['verified_logical_bytes_per_second'])}.")
                    if metrics.get('ended') is None:
                        text += ' Mesures partielles.'
                io = load_io_monitor().read_summary(job) if busy else None
                live_state = dict(s, status=status)
                detail = data['estimator'].sample(live_state, io, busy=busy)
                text += '\n' + progress_view.progress_text(detail, SessionMetrics.PHASES, status)
                if busy:
                    text += '\n' + (load_io_monitor().short_text(io) if io and not io.get('finished') and progress_view.fresh(io.get('updated'), time.time()) else 'E/S bloc : mesure indisponible.')
                for index,(b,value) in enumerate(zip(data['bars'],s['bars'])):
                    b.set_fraction(value/100)
                    b.set_text('Sans objet — lecture seule' if index == 1 and s.get('mode') == 'verify' else f'{value} %')
                data['info'].set_text(f'{s["iso"]} — {s["disk"]}\nÉtat : {status} / service {u}\n{text}\nJournal : {job / "operations.log"}')
                warning = capacity_problem_text(s)
                if s.get('battery_stop'):
                    warning += ('\n' if warning else '') + 'BATTERIE CRITIQUE — ' + battery_stop_reason(s['battery_stop']) + ' ' + power_text(s['battery_stop'])
                elif busy and power_warning(power):
                    warning += ('\n' if warning else '') + power_warning(power)
                data['capacity_label'].set_markup(bold(warning, '#b00020') if warning else '')
                data['capacity_label'].set_visible(bool(warning))
                removal = manual_results.get(job.name)
                rtext = removal_label({'removal':removal},'success',busy) if removal else removal_label(s,status,busy)
                if manual_ejecting and manual_ejecting_for == job.name:
                    rtext = 'Retrait sécurisé en cours — ne retirez pas la clé USB.'
                color = '#18783a' if rtext.startswith(SAFE_REMOVE) else '#a14b00'
                data['removal'].set_markup('<span foreground="'+color+'" weight="bold">'+GLib.markup_escape_text(rtext)+'</span>')
            if not initialized_tabs:
                initialized_tabs = True
                current = next((ident for ident,row in status_by_id.items() if row[4]), None)
                if current is None:
                    current = next((ident for ident,row in status_by_id.items() if row[3]=='interrupted'), next(iter(status_by_id), None))
                select_id(current)
            elif selected_before is not None:
                if selected_before in pages:
                    select_id(selected_before)
                else:
                    select_id(next((ident for ident,row in status_by_id.items() if row[4]), None))
            refresh_notices()
            mem.set_text(f'RAM disponible : {gib(m.get("MemAvailable", 0))} / {gib(m.get("MemTotal", 0))}  |  '
                         f'SWAP libre : {gib(m.get("SwapFree", 0))} / {gib(m.get("SwapTotal", 0))}\n'
                         f'PSI mémoire some/full avg10 : {some_text} / {psi_text} | I/O full avg10 : {io_text}{memory_note}\n'
                         f'Tâches actives : {task_count}/{MAX_PARALLEL}\n'
                         + power_text(power) + (' — protection batterie active, branche le secteur.' if low_power else '\n'+power_warning(power) if power_warning(power) else ''))
            status_line.set_text(f'Tâches actives : {task_count}/{MAX_PARALLEL}  |  RAM disponible : {gib(m.get("MemAvailable", 0))}  |  '
                                 + power_text(power) + memory_note
                                 + (' — protection batterie active, branche le secteur.' if low_power else '\n'+power_warning(power) if power_warning(power) else ''))
            can_start = not low_power and task_count < MAX_PARALLEL and all_known and own_tasks and (not live or parallel_memory_ok(m, psi))
        except Exception as exc:
            error = str(exc)
            global_busy = True
            task_count = MAX_PARALLEL
            status_line.set_text('État des tâches indisponible : '+error)
            pages[None]['info'].set_text('État des tâches indisponible : '+error)
        try:
            current = selected_id()
            row = status_by_id.get(current)
            has_job = row is not None
            job,s,u,status,busy = row or (None,{},'inactive','',False)
            if error and current in pages:
                pages[current]['info'].set_text('État indisponible : '+error)
                pages[current]['removal'].set_text(UNSAFE_REMOVE)
            if not error:
                pages[None]['info'].set_text('Créer : prépare une clé bootable à partir d’une ISO Windows, SCCM ou Linux hybride (effacement intégral).\n\n'
                                             'Reprendre : continue une création compatible sans formatage.\n\n'
                                             'Vérifier : contrôle une clé en lecture seule.\n\n'
                                             'Les diagnostics, qualifications et rapports sont dans les menus ci-dessus. '
                                             'Deux tâches simultanées au maximum ; les actions de tâche concernent uniquement l’onglet sélectionné.')
                removal = manual_results.get(None)
                pages[None]['removal'].set_text('Retrait sécurisé en cours.' if manual_ejecting and manual_ejecting_for is None else removal_label({'removal':removal},'success',False) if removal else '')
            ready = not update_flow.blocked and not error
            for b in buttons.values():
                b.set_sensitive(ready and can_start and not launching)
            finalizing = bool(has_job and ((s.get('removal') or {}).get('status') in ('running','confirmed') or s.get('status') in TERMINAL))
            pause.set_sensitive(has_job and busy and s.get('phase') in (2,3) and not finalizing and not launching and not error)
            cancel.set_sensitive(has_job and busy and not finalizing and not launching and not error)
            for b in (pause, cancel):
                b.set_visible(has_job and busy)
            priority.set_sensitive(has_job and busy and not finalizing and not launching and not error and current in {r['id'] for r in live if r['uid']==uid} if not error else False)
            priority.set_label('Retirer la priorité' if has_job and preferred_task()==current else 'Prioritaire')
            clean.set_sensitive(ready and has_job and not busy and not launching)
            eject_button.set_sensitive(ready and not global_busy and not launching)
            can_recover = has_job and not busy and status != 'success' and current not in successors and bool(recovery_mode(load_checkpoint(job)))
            # On the new-task page, recovery of a hidden cancelled task is an
            # explicit user action; no archived tab is restored by this menu.
            recover_button.set_label(('Reprendre / réparer cette tâche' if can_recover and repair_counts(s) else 'Reprendre cette tâche') if has_job else 'Reprendre une annulation')
            recover_button.set_sensitive(ready and can_start and (can_recover or current is None) and not launching)
            journal_button.set_sensitive(has_job and not launching and (ready or busy))
            summary_button.set_sensitive(has_job and not launching and (ready or busy))
            diagnostics_button.set_sensitive(ready and not launching)
            file_diag_button.set_sensitive(ready and not launching)
            comparison_button.set_sensitive(ready and not launching)
            qualification_button.set_sensitive(ready and not launching)
            ports_button.set_sensitive(ready and not global_busy and not launching)
            benchmark_button.set_sensitive(ready and not global_busy and not launching and not low_power)
            recipe_button.set_sensitive(ready and not global_busy and not launching and not low_power)
            raw_button.set_sensitive(ready and not global_busy and not launching and not low_power)
            reread_button.set_sensitive(ready and not global_busy and not launching and not low_power)
            f3_clean_button.set_sensitive(ready and not global_busy and not launching and not low_power)
            prep_button.set_sensitive(ready and not global_busy and not launching and not low_power)
            update_idle = not global_busy and not launching and not error
            channel.set_sensitive(ready and not update_flow.checking and not launching)
            check_button.set_sensitive(ready and not update_flow.checking and not launching)
            install_button.set_sensitive(ready and bool(update_candidate) and update_idle and not update_flow.checking and not low_power)
        except Exception as exc:
            update_idle = False
            for b in (*buttons.values(), pause,cancel,clean,priority,eject_button,recover_button,install_button,benchmark_button,raw_button,ports_button,comparison_button,file_diag_button,qualification_button,reread_button,f3_clean_button,prep_button,recipe_button):
                b.set_sensitive(False)
            pages[None]['info'].set_text('État indisponible : '+str(exc))
        finally:
            refreshing = False
        return True

    def update_done(error, actual_version, expected_version):
        nonlocal launching, restart_required, update_candidate
        outcome = update_flow.finish(running_deb_version, expected_version, actual_version)
        launching = False
        if outcome == 'restart':
            restart_required = True
            with contextlib.suppress(OSError):
                log_event('Version attendue installée ; redémarrage.' + (' Avertissement : ' + error[-1000:] if error else ''))
            if error:
                dialog('Version installée — redémarrage nécessaire',
                       'APT ou le lanceur a signalé un avertissement, mais dpkg confirme la version attendue.\n' + error[-2000:],
                       Gtk.MessageType.WARNING)
            window.destroy()
        elif outcome == 'ready':
            error = error or 'La version attendue n’a pas été installée.'
            update_info.set_text('Mise à jour non installée — version actuelle utilisable.')
            with contextlib.suppress(OSError):
                log_event('Mise à jour non installée : ' + error[-2000:])
            dialog('Mise à jour non installée', error[-5000:] + '\n\nLa version actuelle reste utilisable.', Gtk.MessageType.WARNING)
            refresh()
        else:
            # Never operate on a USB disk with a potentially half-installed package.
            update_candidate = None
            update_info.set_text('Installation incomplète ou version inattendue — relance nécessaire.')
            with contextlib.suppress(OSError):
                log_event('État du paquet après installation indéterminé : ' + str(actual_version))
            dialog('Installation à vérifier',
                   (error or 'La version installée est inattendue ou indisponible.')[-3000:] +
                   '\n\nMahal va se fermer. Vérifie l’état du paquet dans APT avant de relancer Mahal.', Gtk.MessageType.ERROR)
            window.destroy()
        return False

    def install_update(*_):
        nonlocal launching
        refresh()
        if not update_idle or update_flow.checking or not update_candidate or battery_low(power_snapshot()):
            update_flow.defer()
            refresh()
            return
        if not update_flow.offer():
            return
        c = dict(update_candidate)
        refresh()
        d = Gtk.MessageDialog(transient_for=window, modal=True, message_type=Gtk.MessageType.QUESTION,
                              buttons=Gtk.ButtonsType.NONE, text='Mise à jour de Mahal disponible')
        d.format_secondary_text('Version installée : ' + VERSION + '\nVersion proposée : ' + c['tag'][1:] +
                                ' — ' + c['channel'].upper() + '\n\n'
                                'Télécharger et installer le paquet vérifié avec APT ? '
                                'Une autorisation administrateur sera demandée. Mahal redémarrera automatiquement. '
                                'Les journaux et reprises sont conservés. La publication ne possède pas encore de signature indépendante.')
        d.add_button('Utiliser la version installée', Gtk.ResponseType.CANCEL)
        d.add_button('Télécharger et installer', Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.CANCEL)
        response = d.run()
        d.destroy()
        if response != Gtk.ResponseType.OK:
            update_flow.decide(False)
            update_info.set_text('Mise à jour refusée — version ' + VERSION + ' utilisable.')
            with contextlib.suppress(OSError):
                log_event('Mise à jour reportée par l’utilisateur : ' + c['tag'])
            refresh()
            return
        refresh()
        if not update_idle or battery_low(power_snapshot()):
            update_flow.decide(False)
            update_info.set_text('Mise à jour disponible ; terminer les tâches USB et vérifier l’alimentation avant installation.')
            refresh()
            return
        if not confirm_power(window):
            update_flow.decide(False)
            update_info.set_text('Installation reportée : vérifier l’alimentation.')
            refresh()
            return
        if not update_flow.decide(True):
            return
        launching = True
        refresh()
        update_info.set_text('Téléchargement et installation en cours (Polkit / APT)…')
        def thread():
            try:
                args = ['/usr/bin/pkexec', '/usr/bin/python3', '-I', '-B',
                        str(Path(__file__).resolve()), '--install-update', c['tag'], c['channel'],
                        str(c['release_id']), str(c['asset_id']), str(c['sums_id'])]
                result = subprocess.run(args, capture_output=True, text=True, errors='replace')
                error = ((result.stdout + result.stderr).strip() or f'Code {result.returncode}') if result.returncode else None
            except Exception as exc:
                error = str(exc)
            try:
                actual = updater.installed_version()
            except Exception as exc:
                actual = None
                error = (error + '\n' if error else '') + str(exc)
            GLib.idle_add(update_done, error, actual, c['version'])
        threading.Thread(target=thread, daemon=True).start()

    def check_done(ticket, result, error, automatic):
        nonlocal update_candidate
        if not update_flow.current(ticket):
            return False
        refresh()
        can_offer = update_idle and not any(w.get_visible() and w.get_modal() for w in Gtk.Window.list_toplevels())
        outcome = update_flow.resolve(ticket, result, error, can_offer)
        update_candidate = result if not error else None
        if error:
            update_info.set_text('Vérification indisponible — version ' + VERSION + ' utilisable (hors ligne ou GitHub inaccessible).')
            with contextlib.suppress(OSError):
                log_event('Vérification des mises à jour : ' + error[:1000])
            if not automatic:
                dialog('Vérification indisponible', error + '\nLa version actuelle reste utilisable.', Gtk.MessageType.WARNING)
        elif result:
            update_info.set_text('Mise à jour disponible : ' + result['tag'][1:] + ' — ' + result['channel'].upper())
        else:
            update_info.set_text('Aucune version plus récente — version ' + VERSION + ' utilisable.')
        refresh()
        if outcome == 'decision':
            install_update()
        return False

    def check_updates(automatic=False):
        nonlocal update_candidate
        if update_flow.checking or (launching and not automatic):
            return False
        if not installed_location():
            update_flow.defer()
            update_info.set_text('Mise à jour réservée au paquet Debian — version actuelle utilisable.')
            refresh()
            return False
        ticket = update_flow.begin(automatic)
        if ticket is None:
            return False
        update_candidate = None
        selected = channel.get_active_id()
        update_info.set_text('Recherche des mises à jour sur GitHub…')
        refresh()
        # GTK keeps running. The deadline releases the startup gate even if
        # DNS, a socket or pagination takes longer. Late replies are ignored.
        GLib.timeout_add(updater.CHECK_DEADLINE_MS, check_done, ticket, None,
                         'Délai de vérification dépassé.', automatic)
        def thread():
            try:
                result, error = updater.check(selected), None
            except Exception as exc:
                result, error = None, str(exc)
            GLib.idle_add(check_done, ticket, result, error, automatic)
        threading.Thread(target=thread, daemon=True).start()
        return False

    def change_channel(*_):
        nonlocal update_candidate
        update_candidate = None
        try:
            updater.save_channel(channel.get_active_id())
        except (OSError, ValueError) as exc:
            dialog('Canal non enregistré', str(exc), Gtk.MessageType.WARNING)
        check_updates()

    channel.connect('changed', change_channel)
    check_button.connect('clicked', lambda *_: check_updates())
    install_button.connect('clicked', install_update)

    def open_diagnostics(*_):
        if update_flow.blocked:
            return
        try:
            load_diagnostics().show_dialog(window, reports, environment=dict(kernel=os.uname().release, machine=history_machine()), mahal_version=VERSION,
                selection_warning=lambda parent, entry: load_qualification_history().show_selection_warning(
                    parent, reports, support_metadata(entry['disk']), 'diagnostic', user_dir(uid)))
        except Exception as exc:
            dialog('Diagnostic indisponible', str(exc), Gtk.MessageType.ERROR)

    diagnostics_button.connect('clicked', open_diagnostics)

    def open_ports(*_):
        refresh()
        if update_flow.blocked or not update_idle:
            return
        try:
            request = load_ports().show_dialog(window, reports)
            if request:
                open_eject()
        except Exception as exc:
            dialog('Test des ports indisponible', str(exc), Gtk.MessageType.ERROR)

    ports_button.connect('clicked', open_ports)

    def open_benchmark(*_):
        nonlocal launching
        refresh()
        if update_flow.blocked or not update_idle:
            return
        manual_results.pop(None, None)
        request = False
        # Also prevent update prompts while the volume chooser or modal test is open.
        launching = True
        refresh()
        try:
            choice = choose_usb_volume('benchmark')
            if not choice:
                return
            disk, node, path = resolve_usb_volume(choice['disk'], choice['volume'], user, 'benchmark')
            reports.require_storage()
            payload = dict(path=path, disk=choice['disk'], major_minor=node['maj:min'],
                           uuid=node.get('uuid'), partuuid=node.get('partuuid'))
            context = dict(support=support_metadata(disk), environment=dict(kernel=os.uname().release, machine=history_machine()),
                           mahal_version=VERSION, identity_basis='sélection initiale, résultat du worker non disponible')
            request = load_benchmark().show_dialog(window, payload, str(Path(__file__).resolve()), reports, history_context=context, power_check=lambda parent: confirm_power(parent))
        except Exception as exc:
            dialog('Benchmark indisponible', str(exc), Gtk.MessageType.ERROR)
        finally:
            launching = False
            refresh()
        if request:
            open_eject(preferred=payload['disk'])

    benchmark_button.connect('clicked', open_benchmark)

    def open_raw_test(*_):
        nonlocal launching
        refresh()
        if update_flow.blocked or not update_idle:
            return
        request = False
        payload = None
        launching = True
        refresh()
        try:
            require_safe_power()
            choice = choose_usb_volume('raw')
            if not choice:
                return
            expected = choice['disk']
            load_raw_integrity().check_target(sys.modules[__name__], expected, user)
            reports.require_storage()
            payload = dict(path=expected['path'], disk=expected, boot_id=boot_id())
            disk = current_disk(expected, user)
            context = dict(support=support_metadata(disk), environment=dict(kernel=os.uname().release, machine=history_machine()),
                           mahal_version=VERSION, identity_basis='sélection initiale, résultat du worker non disponible')
            request = load_benchmark().show_dialog(window, payload, str(Path(__file__).resolve()), reports, raw=True, history_context=context, power_check=lambda parent: confirm_power(parent))
        except Exception as exc:
            dialog('Contrôle intégral indisponible', str(exc), Gtk.MessageType.ERROR)
        finally:
            launching = False
            refresh()
        if request and payload:
            open_eject(preferred=payload['disk'])

    raw_button.connect('clicked', open_raw_test)

    def open_reread(*_):
        nonlocal launching
        refresh()
        if update_flow.blocked or not update_idle:
            return
        launching=True
        refresh()
        try:
            load_reconnect_check().show_dialog(window, sys.modules[__name__], reports, user)
        except Exception as exc:
            dialog('Relecture indisponible', str(exc), Gtk.MessageType.ERROR)
        finally:
            launching=False
            refresh()

    reread_button.connect('clicked', open_reread)

    def open_f3_cleanup(*_):
        nonlocal launching
        refresh()
        if update_flow.blocked or not update_idle: return
        request=None
        launching=True; refresh()
        try: request=load_f3_cold().cleanup_dialog(window,sys.modules[__name__],reports,user)
        except Exception as exc: dialog('Nettoyage F3 indisponible',str(exc),Gtk.MessageType.ERROR)
        finally: launching=False; refresh()
        if request: open_eject(preferred=request)

    f3_clean_button.connect('clicked',open_f3_cleanup)

    def open_prepare(*_):
        nonlocal launching
        refresh()
        if update_flow.blocked or not update_idle:
            return
        launching=True
        refresh()
        started=False
        try:
            prep=load_test_volume_prepare()
            engine=sys.modules[__name__]
            prep.power(engine)
            choice=choose_usb_volume('prepare')
            if choice is None:
                return
            request=prep.choose_format(window,engine,choice,user)
            if request is None:
                return
            reports.require_storage()
            audit=str(prep.audit_path(engine,uid,request['operation_id']))
            op=reports.Operation('preparation-volume',request['support']['model'],ident=request['operation_id'])
            op.event('Préparation destructive demandée ; autorisation et contrôles système requis.',
                     detail=dict(request=request,protected_audit=audit))

            def done(ok,message):
                nonlocal launching
                launching=False
                refresh()
                dialog('Volume de test préparé' if ok else 'Préparation non confirmée',message,
                       Gtk.MessageType.INFO if ok else Gtk.MessageType.ERROR)
                return False

            def work():
                ok=False
                detail=dict(request=request,protected_audit=audit)
                message='Préparation non confirmée ; ne pas supposer que le disque est intact.'
                try:
                    result=subprocess.run(['/usr/bin/pkexec','/usr/bin/python3','-I','-B',
                                           str(Path(__file__).resolve()),'--prepare-test-volume',
                                           json.dumps(request,ensure_ascii=True)],
                                          capture_output=True,text=True,errors='replace')
                    # No status inference from an empty stdout or a zero exit alone.
                    try:
                        value=json.loads(result.stdout)
                        if not isinstance(value,dict) or value.get('protocol')!='test-volume-preparation-v1' or value.get('operation_id')!=request['operation_id'] or value.get('disk')!=request['disk']:
                            raise ValueError('Réponse de préparation non concordante.')
                        # The privileged process only wrote to the protected store.
                        # Export each FSCK output under the invoking user's rights.
                        for event in value.get('events', []):
                            if isinstance(event,dict) and isinstance(event.get('tool_archive'),dict):
                                event['tool_archive']=load_tool_output().export_protected(sys.modules[__name__],event['tool_archive'],request['operation_id'])
                        detail['result']=value
                        ok=(result.returncode==0 and value.get('status')=='success' and value.get('ready') is True
                            and all(value.get(k) is True for k in ('partition_created','format_confirmed','sync_confirmed','fsck_clean')))
                        message=value.get('message') or message
                    except (ValueError,TypeError) as exc:
                        detail['response_error']=str(exc)
                        message=(result.stderr or result.stdout or message)[-3000:]
                    detail['returncode']=result.returncode
                    if result.stderr: detail['stderr_tail']=result.stderr[-3000:]
                except Exception as exc:
                    message=str(exc) or message
                try:
                    op.event(message,'success' if ok else 'error',detail=detail)
                    message += '\n\nRapport : '+str(op.report)
                except Exception as exc:
                    message += '\n\nExport du rapport utilisateur non confirmé : '+str(exc)
                message += '\nJournal système protégé (si créé) : '+audit
                if ok:
                    message += '\n\nMonter le volume MAHALTEST dans Disques, puis lancer un nouveau test F3. Aucun résultat de capacité ni d’intégrité n’a été produit.'
                else:
                    message += '\n\nLe disque peut être partiellement modifié. Aucun nouvel essai automatique.'
                GLib.idle_add(done,ok,message)
            threading.Thread(target=work,daemon=True).start()
            started=True
        except Exception as exc:
            dialog('Préparation indisponible',str(exc),Gtk.MessageType.ERROR)
        finally:
            if not started:
                launching=False
                refresh()

    prep_button.connect('clicked',open_prepare)

    def open_eject(*_, preferred=None, task_id=None):
        nonlocal launching, manual_ejecting, manual_ejecting_for
        refresh()
        if update_flow.blocked or not update_idle:
            return
        try:
            if task_id:
                cp = load_checkpoint(user_dir(uid)/task_id) or {}
                preferred = cp.get('disk')
                if not preferred:
                    fail('Identité de cette tâche indisponible ; utilise le bouton sur Nouvelle tâche.')
            candidates = []
            for disk in disks():
                try:
                    check_disk(disk, user)
                    expected = identity(disk)
                    if expected.get('diskseq') and (preferred is None or expected == preferred):
                        candidates.append((disk, expected))
                except (RuntimeError, OSError):
                    continue
            if not candidates:
                fail('Aucun disque USB identifiable disponible.')
            d = Gtk.Dialog(title='Retrait sécurisé USB', transient_for=window, modal=True)
            d.add_button('Annuler', Gtk.ResponseType.CANCEL)
            d.add_button('Continuer', Gtk.ResponseType.OK)
            d.set_default_response(Gtk.ResponseType.CANCEL)
            combo = Gtk.ComboBoxText()
            for disk, _ in candidates:
                combo.append_text(f'{disk["path"]} — {disk.get("model") or "USB"} — {gib(disk["size"])} — {disk.get("serial") or "série indisponible"}')
            combo.set_active(next((i for i, (_, e) in enumerate(candidates) if e == preferred), -1))
            d.get_content_area().pack_start(combo, False, False, 12)
            d.show_all()
            accepted = d.run() == Gtk.ResponseType.OK
            selected = combo.get_active()
            d.destroy()
            if not accepted or selected < 0:
                return
            disk, expected = candidates[selected]
            if not dialog('Éjecter ce disque USB ?',
                          f'{disk["path"]} — {disk.get("model") or "USB"} — {gib(disk["size"])}\n'
                          'Fermez les fichiers ouverts. Les volumes seront démontés normalement, puis le disque mis hors service si possible.',
                          Gtk.MessageType.WARNING, True):
                return
            # Do not place an export on the volume we are about to detach.
            destination = reports.ensure_folders()
            st = destination.stat()
            if any(n['maj:min'] == f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}' for n in walk(disk)):
                fail('Le dossier Mahal se trouve sur ce support.')
            operation = reports.Operation('ejection', expected.get('model'))
            operation.event('Demande de retrait sécurisé.', detail={'disk': expected})
        except Exception as exc:
            dialog('Retrait indisponible', str(exc), Gtk.MessageType.ERROR)
            return
        manual_results.pop(task_id, None)
        manual_ejecting_for = task_id
        manual_ejecting = True
        launching = True
        refresh()
        def done(result, error, export_error):
            nonlocal launching, manual_ejecting
            launching = False
            manual_ejecting = False
            manual_results[task_id] = result or {'status': 'not_confirmed', 'message': error}
            refresh()
            message = SAFE_REMOVE if result and removal_is_current(result) else UNSAFE_REMOVE
            detail = f'{expected["path"]} — {expected.get("model") or "USB"}\n' + (error or '')
            if result:
                detail += '\nConfirmation valable uniquement pour cette éjection, pas après reconnexion.'
            if export_error:
                detail += '\nJournal : ' + export_error
            dialog(message, detail, Gtk.MessageType.INFO if result else Gtk.MessageType.WARNING)
            return False
        def thread():
            result, error, export_error = None, None, None
            tail = []
            try:
                argv = ['/usr/bin/pkexec', '/usr/bin/python3', '-I', '-B',
                        str(Path(__file__).resolve()), '--eject', json.dumps(expected)]
                with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, errors='replace') as proc:
                    for line in proc.stdout:
                        try:
                            data = json.loads(line)
                            if data.get('event') == 'progress':
                                try:
                                    operation.event(data['message'])
                                except Exception as exc:
                                    export_error = str(exc)
                            elif data.get('event') == 'result' and data['removal']['status'] == 'confirmed':
                                result = data['removal']
                        except (ValueError, KeyError, TypeError, AttributeError):
                            tail.append(line.strip())
                            tail = tail[-10:]
                    if proc.wait() or not result:
                        result = None
                        error = '\n'.join(tail) or 'Aucune confirmation du service.'
            except Exception as exc:
                result, error = None, str(exc)
            try:
                operation.event(SAFE_REMOVE if result else UNSAFE_REMOVE + ' ' + str(error),
                                'success' if result else 'error',
                                detail={'disk': expected, 'removal': result or {'status': 'not_confirmed', 'message': error}})
            except Exception as exc:
                export_error = str(exc)
            GLib.idle_add(done, result, error, export_error)
        threading.Thread(target=thread, daemon=True).start()

    eject_button.connect('clicked', lambda *_: open_eject(task_id=selected_id()))


    for mode, b in buttons.items():
        b.connect('clicked', lambda _b, m=mode: start(m))
    def selected_action(action, confirm=False):
        ident = selected_id()
        if not ident:
            return
        if confirm and not dialog('Annuler cette tâche ?',
            f'Tâche {ident[:8]} : les écritures seront synchronisées et les montages démontés si possible, puis Mahal tentera automatiquement le retrait sécurisé. Attends l’autorisation explicite avant de retirer la clé. Les autres tâches continuent.',
            Gtk.MessageType.WARNING, True):
            return
        invoke([action,ident])
    pause.connect('clicked', lambda *_: selected_action('--pause'))
    cancel.connect('clicked', lambda *_: selected_action('--cancel',True))
    clean.connect('clicked', lambda *_: selected_action('--cleanup'))
    priority.connect('clicked', lambda *_: selected_action('--priority'))
    recover_button.connect('clicked', lambda *_: offer_recovery())
    file_diag_button.connect('clicked', offer_file_diagnostic)
    journal_button.connect('clicked', lambda *_: show_journal(selected_job()) if selected_job() else None)
    archived_tabs_button.connect('clicked', show_archived_tabs)
    summary_button.connect('clicked', show_summary)
    notebook.connect('switch-page', lambda *_: GLib.idle_add(refresh_once))
    def refresh_once():
        refresh()
        return False
    def close_window(*_):
        if launching or update_flow.phase in ('installing', 'restart', 'repair'):
            dialog('Action en cours', 'Attends la réponse de systemd ou de la demande d’autorisation avant de fermer.')
            return True
        window.destroy()
        return True

    close.connect('clicked', close_window)
    window.connect('delete-event', close_window)
    window.connect('destroy', lambda *_: Gtk.main_quit())
    window.show_all()
    refresh()
    GLib.timeout_add_seconds(2, refresh)
    GLib.timeout_add_seconds(10, sync_reports)
    sync_reports()
    def startup():
        # Every interrupted task is restored in its own tab by refresh().
        # No recovery dialog or implicit selection starts a job on launch.
        # The existing startup update decision remains unchanged.
        refresh()
        if not update_idle:
            update_flow.defer()
            refresh()
        check_updates(True)
        return False
    GLib.idle_add(startup)
    Gtk.main()
    return restart_required


def self_test():
    """Unit tests using temporary folders only. No disks, mounts, sudo or systemd."""
    import unittest
    from unittest.mock import patch, Mock

    module = sys.modules[__name__]

    class Report:
        def __init__(self):
            self.state = {'phase': 2, 'percent': 0, 'message': ''}
            self.events = []
            self.metrics = SessionMetrics()
            self.verification_events = []

        def verification_issue(self, event):
            self.verification_events.append(json.loads(json.dumps(event)))

        def emit(self, phase, percent, message, **kw):
            self.state.update(phase=phase, percent=percent, message=message, **kw)
            self.events.append(dict(self.state))

    class Batch:
        def __init__(self):
            self.flushes = 0
        def check_mount(self):
            pass
        def add(self, n):
            pass
        def flush(self, reason='explicit'):
            self.flushes += 1

    class Tests(unittest.TestCase):
        def setUp(self):
            self.temp = tempfile.TemporaryDirectory(prefix='thorinux-v2-test-')
            self.addCleanup(self.temp.cleanup)
            self.root = Path(self.temp.name)
            self.power_root = self.root / 'power-supply'
            self.power_root.mkdir()
            power_patch = patch.object(module, 'POWER_SUPPLY', self.power_root)
            power_patch.start()
            self.addCleanup(power_patch.stop)
            self.real_report_storage=require_report_storage
            for name in ('require_system_storage','require_report_storage','require_job_storage'):
                p=patch.object(module,name);p.start();self.addCleanup(p.stop)
            # Supervisor command tests use synthetic requests and mock the root
            # receipt session; the actual one-shot socket is tested separately.
            incidents=load_incidents()
            def fake_receipt(engine,uid,gid,profile,expected,argv,fds,**kw):
                return subprocess.run(argv,pass_fds=fds,check=False).returncode
            p=patch.object(incidents,'run',side_effect=fake_receipt);self.incident_run=p.start();self.addCleanup(p.stop)
            p=patch.object(incidents,'volume_selection',return_value=({'path':'/dev/sdz'},dict(uuid='test')));self.incident_volume=p.start();self.addCleanup(p.stop)
            self.src = self.root / 'src'
            self.dst = self.root / 'dst'
            self.src.mkdir()
            self.dst.mkdir()
            self.put(self.src, 'efi/boot/bootx64.efi', b'EFI')
            self.put(self.src, 'sources/boot.wim', b'WIM')
            self.put(self.src, 'SMS/valid.dat', b'valid')
            self.put(self.src, 'SMS/corrupt.dat', b'ABCDE')
            self.put(self.src, 'SMS/partial.dat', b'partial complete')
            self.put(self.src, 'SMS/missing.dat', b'missing')
            self.put(self.src, 'SMS/empty.dat', b'')
            (self.src / 'emptydir').mkdir()
            self.dirs, self.files = inventory(self.src)
            self.guard = Mock()
            self.report = Report()
            self.batch = Batch()
            self.batch.metrics = self.report.metrics

        @staticmethod
        def put(root, rel, data):
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            return path

        def copy(self, resume=False, guard=None):
            stage_copy(self.src, self.dst, self.dirs, self.files, guard or self.guard,
                       self.report, self.batch, resume)

        def verify(self):
            stage_verify(self.src, self.dst, self.dirs, self.files, self.guard, self.report)

        def scheduler_rows(self, *, paused=(False,False), manual=(False,False)):
            return [dict(id=str(i),started=i,manual=manual[i],cancel=False,terminal=False,paused=paused[i]) for i in range(2)]

        def test_parallel_normal_memory_runs_both(self):
            decision,reasons=schedule_policy(self.scheduler_rows(),4*2**30,0,{},None,0)
            self.assertEqual(decision['level'],'normal')
            self.assertEqual(reasons,{'0':'run','1':'run'})

        def test_parallel_low_memory_waits_for_safe_ack(self):
            rows=self.scheduler_rows()
            decision,reasons=schedule_policy(rows,2**30,0,{},None,0)
            self.assertEqual(decision['winner'],'0')
            self.assertEqual(reasons,{'0':'handover','1':'priority'})
            rows[1]['paused']=True
            self.assertEqual(schedule_policy(rows,2**30,0,decision,None,2)[1],{'0':'run','1':'priority'})

        def test_parallel_priority_change_waits_for_old_winner(self):
            rows=self.scheduler_rows(paused=(False,True))
            decision,reasons=schedule_policy(rows,2**30,0,{},'1',0)
            self.assertEqual(decision['winner'],'1')
            self.assertEqual(reasons,{'0':'priority','1':'handover'})
            rows[0]['paused']=True
            self.assertEqual(schedule_policy(rows,2**30,0,decision,'1',2)[1],{'0':'priority','1':'run'})

        def test_parallel_manual_pause_never_overridden(self):
            rows=self.scheduler_rows(paused=(True,False),manual=(True,False))
            self.assertEqual(schedule_policy(rows,2**30,0,{},'0',0)[1],{'0':'manual','1':'run'})
            self.assertEqual(schedule_policy(rows,4*2**30,0,{},'0',0)[1],{'0':'manual','1':'run'})

        def test_parallel_critical_pauses_all_and_hysteresis(self):
            rows=self.scheduler_rows(paused=(True,True))
            decision,reasons=schedule_policy(rows,256*2**20,0,{},'1',0)
            self.assertEqual(reasons,{'0':'critical','1':'critical'})
            self.assertEqual(schedule_policy(rows,640*2**20,0,decision,'1',2)[0]['level'],'critical')
            for moment in (3,5,7):
                decision,reasons=schedule_policy(rows,4*2**30,0,decision,'1',moment)
                self.assertEqual(decision['level'],'critical')
            decision,reasons=schedule_policy(rows,4*2**30,0,decision,'1',9)
            self.assertEqual(decision['level'],'limited')
            self.assertEqual(reasons,{'0':'priority','1':'run'})
            for moment in (11,13,15):
                decision,reasons=schedule_policy(rows,4*2**30,0,decision,'1',moment)
            self.assertEqual(decision['level'],'normal')

        def test_parallel_psi_high_with_ram_is_observation(self):
            decision,reasons=schedule_policy(self.scheduler_rows(),8*2**30,12,{},None,0)
            self.assertEqual(decision['level'],'normal')
            self.assertEqual(decision['memory_cause'],'psi-high-with-ram')
            self.assertEqual(reasons,{'0':'run','1':'run'})

        def test_parallel_oldest_after_cancel(self):
            rows=self.scheduler_rows(paused=(True,True)); rows[0]['cancel']=True
            self.assertEqual(schedule_policy(rows,2**30,0,{},None,0)[0]['winner'],'1')

        def test_memory_psi_parser_units_and_resources(self):
            p = parse_psi('some avg10=18.40 avg60=2.50 avg300=0.1 total=123456\nfull avg10=16.96 avg60=1.2 avg300=0.0 total=7890\n')
            self.assertEqual(p['some_avg10'],18.4)
            self.assertEqual(p['full_avg10'],16.96)
            self.assertEqual(p['full_total'],7890)
            self.assertEqual(memory_pressure(p),16.96)
            self.assertEqual(parse_psi('full avg10=nan avg60=101 avg300=-1 total=-2\nsome avg10=bad'),{})
            self.assertIsNone(memory_pressure({}))
            with self.assertRaises(ValueError): psi_snapshot('../meminfo')

        def test_memory_psi_high_ram_carrefour_no_pause(self):
            rows=self.scheduler_rows(); prev={}
            sample={'total_bytes':13*2**30,'dirty_bytes':2**30,'writeback_bytes':512*2**20,'psi_io':{'full_avg10':89.}}
            for i in range(0,21):
                prev,reasons=schedule_policy(rows,int(9.87*2**30),19.22,prev,None,i,sample=sample)
                self.assertEqual(prev['level'],'normal')
                self.assertEqual(prev['memory_cause'],'psi-high-with-ram')
                self.assertEqual(reasons,{'0':'run','1':'run'})

        def test_memory_psi_sustained_low_reserve(self):
            prev={}; available=2**30; rows=self.scheduler_rows(paused=(True,True))
            for i in range(7):
                prev,reasons=schedule_policy(rows,available,15.,prev,None,i)
                self.assertEqual(prev['level'],'critical' if i==6 else 'limited')
            self.assertEqual(prev['memory_cause'],'sustained-psi-low-reserve')
            self.assertEqual(reasons,{'0':'critical','1':'critical'})

        def test_memory_rapid_concurrent_checks_do_not_advance_dwell(self):
            prev={}
            for i in range(100):
                prev=memory_policy(2**30,12.,prev,10+i/1000)
                self.assertNotEqual(prev['level'],'critical')
            self.assertEqual(prev['severe_since'],10)

        def test_memory_interrupted_signal_resets_dwell(self):
            prev=memory_policy(2**30,12.,{},0)
            prev=memory_policy(2**30,0.,prev,3)
            prev=memory_policy(2**30,12.,prev,4)
            prev=memory_policy(2**30,12.,prev,7)
            self.assertNotEqual(prev['level'],'critical')
            self.assertEqual(prev['severe_since'],4)

        def test_memory_gap_does_not_confirm_pressure(self):
            prev=memory_policy(2**30,15.,{},0)
            prev=memory_policy(2**30,15.,prev,10)
            self.assertNotEqual(prev['level'],'critical')
            self.assertEqual(prev['severe_since'],10)

        def test_memory_absolute_floor_without_psi_or_swap(self):
            prev=memory_policy(511*2**20,None,{},0,sample={'swap_free_bytes':32*2**30})
            self.assertEqual(prev['level'],'critical')
            self.assertEqual(prev['memory_cause'],'absolute-low')
            self.assertEqual(memory_policy(512*2**20,None,{},0)['level'],'limited')

        def test_memory_missing_ram_not_assumed_safe(self):
            for a in (None,True,-1,'bad'):
                self.assertEqual(memory_policy(a,0,{},0)['memory_cause'],'memory-unavailable')
            self.assertEqual(memory_policy(4*2**30,None,{},0)['memory_cause'],'psi-unavailable')

        def test_memory_critical_recovery_gap_restarts_hold(self):
            prev=memory_policy(100*2**20,0,{},0)
            prev=memory_policy(8*2**30,0,prev,1)
            self.assertEqual(prev['level'],'critical')
            prev=memory_policy(8*2**30,0,prev,20)
            self.assertEqual(prev['level'],'critical')
            self.assertEqual(prev['healthy_since'],20)

        def test_memory_io_and_dirty_not_a_pause_trigger(self):
            sample={'total_bytes':16*2**30,'dirty_bytes':8*2**30,'writeback_bytes':4*2**30,
                    'psi_io':{'some_avg10':99,'full_avg10':90},'swap_pages':{'pswpin':10000,'pswpout':100000}}
            d,reasons=schedule_policy(self.scheduler_rows(),8*2**30,0,{},None,0,sample=sample)
            self.assertEqual(d['level'],'normal')
            self.assertEqual(reasons,{'0':'run','1':'run'})

        def test_memory_parallel_admission_uses_same_correlation(self):
            self.assertTrue(parallel_memory_ok({'MemAvailable':10*2**30,'MemTotal':13*2**30},19.22))
            self.assertFalse(parallel_memory_ok({'MemAvailable':2**30,'MemTotal':13*2**30},19.22))
            self.assertFalse(parallel_memory_ok({'MemAvailable':700*2**20},0))
            self.assertFalse(parallel_memory_ok({'MemAvailable':10*2**30},None))
            self.assertFalse(parallel_memory_ok({},0))

        def test_memory_pressure_band_bounded(self):
            self.assertEqual(pressure_band(None),PARALLEL_RECOVER)
            self.assertEqual(pressure_band(4*2**30),PARALLEL_RECOVER)
            self.assertEqual(pressure_band(64*2**30),4*2**30)

        def test_memory_snapshot_retains_separate_psi_swap_and_writeback(self):
            mem={'MemTotal':16*2**30,'MemAvailable':10*2**30,'Dirty':256*2**20,'Writeback':123,'SwapTotal':1000,'SwapFree':500}
            with patch.object(module,'meminfo',return_value=mem),patch.object(module,'psi_snapshot',side_effect=lambda r:{'some_avg10':18,'full_avg10':3 if r=='memory' else 70}),patch.object(module,'swap_activity',return_value={'pswpin':12,'pswpout':45}),patch.object(module,'current_cgroup_memory',return_value={'memory.current':1234}):
                s=memory_snapshot()
            self.assertEqual(s['psi_full_avg10'],3)
            self.assertEqual(s['psi_io']['full_avg10'],70)
            self.assertEqual(s['dirty_bytes'],256*2**20)
            self.assertEqual(s['writeback_bytes'],123)
            self.assertEqual(s['swap_pages'],{'pswpin':12,'pswpout':45})
            self.assertEqual(s['service_cgroup'],{'memory.current':1234})
            self.assertIn('PSI I/O',memory_context_text(s))

        def test_memory_guard_transition_no_pause_with_high_ram(self):
            g=Guard(self.root,self.report); flush=Mock()
            m={'MemAvailable':10*2**30,'MemTotal':13*2**30}
            with patch.object(module,'meminfo',return_value=m),patch.object(module,'memory_pressure',return_value=19.22):
                g.check(flush,force=True); g.check(flush,force=True)
            flush.assert_not_called()
            self.assertEqual(self.report.state['memory_events'][0]['cause'],'psi-high-with-ram')
            self.assertEqual(self.report.state['memory_event_count'],1)
            self.assertEqual(self.report.state['memory_last']['available_bytes'],m['MemAvailable'])

        def test_memory_reporter_event_preserves_paused_status(self):
            fake=Mock(); fake.state=dict(phase=2,percent=47,status='paused',message='Pause mémoire')
            Reporter.memory_event(fake,dict(message='Observation mémoire'))
            fake.emit.assert_called_once_with(2,47,'Pause mémoire',status='paused',force=True,journal_message='Observation mémoire')

        def test_memory_swap_delta_cumulative_not_bytes(self):
            g=Guard(self.root,self.report)
            a=dict(sampled_monotonic=10,swap_pages={'pswpin':100,'pswpout':200},policy={'memory_cause':'normal'})
            b=dict(sampled_monotonic=12,swap_pages={'pswpin':105,'pswpout':10},policy={'memory_cause':'normal'})
            g.record_memory(a,'run'); g.record_memory(b,'run')
            self.assertEqual(self.report.state['memory_last']['swap_delta_pages'],{'pswpin':5})
            self.assertEqual(self.report.state['memory_last']['swap_delta_seconds'],2)
            self.assertEqual(self.report.state['memory_event_count'],1)

        def test_memory_single_task_limited_not_paused(self):
            g=Guard(self.root,self.report); flush=Mock()
            with patch.object(module,'meminfo',return_value={'MemAvailable':2**30}),patch.object(module,'memory_pressure',return_value=0.):
                g.check(flush,force=True)
            flush.assert_not_called()
            self.assertEqual(self.report.state['memory_last']['policy']['level'],'limited')

        def test_memory_guard_sync_error_no_pause_ack(self):
            g=Guard(self.root,self.report);g.coordinated=True
            flush=Mock(side_effect=RuntimeError('E/S'))
            with patch.object(module,'coordinated_reason',return_value='critical'),patch.object(module,'acknowledge_pause') as ack:
                with self.assertRaisesRegex(RuntimeError,'E/S'):g.check_coordinated(flush)
            ack.assert_not_called()
            self.assertFalse(any(x.get('status')=='paused' for x in self.report.events))

        def test_parallel_disk_conflict_replug_and_alias(self):
            d={'path':'/dev/sdb','major_minor':'8:16','sysfs':'/a','diskseq':'3','serial':'s'}
            self.assertTrue(disk_conflict(d,dict(d,path='/dev/sdc',major_minor='8:32',sysfs='/b',diskseq='4')))
            self.assertTrue(disk_conflict(d,{'path':'/dev/sdb','diskseq':'5'}))
            self.assertFalse(disk_conflict(d,{'path':'/dev/sdc','major_minor':'8:32','sysfs':'/b','diskseq':'5','serial':'t'}))

        def test_parallel_update_blocks_even_if_first_unit_finished(self):
            rows=[dict(id='a'*32,uid=1000,unit=UNIT_PREFIX+'a'*32+'.service',started=1),dict(id='b'*32,uid=1000,unit=UNIT_PREFIX+'b'*32+'.service',started=2)]
            with patch.object(module,'registry_entries',return_value=rows),patch.object(module,'unit_state',side_effect=lambda u:'active' if 'b'*32 in u else 'inactive'),patch.object(module,'legacy_busy',return_value=False):
                with self.assertRaisesRegex(RuntimeError,'active'):
                    ensure_idle()

        def parallel_fixture(self):
            base=self.root/'registry';base.mkdir(); uid=1000; folder=base/str(uid);folder.mkdir()
            d1=dict(path='/dev/sdb',major_minor='8:16',sysfs='/one',diskseq='10',serial='one')
            d2=dict(path='/dev/sdc',major_minor='8:32',sysfs='/two',diskseq='11',serial='two')
            ids=['a'*32,'b'*32]; rows=[]
            for i,ident in enumerate(ids):
                job=folder/ident;job.mkdir()
                unit=UNIT_PREFIX+ident+'.service';rows.append(dict(id=ident,uid=uid,unit=unit,started=i))
                atomic_json(job/'config.json',dict(uid=uid,unit=unit,disk=[d1,d2][i]))
                atomic_json(job/'state.json',dict(phase=2,status='paused',unit=unit))
            atomic_json(base/'active-tasks.json',dict(schema=1,tasks=rows))
            return base,uid,d1,d2,ids,rows

        def test_parallel_registry_and_safe_admission(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',side_effect=lambda u:'active' if ids[0] in u else 'inactive'),patch.object(module,'meminfo',return_value={'MemAvailable':4*2**30}),patch.object(module,'memory_pressure',return_value=0),patch.object(module,'usb_parent',side_effect=lambda d:d['sysfs']),patch.object(module,'parallel_sources'),patch.object(module,'no_active_swap'):
                self.assertEqual(registry_entries(),rows)
                self.assertEqual(admit_task({'uid':uid,'disk':d2},{}),rows[:1])
                with self.assertRaisesRegex(RuntimeError,'réservée'):
                    admit_task({'uid':uid,'disk':d1},{})

        def test_parallel_refuse_same_physical_usb(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',side_effect=lambda u:'active' if ids[0] in u else 'inactive'),patch.object(module,'meminfo',return_value={'MemAvailable':4*2**30}),patch.object(module,'memory_pressure',return_value=0),patch.object(module,'usb_parent',return_value='/same'),patch.object(module,'parallel_sources'):
                with self.assertRaisesRegex(RuntimeError,'physique'):
                    admit_task({'uid':uid,'disk':d2},{})

        def test_parallel_limit_and_other_user(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',return_value='active'),patch.object(module,'meminfo',return_value={'MemAvailable':4*2**30}),patch.object(module,'memory_pressure',return_value=0):
                with self.assertRaisesRegex(RuntimeError,'Deux tâches'):
                    admit_task({'uid':uid,'disk':d2},{})
                with self.assertRaisesRegex(RuntimeError,'session'):
                    admit_task({'uid':uid+1,'disk':d2},{})

        def test_parallel_no_admission_without_metrics(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',side_effect=lambda u:'active' if ids[0] in u else 'inactive'),patch.object(module,'meminfo',return_value={}),patch.object(module,'memory_pressure',return_value=None):
                with self.assertRaisesRegex(RuntimeError,'indisponibles'):
                    admit_task({'uid':uid,'disk':d2},{})

        def test_parallel_unknown_unit_blocks_launch(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',return_value='unknown'):
                with self.assertRaisesRegex(RuntimeError,'indéterminé'):
                    admit_task({'uid':uid,'disk':d2},{})

        def test_parallel_grant_prevents_stale_pause_ack(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',return_value='active'),patch.object(module,'boot_id',return_value='testboot'):
                a,b=(user_dir(uid)/i for i in ids)
                self.assertEqual(coordinated_reason(a,2**30,0),'run')
                # State.json still says paused, but a owns an execution grant.
                atomic_json(base/'priority.json',{'id':b.name})
                self.assertEqual(coordinated_reason(b,2**30,0),'handover')
                self.assertEqual(coordinated_reason(a,2**30,0),'priority')
                acknowledge_pause(a.name)
                self.assertEqual(coordinated_reason(b,2**30,0),'run')

        def test_parallel_targeted_controls_do_not_touch_latest(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',return_value='active'):
                a,b=(user_dir(uid)/i for i in ids)
                (user_dir(uid)/'latest').write_text(b.name)
                control_locked('pause',uid,a.name)
                self.assertTrue((a/'pause').exists());self.assertFalse((b/'pause').exists())
                control_locked('cancel',uid,a.name)
                self.assertTrue((a/'cancel').exists());self.assertFalse((b/'cancel').exists())
                control_locked('priority',uid,b.name)
                self.assertEqual(preferred_task(),b.name)

        def test_parallel_no_implicit_latest_control_with_two_tasks(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base),patch.object(module,'unit_state',return_value='active'):
                with self.assertRaisesRegex(RuntimeError,'identifiant explicite'):
                    control_locked('cancel',uid)
                self.assertFalse(any((user_dir(uid)/i/'cancel').exists() for i in ids))

        def test_parallel_tab_inventory_retains_both_reserved_ids(self):
            base,uid,d1,d2,ids,rows=self.parallel_fixture()
            with patch.object(module,'BASE',base):
                self.assertEqual({p.name for p in user_jobs(uid,recent=0)},set(ids))

        def test_parallel_pause_metrics_exclude_acknowledged_wait(self):
            now=[0.0];m=SessionMetrics(clock=lambda:now[0],wall=lambda:0.0)
            now[0]=2;m.mark_pause('priority');now[0]=8
            self.assertEqual(m.snapshot()['pause_seconds'],6)
            m.mark_pause();now[0]=10;m.finish()
            self.assertEqual(m.snapshot()['elapsed_excluding_pauses_seconds'],4)

        def test_parallel_guard_flushes_before_ack(self):
            guard=Guard(self.root,self.report); guard.coordinated=True
            events=[]
            def emit(*args,**kw):
                events.append('paused' if kw.get('status')=='paused' else 'running')
            with patch.object(module,'coordinated_reason',side_effect=['priority','run']),patch.object(module,'acknowledge_pause',side_effect=lambda _:events.append('ack')),patch.object(module,'meminfo',return_value={'MemAvailable':2**30}),patch.object(module,'memory_pressure',return_value=0),patch.object(self.report,'emit',side_effect=emit),patch.object(time,'sleep'):
                guard.check_coordinated(lambda:events.append('flush'))
            self.assertEqual(events,['flush','paused','ack','running'])

        def test_cleanup_mountinfo_exact_and_nested(self):
            lines = (r'1 0 7:0 / /task\040one/iso ro - iso9660 /dev/loop0 ro' + '\n' +
                     r'2 1 7:1 / /task\040one/iso/nested ro - ext4 /dev/loop1 ro' + '\n' +
                     r'3 0 7:2 / /task\040one/isotope ro - ext4 /dev/loop2 ro')
            self.assertEqual(mount_entries(Path('/task one/iso'), lines),
                             [{'path':'/task one/iso','device':'7:0'},
                              {'path':'/task one/iso/nested','device':'7:1'}])

        def test_cleanup_normal_unmount_and_remove_empty_dirs(self):
            job=self.root/'job'; job.mkdir(); (job/'iso').mkdir(); (job/'usb').mkdir()
            active = {str(job/'iso'): [{'path':str(job/'iso'),'device':'7:0'}]}
            with patch.object(module,'mount_entries',side_effect=lambda p:active.get(str(p), [])), \
                    patch.object(module,'cmd',side_effect=lambda *a: active.pop(str(a[-1]))) as command:
                self.assertEqual(unmount_owned(job),[])
            command.assert_called_once_with('umount','--',job/'iso')
            self.assertFalse((job/'iso').exists()); self.assertFalse((job/'usb').exists())

        def test_cleanup_refuses_nested_mounts(self):
            job=self.root/'job'; job.mkdir(); (job/'iso').mkdir()
            nested = [{'path':str(job/'iso/nested'),'device':'7:0'}]
            with patch.object(module,'mount_entries',side_effect=lambda p:nested if p.name=='iso' else []), \
                    patch.object(module,'cmd') as command:
                self.assertTrue(unmount_owned(job))
            command.assert_not_called(); self.assertTrue((job/'iso').exists())

        def test_cleanup_refuses_residual_mount(self):
            job=self.root/'job'; job.mkdir(); (job/'iso').mkdir()
            mounted = [{'path':str(job/'iso'),'device':'7:0'}]
            with patch.object(module,'mount_entries',side_effect=lambda p:mounted if p.name=='iso' else []), \
                    patch.object(module,'cmd') as command:
                self.assertIn('résiduel',unmount_owned(job)[0])
            command.assert_called_once(); self.assertTrue((job/'iso').exists())

        def test_cleanup_never_recurses_into_nonempty_dir(self):
            job=self.root/'job'; job.mkdir(); (job/'usb').mkdir()
            data=job/'usb'/'unexpected'; data.write_bytes(b'preserve')
            with patch.object(module,'mount_entries',return_value=[]), patch.object(module,'cmd') as command:
                self.assertTrue(unmount_owned(job))
            command.assert_not_called(); self.assertEqual(data.read_bytes(),b'preserve')

        def cleanup_loop(self, device='7:0', seq='123'):
            return {'device':device,'diskseq':seq,'name':'/dev/loop0','autoclear':True}

        def cleanup_record(self, baseline, mounted, boot=None):
            job=self.root/'job'; job.mkdir()
            atomic_json(job/'resources.json',{'schema':1,'boot_id':boot or boot_id(),
                        'iso_identity':[os.makedev(8,1),123,42,0],
                        'baseline':baseline,'mounted':mounted})
            return job

        def test_cleanup_loop_inventory_matches_backing_inode_and_device(self):
            rows=[{'name':'/dev/loop0','maj:min':'7:0','back-ino':123,'back-maj:min':'8:1','autoclear':True},
                  {'name':'/dev/loop1','maj:min':'7:1','back-ino':123,'back-maj:min':'8:2','autoclear':False},
                  {'name':'/dev/loop2','maj:min':'7:2','back-ino':124,'back-maj:min':'8:1','autoclear':False}]
            with patch.object(subprocess,'run',return_value=Mock(returncode=0,stdout=json.dumps({'loopdevices':rows}))) as run, \
                    patch.object(module,'optional_text',return_value='123'):
                self.assertEqual(loop_inventory([os.makedev(8,1),123,42,0]),[self.cleanup_loop()])
            self.assertIn('--list',run.call_args.args[0]); self.assertNotIn('--detach',run.call_args.args[0])

        def test_cleanup_tracks_loop_before_and_after(self):
            job=self.root/'job'; job.mkdir()
            loop=self.cleanup_loop()
            with patch.object(module,'loop_inventory',side_effect=[[],[loop]]), \
                    patch.object(module,'mount_entries',return_value=[{'path':str(job/'iso'),'device':'7:0'}]):
                record=record_loop_before(job,[os.makedev(8,1),123,42,0])
                record_loop_after(job,record)
            saved=read_json(job/'resources.json')
            self.assertEqual(saved['baseline'],[]); self.assertEqual(saved['mounted'],loop)

        def test_cleanup_loop_released(self):
            job=self.cleanup_record([],self.cleanup_loop())
            with patch.object(module,'loop_inventory',return_value=[]):
                self.assertEqual(check_loop_release(job,0)['status'],'released')

        def test_cleanup_shared_loop_preserved(self):
            loop=self.cleanup_loop(); job=self.cleanup_record([loop],loop)
            with self.cleanup_mount_table(''), \
                    patch.object(module,'loop_inventory',return_value=[loop]), \
                    patch.object(module,'cmd') as command:
                self.assertEqual(check_loop_release(job,0)['status'],'shared')
            command.assert_not_called()

        @staticmethod
        def cleanup_mount_table(text):
            # The fake loop number can exist on the host (e.g. a Snap mount).
            # Supply a complete synthetic mount table for both mount queries;
            # leave job JSON and all other file reads untouched.
            read_text = Path.read_text
            def fake(path, *args, **kwargs):
                if path == Path('/proc/self/mountinfo'):
                    return text
                return read_text(path, *args, **kwargs)
            return patch.object(Path, 'read_text', autospec=True, side_effect=fake)

        def test_cleanup_remaining_loop_not_detached(self):
            loop=self.cleanup_loop(); job=self.cleanup_record([],loop)
            table = '10 1 7:10 / /snap/unrelated/1 ro - squashfs /dev/loop10 ro\n'
            with self.cleanup_mount_table(table), \
                    patch.object(module,'loop_inventory',return_value=[loop]), \
                    patch.object(module,'cmd') as command:
                result=check_loop_release(job,0)
            self.assertEqual(result['status'],'remaining'); self.assertEqual(result['remaining'],[loop]); command.assert_not_called()

        def test_cleanup_new_loop_shared_with_another_mount(self):
            loop=self.cleanup_loop(); job=self.cleanup_record([],loop)
            table = '10 1 7:0 / /snap/shared/1 ro - squashfs /dev/loop0 ro\n'
            with self.cleanup_mount_table(table), \
                    patch.object(module,'loop_inventory',return_value=[loop]), \
                    patch.object(module,'cmd') as command:
                result=check_loop_release(job,0)
            self.assertEqual(result['status'],'shared'); self.assertEqual(result['loop'],loop); command.assert_not_called()

        def test_cleanup_unobserved_and_unknown_are_not_confirmed(self):
            job=self.cleanup_record([],None)
            with patch.object(module,'loop_inventory',return_value=[]):
                self.assertEqual(check_loop_release(job,0)['status'],'not_observed')
            with patch.object(module,'loop_inventory',side_effect=RuntimeError('unavailable')):
                self.assertEqual(check_loop_release(job,0)['status'],'unknown')

        def test_cleanup_previous_boot_no_detach(self):
            job=self.cleanup_record([],self.cleanup_loop(),boot='previous')
            with patch.object(module,'loop_inventory') as inventory_mock:
                self.assertEqual(check_loop_release(job,0)['status'],'released_by_reboot')
            inventory_mock.assert_not_called()

        def test_cleanup_temps_preserve_reports_and_checkpoints(self):
            job=self.root/'job'; job.mkdir(mode=0o700)
            keep=['state.json','recovery.json','operations.log','io-samples.jsonl','resources.json','worker.py','cancel','unrelated.tmp']
            for name in keep+['.state-abcdefgh','.io-12345678']:
                (job/name).write_bytes(b'data')
            result=clean_atomic_temps(job,owner=os.getuid())
            self.assertEqual(set(result['removed']),{'.state-abcdefgh','.io-12345678'})
            self.assertFalse(result['errors']); self.assertEqual(set(os.listdir(job)),set(keep))

        def test_cleanup_temps_refuse_symlink_hardlink_and_live_monitor(self):
            job=self.root/'job'; job.mkdir(mode=0o700)
            data=self.root/'data'; data.write_bytes(b'data')
            (job/'.state-abcdefgh').symlink_to(data)
            os.link(data,job/'.state-12345678')
            (job/'.io-12345678').write_bytes(b'live')
            result=clean_atomic_temps(job,owner=os.getuid(),monitor_stopped=False)
            self.assertEqual(len(result['errors']),3); self.assertFalse(result['removed'])
            self.assertEqual(data.read_bytes(),b'data'); self.assertEqual(len(os.listdir(job)),3)

        def test_cleanup_temps_refuses_unprotected_directory(self):
            job=self.root/'job'; job.mkdir(); job.chmod(0o777)
            temp=job/'.state-abcdefgh'; temp.write_bytes(b'data')
            result=clean_atomic_temps(job,owner=os.getuid())
            self.assertTrue(result['errors']); self.assertTrue(temp.exists())

        def test_cleanup_status_independent_of_integrity(self):
            job=self.root/'job'; job.mkdir()
            with patch.object(module,'check_loop_release',return_value={'status':'released','message':'ok'}), \
                    patch.object(module,'clean_atomic_temps',return_value={'removed':[],'errors':[]}):
                self.assertEqual(cleanup_result(job,[])['status'],'confirmed')
                self.assertEqual(cleanup_result(job,['mount'])['status'],'not_confirmed')
                self.assertEqual(cleanup_result(job,[],False)['status'],'not_confirmed')
            with patch.object(module,'check_loop_release',return_value={'status':'unknown','message':'unknown'}), \
                    patch.object(module,'clean_atomic_temps',return_value={'removed':[],'errors':[]}):
                self.assertEqual(cleanup_result(job,[])['status'],'not_confirmed')

        def test_capacity_estimate_uses_logical_content_and_margin(self):
            c = capacity_estimate(8*2**30, [Path('d')], [(Path('d/f'), 3*2**30)], 2*2**30)
            self.assertEqual(c['logical_bytes'], 3*2**30)
            self.assertEqual(c['iso_bytes'], 2*2**30)
            self.assertGreaterEqual(c['margin_bytes'], 64*2**20+2*65536)
            self.assertTrue(c['sufficient'])

        def test_capacity_refuses_before_write_and_reports(self):
            disk = {'size': 2**30}
            with self.assertRaisesRegex(RuntimeError,'Capacité USB insuffisante avant'):
                capacity_preflight(disk, [], [(Path('f'),2**30)], 2**30, self.report)
            self.assertFalse(self.report.metrics.metadata['capacity_preflight']['sufficient'])
            self.assertIn('aucune écriture USB', self.report.events[-1]['message'])

        def test_capacity_perform_stops_before_partition_and_mkfs(self):
            iso = self.root / 'small.iso'
            iso.write_bytes(b'ISO')
            job = self.root / 'job'; job.mkdir()
            cp, disk, part, _ = self.recovery_fixture()
            disk['size'] = 2**30
            config = {'mode':'create','disk':cp['disk'],'iso':str(iso),
                      'iso_identity':source_identity(iso),'gid':os.getgid()}
            with patch.object(module,'ensure_selected',return_value=(disk,part,'test')), \
                    patch.object(module,'inventory',return_value=([],[(Path('file'),2**30)])), \
                    patch.object(module,'loop_inventory',return_value=[]), \
                    patch.object(module,'mount_entries',return_value=[]), \
                    patch.object(os,'fchown'), \
                    patch.object(module,'cmd') as command, patch.object(module,'run_wim_verify') as wim:
                with self.assertRaisesRegex(RuntimeError,'Capacité USB insuffisante avant'):
                    perform(job,config,self.report,self.guard)
                wim.assert_not_called()
                self.assertEqual([call.args[0] for call in command.call_args_list],['mount'])
                self.assertIn('loop,ro',command.call_args.args[2])

        def test_monitor_labels_synchronisations_and_pauses(self):
            reporter = Reporter(self.root, {'gid':os.getgid(),'unit':'test','mode':'create','iso':'test.iso','disk':{'path':'/dev/test'}})
            reporter.metrics=SessionMetrics()
            reporter.metrics.switch('copy')
            self.assertEqual(reporter.monitor_phase(),('copy',False))
            with reporter.metrics.sync():
                self.assertEqual(reporter.monitor_phase(),('sync_periodic',False))
            reporter.metrics.final_sync_active=True
            self.assertEqual(reporter.monitor_phase(),('sync_final',False))
            reporter.metrics.final_sync_active=False
            reporter.state['status']='paused'
            self.assertEqual(reporter.monitor_phase(),('copy',True))

        def test_capacity_accounts_large_fat_tables(self):
            c = capacity_estimate(2*2**40, [], [(Path('f'),1)], 1)
            self.assertGreater(c['margin_bytes'],64*2**20)
            self.assertGreater(c['spare_bytes'],0)

        def test_metrics_exact_create_and_verify(self):
            self.copy()
            self.verify()
            self.report.metrics.finish()
            m = self.report.metrics.snapshot()
            total = sum(size for _, size in self.files)
            self.assertEqual(m['counts']['written_bytes'], total)
            self.assertEqual(m['counts']['copied_files'], len(self.files))
            self.assertEqual(m['counts']['verified_bytes'], total)
            self.assertEqual(m['counts']['source_read_bytes'], total)
            self.assertEqual(m['counts']['target_read_bytes'], total)
            self.assertEqual(m['counts']['verified_files'], len(self.files))
            self.assertTrue(m['final_sync_success'])
            self.assertIsNotNone(m['final_sync_seconds'])
            self.assertIsNotNone(m['ended'])
            self.assertAlmostEqual(sum(m['phases_seconds'].values()), m['elapsed_seconds'])

        def test_metrics_resume_counts(self):
            self.put(self.dst, 'SMS/valid.dat', b'valid')
            self.put(self.dst, 'SMS/corrupt.dat', b'XXXXX')
            self.put(self.dst, 'SMS/partial.dat', b'partial')
            self.copy(True)
            m = self.report.metrics.snapshot()
            c = m['counts']
            self.assertEqual(c['retained_bytes'], 5)
            self.assertEqual(c['retained_files'], 1)
            self.assertEqual(c['resume_divergent_files'], 2)
            self.assertEqual(c['resume_missing_files'], len(self.files)-3)
            self.assertEqual(c['written_bytes'], sum(n for _, n in self.files)-5)
            self.assertEqual(m['metadata']['planned_files'], len(self.files)-1)

        def test_metrics_monotonic_and_sync_subset(self):
            clock = [0.0]; wall = [1000.0]
            m = SessionMetrics(lambda: clock[0], lambda: wall[0])
            clock[0] = 4; m.switch('copy')
            clock[0] = 5
            with m.sync():
                clock[0] = 7
            clock[0] = 10
            m.counts['written_bytes'] = 600
            m.switch('verify')
            clock[0] = 12
            m.counts['verified_bytes'] = 600
            wall[0] = 900
            m.finish()
            clock[0] = 99
            a = m.snapshot()
            self.assertEqual(a['elapsed_seconds'], 12)
            self.assertEqual(a['phases_seconds']['copy'], 6)
            self.assertEqual(a['sync_seconds'], 2)
            self.assertEqual(a['copy_excluding_sync_seconds'], 4)
            self.assertEqual(a['copy_logical_bytes_per_second'], 100)
            self.assertEqual(a['verified_logical_bytes_per_second'], 300)
            self.assertEqual(a['ended'], 900)
            self.assertEqual(sum(a['phases_seconds'].values()), 12)

        def test_metrics_sync_failure_observed(self):
            m = SessionMetrics()
            batch = FlushBatch(self.dst, metrics=m)
            with patch.object(module, 'cmd', side_effect=RuntimeError('sync failed')):
                with self.assertRaisesRegex(RuntimeError, 'sync failed'):
                    batch.flush()
            self.assertEqual(m.snapshot()['sync_calls'], 1)
            self.assertEqual(m.snapshot()['sync_failures'], 1)

        def sync_trace_metrics(self):
            m=SessionMetrics()
            m.sync_audit.path=self.root/'sync-events.jsonl'
            m.sync_audit.gid=os.getgid()
            m.sync_audit.context=lambda: {}
            return m

        def sync_trace_rows(self,m):
            return [json.loads(line) for line in m.sync_audit.path.read_text().splitlines()]

        def test_sync_trace_pairs_and_scope(self):
            m=self.sync_trace_metrics();m.switch('copy')
            m.counts['written_bytes']=4096
            with m.sync('fdatasync','file_end',file_bytes_since_fdatasync=4096): pass
            with m.sync('syncfs','copy_final',batch_bytes=4096): pass
            rows=self.sync_trace_rows(m)
            self.assertEqual([x['event'] for x in rows],['start','end','start','end'])
            self.assertEqual([x['sequence'] for x in rows],[1,1,2,2])
            self.assertEqual(rows[1]['scope'],'file');self.assertEqual(rows[3]['scope'],'filesystem')
            self.assertEqual(rows[2]['accepted_since_fs_sync_bytes'],4096)
            self.assertEqual(m.sync_audit.last_fs_accepted,4096)
            self.assertTrue(m.sync_audit.snapshot()['journal_complete_so_far'])

        def test_sync_trace_error_does_not_confirm_checkpoint(self):
            m=self.sync_trace_metrics();m.counts['written_bytes']=2048
            with self.assertRaisesRegex(OSError,'USB EIO'):
                with m.sync('syncfs','batch_bytes'): raise OSError('USB EIO')
            self.assertEqual(m.sync_audit.last_fs_accepted,0)
            self.assertEqual(m.sync_failures,1)
            self.assertEqual(self.sync_trace_rows(m)[-1]['result'],'error')

        def test_sync_trace_validation_refused_not_counted(self):
            m=self.sync_trace_metrics();b=FlushBatch(self.dst,Mock(side_effect=RuntimeError('mount changed')),m)
            with patch.object(module,'cmd') as command:
                with self.assertRaisesRegex(RuntimeError,'mount changed'):b.flush()
            command.assert_not_called();self.assertEqual(m.sync_calls,0)
            row=self.sync_trace_rows(m)[-1]
            self.assertEqual(row['result'],'refused');self.assertFalse(row['invoked'])
            self.assertEqual(m.sync_audit.by_method['syncfs']['refusals'],1)

        def test_sync_trace_block_purge_separate(self):
            m=self.sync_trace_metrics();m.switch('copy')
            with m.sync('block_flush','remount_ro'):pass
            self.assertEqual(m.sync_calls,0);self.assertEqual(m.sync_seconds,0)
            self.assertEqual(m.sync_audit.by_method['block_flush']['calls'],1)
            self.assertNotIn('copy',m.sync_audit.write_phase_seconds)

        def test_sync_trace_copy_vs_cleanup(self):
            now=[0.0];m=SessionMetrics(lambda:now[0],lambda:100.)
            m.switch('copy');now[0]=1
            with m.sync('syncfs','batch_time'):now[0]=4
            now[0]=5;m.switch('cleanup')
            with m.sync('syncfs','battery_stop'):now[0]=9
            a=m.snapshot()
            self.assertEqual(a['sync_seconds'],7)
            self.assertEqual(a['copy_sync_seconds'],3)
            self.assertEqual(a['copy_excluding_sync_seconds'],2)
            self.assertEqual(a['periodic_sync_seconds'],3)

        def test_sync_trace_journal_error_does_not_hide_io_error(self):
            m=self.sync_trace_metrics();m.sync_audit.path=self.root/'absent'/'sync.jsonl'
            with self.assertRaisesRegex(OSError,'original'):
                with m.sync('syncfs','batch_bytes'):raise OSError('original')
            self.assertEqual(m.sync_failures,1)
            self.assertGreater(m.sync_audit.errors,0)
            self.assertFalse(m.sync_audit.snapshot()['journal_complete_so_far'])

        def test_sync_trace_symlink_refused(self):
            m=self.sync_trace_metrics();sentinel=self.root/'sentinel';sentinel.write_text('keep')
            m.sync_audit.path.symlink_to(sentinel)
            with m.sync('fdatasync','file_end'):pass
            self.assertEqual(sentinel.read_text(),'keep')
            self.assertFalse(m.sync_audit.snapshot()['journal_complete_so_far'])

        def test_sync_trace_delta_bytes_and_reset(self):
            a={k:10 for k in SyncAudit.BLOCK_KEYS};b={k:15 for k in SyncAudit.BLOCK_KEYS}
            self.assertEqual(SyncAudit.block_delta({'block':a},{'block':b})['write_bytes'],2560)
            b['write_sectors']=9
            self.assertIsNone(SyncAudit.block_delta({'block':a},{'block':b}))
            self.assertIsNone(SyncAudit.block_delta({},{}))

        def adaptive_sample(self, t, **changes):
            sample = dict(sampled_monotonic=t, available_bytes=6*2**30, total_bytes=12*2**30,
                          dirty_bytes=16*2**20, writeback_bytes=0, psi_full_avg10=0.1,
                          psi_io={'full_avg10':0.2}, policy={'level':'normal'})
            sample.update(changes)
            return sample

        def adaptive_choice(self, p, t, **changes):
            return p.choose(self.adaptive_sample(t, **changes), {'source':'ac','source_quality':'confirmed'}, t, t)

        def adaptive_ready(self):
            policy = AdaptiveSyncPolicy()
            self.adaptive_choice(policy, 0)
            policy.observe('syncfs','batch_bytes',1.0,4096)
            self.adaptive_choice(policy, 3)
            policy.observe('syncfs','batch_time',2.0,4096)
            self.adaptive_choice(policy, 6)
            return policy

        def test_adaptive_historical_until_dwell_and_two_calls(self):
            p = AdaptiveSyncPolicy()
            self.assertEqual(self.adaptive_choice(p,0)['profile'],'historical')
            p.observe('syncfs','batch_bytes',1.0,4096)
            self.assertEqual(self.adaptive_choice(p,3)['profile'],'historical')
            self.assertEqual(self.adaptive_choice(p,6)['profile'],'historical')
            p.observe('syncfs','batch_time',2.0,4096)
            d = self.adaptive_choice(p,6)
            self.assertEqual((d['profile'],d['file_bytes'],d['volume_bytes'],d['volume_seconds']),
                             ('expanded',128*2**20,512*2**20,20))

        def test_adaptive_stale_or_repeated_sample_no_expansion(self):
            p = self.adaptive_ready()
            self.assertEqual(self.adaptive_choice(p,6)['profile'],'expanded')
            self.assertEqual(p.choose(self.adaptive_sample(6),{'source':'ac','source_quality':'confirmed'},10,10)['profile'],'historical')
            p = AdaptiveSyncPolicy()
            self.adaptive_choice(p,0)
            for i in range(10):
                p.observe('syncfs','batch_bytes',1.0,1)
                self.assertEqual(self.adaptive_choice(p,0)['profile'],'historical')

        def test_adaptive_protected_battery_and_low_reserve(self):
            p = self.adaptive_ready()
            d = p.choose(self.adaptive_sample(7),{'source':'battery'},7,7)
            self.assertEqual((d['profile'],d['file_bytes'],d['volume_bytes'],d['volume_seconds']),
                             ('protected',32*2**20,128*2**20,5))
            self.assertEqual(self.adaptive_choice(p,8,available_bytes=2**30)['profile'],'protected')
            self.assertEqual(self.adaptive_choice(p,9,dirty_bytes=512*2**20)['profile'],'protected')
            self.assertEqual(self.adaptive_choice(p,10)['profile'],'historical')

        def test_adaptive_slow_call_resets_and_empty_batch_not_counted(self):
            p = self.adaptive_ready()
            p.observe('fdatasync','file_cache_window',10.01,4096)
            self.assertEqual(self.adaptive_choice(p,7)['profile'],'historical')
            p.observe('syncfs','batch_time',0.0,0)
            p.observe('syncfs','copy_final',1.0,4096)
            self.assertEqual(p.fast_batches,0)

        def test_adaptive_unknown_or_high_psi_never_expands(self):
            for changes in (dict(psi_full_avg10=None),dict(psi_io={}),dict(dirty_bytes=None),
                            dict(psi_full_avg10=19.22),dict(psi_io={'full_avg10':8}),dict(policy={})):
                p = self.adaptive_ready()
                self.assertEqual(self.adaptive_choice(p,7,**changes)['profile'],'historical')
            p = self.adaptive_ready()
            self.assertEqual(p.choose(self.adaptive_sample(7),{'source':'unknown'},7,7)['profile'],'historical')

        def test_adaptive_gap_resets_even_with_fresh_current_sample(self):
            p = self.adaptive_ready()
            self.assertEqual(self.adaptive_choice(p,12)['profile'],'historical')
            self.assertEqual(p.fast_batches,0)

        def test_adaptive_repair_and_legacy_batch_fixed(self):
            b = FlushBatch(self.dst, metrics=self.report.metrics)
            self.assertIsNone(b.policy)
            self.assertEqual(b.windows(), AdaptiveSyncPolicy.fixed())

        def test_adaptive_protected_volume_flush_and_mandatory_final(self):
            m = self.sync_trace_metrics()
            g = Mock()
            g.reporter.state = {'memory_last':self.adaptive_sample(10)}
            g.power_monitor = Mock(reading={'source':'battery'},last=10)
            b = FlushBatch(self.dst, metrics=m, adaptive_guard=g)
            with patch.object(module.time,'monotonic',return_value=10), patch.object(module,'cmd') as command:
                b.last = 10
                b.add(128*2**20-1)
                command.assert_not_called()
                b.add(1)
                b.flush('copy_final')
                self.assertEqual(command.call_count,2)
            rows=self.sync_trace_rows(m)
            self.assertEqual(rows[1]['reason'],'batch_bytes')
            self.assertEqual(rows[1]['details']['sync_policy']['profile'],'protected')
            self.assertEqual(rows[-1]['reason'],'copy_final')
            self.assertEqual(m.metadata['adaptive_sync']['last']['profile'],'protected')

        def test_adaptive_mount_refusal_preserves_batch(self):
            m = self.sync_trace_metrics()
            g = Mock()
            g.reporter.state = {'memory_last':self.adaptive_sample(10)}
            g.power_monitor = Mock(reading={'source':'battery'},last=10)
            b = FlushBatch(self.dst,Mock(side_effect=RuntimeError('mount changed')),m,adaptive_guard=g)
            with patch.object(module.time,'monotonic',return_value=10), patch.object(module,'cmd') as command:
                b.last=10
                with self.assertRaisesRegex(RuntimeError,'mount changed'):
                    b.add(128*2**20)
                command.assert_not_called()
            self.assertTrue(b.pending)
            self.assertEqual(b.bytes,128*2**20)
            self.assertEqual(m.sync_audit.last_fs_accepted,0)

        def test_adaptive_slow_or_failed_sync_no_false_checkpoint(self):
            m = self.sync_trace_metrics()
            g = Mock()
            g.reporter.state = {'memory_last':self.adaptive_sample(10)}
            g.power_monitor = Mock(reading={'source':'battery'},last=10)
            b = FlushBatch(self.dst, metrics=m, adaptive_guard=g)
            with patch.object(module.time,'monotonic',return_value=10), patch.object(module,'cmd',side_effect=OSError('USB EIO')):
                b.last=10
                with self.assertRaisesRegex(OSError,'USB EIO'):
                    b.add(128*2**20)
            self.assertEqual(b.bytes,128*2**20)
            self.assertEqual(m.sync_failures,1)
            self.assertEqual(m.sync_audit.last_fs_accepted,0)

        def sync_order_windows(self, **kw):
            w=dict(profile='historical',reason='reserve-or-pressure',file_bytes=4,
                   volume_bytes=16,volume_seconds=10)
            w.update(kw);return w

        def sync_order_seed(self, policy):
            for _ in range(2): policy.observe('measure',20.0,22.0)

        def test_order_requires_slow_comparable_measurements(self):
            w=self.sync_order_windows();p=SyncOrder()
            self.assertEqual(p.plan(w,4,None,0),'measure')
            p.observe('measure',20,22);self.assertEqual(p.plan(w,4,None,0),'measure')
            p.observe('measure',21,24);self.assertEqual(p.plan(w,4,None,0),'volume-first')
            self.assertEqual(p.plan(w,8,'batch_time',11),'legacy')
            self.assertFalse(p.baseline)

        def test_order_never_trials_on_battery_unknown_or_expanded(self):
            for changes in (dict(profile='protected',reason='battery'),
                            dict(reason='insufficient-observations'),
                            dict(profile='expanded',reason='healthy-and-measured'),
                            dict(profile='protected',reason='ac-contradictory')):
                p=SyncOrder();self.sync_order_seed(p)
                self.assertEqual(p.plan(self.sync_order_windows(**changes),4,'batch_time',30),'legacy')
                self.assertFalse(p.baseline)

        def test_order_no_trial_for_fast_sync_or_not_due(self):
            w=self.sync_order_windows();p=SyncOrder()
            p.observe('measure',1,2);p.observe('measure',20,22)
            self.assertEqual(p.plan(w,4,'batch_time',20),'measure')
            p=SyncOrder();self.sync_order_seed(p)
            w['volume_seconds']=30
            self.assertEqual(p.plan(w,4,None,0),'measure')
            self.assertEqual(p.plan(w,4,None,10),'volume-first')

        def test_order_regression_falls_back_and_review(self):
            w=self.sync_order_windows();p=SyncOrder();self.sync_order_seed(p)
            p.observe('volume-first',2,23);p.observe('volume-first',2,21)
            self.assertTrue(p.disabled)
            self.assertEqual(p.plan(w,4,'batch_time',20),'measure')
            p=SyncOrder();self.sync_order_seed(p)
            for _ in range(p.REVIEW_AFTER): p.observe('volume-first',2,5)
            self.assertEqual(p.plan(w,4,'batch_time',20),'measure')
            p.observe('measure',20,22)
            self.assertEqual(p.plan(w,4,'batch_time',20),'volume-first')

        def sync_order_batch(self, **kw):
            m=self.sync_trace_metrics();g=Mock();b=FlushBatch(self.dst,metrics=m,adaptive_guard=g)
            w=self.sync_order_windows(**kw); b.windows=Mock(return_value=w)
            return b,m,w

        def test_order_volume_before_file_and_no_duplicate_batch(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order)
            actions=[];b.stage(4)
            with patch.object(module,'cmd',side_effect=lambda *a:actions.append('volume')):
                b.file_window(w,4,lambda mode:actions.append(mode))
            self.assertEqual(actions,['volume','volume-first'])
            self.assertEqual(b.bytes,0);self.assertFalse(b.pending)
            self.assertEqual(m.metadata['sync_order']['trials'],1)
            self.assertEqual(self.sync_trace_rows(m)[-1]['details']['file_window_order'],'volume-first')

        def test_order_volume_due_covers_existing_batch(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order)
            b.stage(16)
            with patch.object(module,'cmd') as command:
                b.file_window(w,4,lambda mode:None)
            command.assert_called_once_with('sync','-f',self.dst)
            rows=self.sync_trace_rows(m);self.assertEqual(rows[-1]['reason'],'batch_bytes')
            self.assertEqual(rows[-1]['details']['batch_bytes'],16)

        def test_order_original_path_rechecks_time_after_file(self):
            b,m,w=self.sync_order_batch();b.stage(4);b.last=0;clock=[0.0];events=[]
            def file_sync(mode):
                events.append(mode);clock[0]=20
            with patch.object(module.time,'monotonic',side_effect=lambda:clock[0]),patch.object(module,'cmd',side_effect=lambda *a:events.append('volume')):
                b.file_window(w,4,file_sync)
            self.assertEqual(events,['measure','volume']);self.assertFalse(b.pending)
            self.assertEqual(b.sync_order.baseline,[(20.0,20.0)])

        def test_order_preflush_failure_does_not_call_file_or_clear_pending(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order);b.stage(4)
            file_sync=Mock()
            with patch.object(module,'cmd',side_effect=OSError('USB EIO')):
                with self.assertRaisesRegex(OSError,'USB EIO'): b.file_window(w,4,file_sync)
            file_sync.assert_not_called();self.assertEqual(b.bytes,4);self.assertTrue(b.pending)
            self.assertEqual(b.sync_order.trials,0)

        def test_order_file_failure_after_volume_propagates(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order);b.stage(4)
            with patch.object(module,'cmd') as command:
                with self.assertRaisesRegex(OSError,'file EIO'):
                    b.file_window(w,4,Mock(side_effect=OSError('file EIO')))
            command.assert_called_once();self.assertEqual(b.sync_order.trials,0)

        def test_order_mount_refusal_stops_before_barriers(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order);b.stage(4)
            b.check_mount=Mock(side_effect=RuntimeError('mount changed'));file_sync=Mock()
            with patch.object(module,'cmd') as command:
                with self.assertRaisesRegex(RuntimeError,'mount changed'):b.file_window(w,4,file_sync)
            command.assert_not_called();file_sync.assert_not_called();self.assertTrue(b.pending)

        def order_copy_fixture(self,n,adaptive=True):
            source=self.src/'order.bin';source.write_bytes(b'X'*n);target=self.dst/'order.bin'
            if adaptive:b,m,w=self.sync_order_batch(volume_seconds=1000)
            else:m=self.sync_trace_metrics();b=FlushBatch(self.dst,metrics=m)
            with patch.object(module,'CHUNK',4),patch.object(module,'CACHE_WINDOW',4), \
                    patch.object(module,'SYNC_WINDOW',1024),patch.object(module,'SYNC_SECONDS',1000), \
                    patch.object(module,'cmd'),patch.object(module.os,'fdatasync') as file_sync:
                copy_file(source,target,n,Mock(),b,lambda n:None)
            self.assertEqual(target.read_bytes(),b'X'*n)
            return b,m,file_sync.call_count

        def test_order_exact_end_skips_only_empty_duplicate(self):
            b,m,calls=self.order_copy_fixture(8)
            self.assertEqual(calls,2);self.assertEqual(b.sync_order.skipped_empty_end,1)
            self.assertEqual([r['reason'] for r in self.sync_trace_rows(m) if r['event']=='end' and r['method']=='fdatasync'],['file_cache_window']*2)

        def test_order_nonempty_tail_keeps_end_barrier(self):
            b,m,calls=self.order_copy_fixture(9)
            self.assertEqual(calls,3);self.assertEqual(b.sync_order.skipped_empty_end,0)
            self.assertEqual(self.sync_trace_rows(m)[-1]['reason'],'file_end')

        def test_order_copy_trials_keep_real_file_and_final_volume_barriers(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order)
            source=self.src/'trial.bin';source.write_bytes(b'X'*9);target=self.dst/'trial.bin'
            actions=[]
            with patch.object(module,'CHUNK',4),patch.object(module,'CACHE_WINDOW',4), \
                    patch.object(module,'cmd',side_effect=lambda *a:actions.append('volume')), \
                    patch.object(module.os,'fdatasync',side_effect=lambda *a:actions.append('file')):
                copy_file(source,target,9,Mock(),b,lambda n:None)
                b.flush('copy_final')
            self.assertEqual(actions,['volume','file','volume','file','file','volume'])
            self.assertEqual(target.read_bytes(),b'X'*9)
            rows=[r for r in self.sync_trace_rows(m) if r['event']=='end']
            self.assertEqual(rows[1]['details']['file_window_order'],'volume-first')
            self.assertEqual(rows[-2]['reason'],'file_end');self.assertEqual(rows[-1]['reason'],'copy_final')

        def test_order_cancel_stops_before_next_write(self):
            b,m,w=self.sync_order_batch();self.sync_order_seed(b.sync_order)
            source=self.src/'cancel.bin';source.write_bytes(b'X'*12);target=self.dst/'cancel.bin'
            guard=Mock();guard.check.side_effect=Cancelled('annule');tick=Mock()
            with patch.object(module,'CHUNK',4),patch.object(module,'CACHE_WINDOW',4), \
                    patch.object(module,'cmd') as command,patch.object(module.os,'fdatasync') as file_sync:
                with self.assertRaises(Cancelled):copy_file(source,target,12,guard,b,tick)
            command.assert_called_once();file_sync.assert_called_once();tick.assert_not_called()
            self.assertEqual(target.read_bytes(),b'X'*4);self.assertEqual(m.counts['written_bytes'],4)

        def test_order_battery_keeps_file_first(self):
            b,m,w=self.sync_order_batch(profile='protected',reason='battery');self.sync_order_seed(b.sync_order)
            b.stage(16);actions=[]
            with patch.object(module,'cmd',side_effect=lambda *a:actions.append('volume')):
                b.file_window(w,4,lambda mode:actions.append(mode))
            self.assertEqual(actions,['legacy','volume']);self.assertEqual(b.sync_order.trials,0)

        def test_order_fixed_repair_unchanged(self):
            b,m,calls=self.order_copy_fixture(8,adaptive=False)
            self.assertEqual(calls,3);self.assertIsNone(b.sync_order)
            self.assertNotIn('sync_order',m.metadata)

        def test_sync_trace_batch_volume_trigger(self):
            m=self.sync_trace_metrics();b=FlushBatch(self.dst,metrics=m)
            with patch.object(module,'cmd') as command,patch.object(module,'SYNC_WINDOW',4),patch.object(module,'SYNC_SECONDS',100000):
                b.add(3);command.assert_not_called();b.add(1)
            command.assert_called_once_with('sync','-f',self.dst)
            self.assertEqual(self.sync_trace_rows(m)[-1]['reason'],'batch_bytes')
            self.assertEqual(b.bytes,0)

        def test_sync_trace_batch_timer_trigger(self):
            m=self.sync_trace_metrics();b=FlushBatch(self.dst,metrics=m);b.last-=100
            with patch.object(module,'cmd') as command:
                b.add(0)
            command.assert_called_once_with('sync','-f',self.dst)
            self.assertEqual(self.sync_trace_rows(m)[-1]['reason'],'batch_time')
            self.assertEqual(self.sync_trace_rows(m)[-1]['details']['batch_bytes'],0)

        def test_sync_trace_pause_cause(self):
            m=self.sync_trace_metrics();m.sync_pause_reason='manual'
            with m.sync('syncfs','pause_mount'):pass
            self.assertEqual(self.sync_trace_rows(m)[-1]['details']['pause_reason'],'manual')

        def test_sync_trace_started_only_after_abrupt_stop(self):
            m=self.sync_trace_metrics();m.sync_audit.begin('syncfs','copy_final','copy',12,{})
            self.assertEqual(len(self.sync_trace_rows(m)),1)
            self.assertFalse(m.sync_audit.snapshot()['journal_complete_so_far'])

        def test_metrics_missing_and_divergent_observed(self):
            self.copy()
            target = self.dst / 'SMS/valid.dat'
            target.unlink()
            with self.assertRaisesRegex(RuntimeError, 'manquantes'):
                self.verify()
            self.assertEqual(self.report.metrics.counts['missing_files_observed'], 1)
            self.put(self.dst, 'SMS/valid.dat', b'XXXXX')
            with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
                self.verify()
            self.assertEqual(self.report.metrics.counts['divergent_files_observed'], 1)

        def test_metrics_partial_write_count(self):
            source = self.src / 'large.bin'
            source.write_bytes(b'X' * (2 * CHUNK))
            guard = Mock()
            guard.check.side_effect = Cancelled('annulé')
            with self.assertRaises(Cancelled):
                copy_file(source, self.dst/'partial.bin', 2*CHUNK, guard, self.batch, lambda n: None)
            self.assertEqual(self.report.metrics.counts['written_bytes'], CHUNK)
            self.assertEqual(self.report.metrics.counts['copied_files'], 0)

        def test_metrics_verify_read_counts_on_cancellation(self):
            source = self.src/'SMS/valid.dat'
            guard = Mock(); guard.check.side_effect = Cancelled('annulé')
            reads = []
            with self.assertRaises(Cancelled):
                digest_file(source, 5, guard, read_count=reads.append)
            self.assertEqual(reads, [5])

        def test_metrics_previous_chain_partial(self):
            a = self.root / ('a'*32); a.mkdir()
            b = self.root / ('b'*32); b.mkdir()
            c = self.root / ('c'*32); c.mkdir()
            (a/'state.json').write_text(json.dumps({'status':'error'}))
            (b/'state.json').write_text(json.dumps({'previous_job':a.name,'metrics':{
                'schema':1,'elapsed_seconds':12.5,'counts':{'written_bytes':120},'ended':None}}))
            m = previous_metrics(c, {'previous_job':b.name})
            self.assertEqual(m['attempts'], 2)
            self.assertEqual(m['measured_attempts'], 1)
            self.assertEqual(m['seconds'], 12.5)
            self.assertEqual(m['written_bytes'], 120)
            self.assertFalse(m['complete'])

        def test_metrics_previous_cycle_refused(self):
            a = self.root/('a'*32); a.mkdir()
            (a/'state.json').write_text(json.dumps({'previous_job':a.name}))
            self.assertFalse(previous_metrics(self.root/('b'*32), {'previous_job':a.name})['complete'])

        def test_metrics_summary_no_fabricated_rates(self):
            m = SessionMetrics()
            s = {'metrics':m.snapshot(), 'status':'interrupted', 'mode':'verify'}
            text = task_summary(s)
            self.assertIn('Non applicable', text)
            self.assertIn('Mesures provisoires', text)
            self.assertIn('à tester sur la cible', text)
            self.assertIn('indisponible', task_summary({}))

        def test_metrics_reporter_durable_and_cleanup_preserves(self):
            job = self.root/'job'; job.mkdir()
            config = {'gid':os.getgid(),'unit':'a','mode':'create','iso':'a.iso',
                      'iso_identity':[0,0,123,0],'disk':{'path':'/dev/test'}}
            with patch.object(os,'fchown'):
                r = Reporter(job,config)
                r.begin_session(config)
                r.metrics.counts['written_bytes'] = 123
                r.emit(2, 20, 'copie', force=True)
                mid = read_json(job/'state.json')
                self.assertEqual(mid['metrics']['counts']['written_bytes'],123)
                self.assertIsNone(mid['metrics']['ended'])
                r.finish('error','erreur')
                final = read_json(job/'state.json')
                self.assertIsNotNone(final['metrics']['ended'])
                cleanup = Reporter(job,config); cleanup.state = final
                cleanup.finish('error','nettoyage')
                self.assertEqual(read_json(job/'state.json')['metrics'], final['metrics'])

        def test_creation_et_verification(self):
            self.copy()
            self.verify()
            self.assertTrue((self.dst / 'emptydir').is_dir())
            self.assertEqual(self.report.state['verified'], len(self.files))
            self.assertGreater(self.batch.flushes, 0)

        def test_reprise_valide_corrompu_partiel_manquant(self):
            valid = self.put(self.dst, 'SMS/valid.dat', b'valid')
            mtime = valid.stat().st_mtime_ns
            self.put(self.dst, 'SMS/corrupt.dat', b'XXXXX')
            self.put(self.dst, 'SMS/partial.dat', b'partial')
            self.copy(True)
            self.assertEqual(self.report.state['retained'], 1)
            self.assertEqual(valid.stat().st_mtime_ns, mtime)
            self.assertEqual(self.report.state['copied'], len(self.files) - 1)
            self.verify()

        def test_corruption_meme_taille_detectee(self):
            self.copy()
            self.put(self.dst, 'SMS/corrupt.dat', b'XXXXX')
            with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
                self.verify()

        def test_fichier_manquant_detecte(self):
            self.copy()
            (self.dst / 'SMS/valid.dat').unlink()
            with self.assertRaisesRegex(RuntimeError, 'manquantes'):
                self.verify()

        def usb_incident_fixture(self):
            sysdev = self.root/'sys-dev'; sysdev.mkdir()
            block = self.root/'usb'/'2-2'/'block'/'sda'; block.mkdir(parents=True)
            (sysdev/'8:0').symlink_to(block)
            for k,v in (('dev','8:0'),('diskseq','102'),('size','2048')):
                (block/k).write_text(v)
            expected = dict(major_minor='8:0',diskseq='102',size=1048576,sysfs=str(block))
            return expected,sysdev,block

        def test_usb_incident_same_instance(self):
            expected,sysdev,block=self.usb_incident_fixture()
            self.assertEqual(observe_usb_instance(expected,sysdev)['state'],'same')

        def test_usb_incident_missing_link(self):
            expected,sysdev,block=self.usb_incident_fixture()
            (sysdev/'8:0').unlink()
            self.assertEqual(observe_usb_instance(expected,sysdev)['state'],'absent')

        def test_usb_incident_reused_instance(self):
            expected,sysdev,block=self.usb_incident_fixture()
            (block/'diskseq').write_text('103')
            self.assertEqual(observe_usb_instance(expected,sysdev)['state'],'changed')

        def test_usb_incident_changed_topology(self):
            expected,sysdev,block=self.usb_incident_fixture()
            other=self.root/'different';other.mkdir();(sysdev/'8:0').unlink();(sysdev/'8:0').symlink_to(other)
            self.assertEqual(observe_usb_instance(expected,sysdev)['state'],'changed')

        def test_usb_incident_missing_attribute_not_disconnect(self):
            expected,sysdev,block=self.usb_incident_fixture()
            (block/'diskseq').unlink()
            self.assertEqual(observe_usb_instance(expected,sysdev)['state'],'unknown')

        def test_usb_incident_malformed_attribute_not_disconnect(self):
            expected,sysdev,block=self.usb_incident_fixture()
            (block/'diskseq').write_text('invalid')
            self.assertEqual(observe_usb_instance(expected,sysdev)['state'],'unknown')

        def test_usb_incident_missing_sysfs_not_disconnect(self):
            expected,sysdev,block=self.usb_incident_fixture()
            self.assertEqual(observe_usb_instance(expected,self.root/'absent')['state'],'unknown')
            self.assertEqual(observe_usb_instance({'path':'/dev/test'},sysdev)['state'],'unknown')

        def test_usb_incident_tree_lstat_eio_not_extra(self):
            target=self.put(self.dst,'SMS/valid.dat',b'valid')
            original=Path.lstat
            def broken(p,*args,**kwargs):
                if p==target: raise OSError(errno.EIO,'lecture',str(p))
                return original(p,*args,**kwargs)
            # os.walk may itself call lstat; inject only the verified entry list.
            with patch.object(module.os,'walk',return_value=iter([(str(target.parent),[],[target.name])])),                     patch.object(Path,'lstat',broken):
                with self.assertRaises(TargetTreeAccessError) as caught:
                    check_tree(self.dst,self.dirs,self.files,False,metrics=self.report.metrics)
            self.assertEqual(caught.exception.errno,errno.EIO)
            self.assertEqual(caught.exception.relative,'SMS/valid.dat')
            self.assertEqual(self.report.metrics.counts['extra_entries_observed'],0)

        def test_usb_incident_tree_walk_error_not_extra(self):
            with patch.object(module.os,'walk',side_effect=OSError(errno.EIO,'lecture',str(self.dst))):
                with self.assertRaises(TargetTreeAccessError):
                    check_tree(self.dst,self.dirs,self.files,False,metrics=self.report.metrics)
            self.assertEqual(self.report.metrics.counts['extra_entries_observed'],0)

        def test_usb_incident_tree_type_conflict_still_refused(self):
            (self.dst/'SMS').mkdir();(self.dst/'SMS'/'valid.dat').mkdir()
            with self.assertRaisesRegex(RuntimeError,'supplémentaire'):
                check_tree(self.dst,self.dirs,self.files,False,metrics=self.report.metrics)
            self.assertEqual(self.report.metrics.counts['extra_entries_observed'],1)

        def test_usb_incident_guard_error_not_reclassified_as_tree_io(self):
            self.put(self.dst,'SMS/valid.dat',b'valid')
            guard=Mock();guard.check.side_effect=OSError(errno.EIO,'autre erreur')
            with self.assertRaises(OSError):
                check_tree(self.dst,self.dirs,self.files,False,guard=guard)

        def test_usb_incident_classification(self):
            e=TargetTreeAccessError(self.dst,self.dst/'SMS','lstat',OSError(errno.EIO,'lecture'))
            for state,kind in (('absent','usb_instance_lost'),('changed','usb_instance_changed'),
                               ('same','target_tree_io_error'),('unknown','target_tree_io_error')):
                a=usb_failure_incident({},e,'resume_check',observe=lambda _:dict(state=state),now=lambda:100.)
                self.assertEqual(a['classification'],kind); self.assertEqual(a['errno'],errno.EIO)
                self.assertEqual(a['path'],'SMS');self.assertEqual(a['timestamp'],100.)

        def test_usb_incident_entry_absent_or_denied_not_hardware_proof(self):
            for code in (errno.ENOENT,errno.EACCES):
                e=TargetTreeAccessError(self.dst,self.dst/'SMS','lstat',OSError(code,'lecture'))
                a=usb_failure_incident({},e,'resume_check',observe=lambda _:dict(state='same'))
                self.assertEqual(a['classification'],'target_tree_unavailable')
                self.assertNotIn(a['classification'],USB_SEVERE_CODES)
            self.assertIsNone(usb_failure_incident({},OSError(errno.EIO,'source'),'iso_hash',observe=lambda _:dict(state='same')))

        def test_usb_incident_generic_error_with_missing_instance(self):
            a=usb_failure_incident({},RuntimeError('contrôle interrompu'),'copy',observe=lambda _:dict(state='absent'))
            self.assertEqual(a['classification'],'usb_instance_lost')
            self.assertIsNone(a['errno']);self.assertIn('contrôle interrompu',a['original_error'])

        def test_usb_incident_kernel_window_not_authority(self):
            a=dict(timestamp=100.,classification='target_tree_unavailable',kernel_events=[])
            def event(at,association='port USB (association indicative)',phase='resume_check'):
                return dict(timestamp=at,association=association,message='event '+str(at),received_phase=phase)
            attach_usb_kernel_evidence(a,[event(89),event(90),event(100),event(101,'contrôleur xHCI partagé'),
                                         event(101,'nom bloc','eject'),event(102),event(103)],95.,'partiel')
            self.assertEqual([x['timestamp'] for x in a['kernel_events']],[100,102])
            attach_usb_kernel_evidence(a,[event(100),event(101)],95.)
            self.assertEqual([x['timestamp'] for x in a['kernel_events']],[100,101,102])
            self.assertEqual(a['classification'],'target_tree_unavailable')

        def test_usb_incident_worker_no_poweroff(self):
            job=self.root/'incident-job';job.mkdir()
            (job/'recovery.json').write_text('checkpoint preserved')
            expected,sysdev,block=self.usb_incident_fixture();(sysdev/'8:0').unlink()
            cfg=dict(disk=expected,uid=1000,mode='resume')
            fake=Mock();fake.state=dict(phase=2,percent=0,started=time.time()-1)
            fake.metrics.phase='resume_check';fake.stop_monitor.return_value=True
            fake.io_monitor.measure.recent=[]
            e=TargetTreeAccessError(self.dst,self.dst/'SMS','lstat',OSError(errno.EIO,'lecture'))
            classify=usb_failure_incident
            def classify_fixture(expected,error,phase):
                return classify(expected,error,phase,observe=lambda x:observe_usb_instance(x,sysdev))
            def unmount(*args):
                self.assertEqual(fake.state['usb_incident']['classification'],'usb_instance_lost')
                self.assertTrue(fake.state['write_inhibited']);fake.emit.assert_called_once()
                return []
            with patch.object(module,'read_json',return_value=cfg),                     patch.object(os,'geteuid',return_value=0),patch.object(signal,'signal'),                     patch.object(module,'stop_requested',False),patch.object(module,'Reporter',return_value=fake),                     patch.object(module,'report_watcher'),patch.object(module,'finish_report_watcher'),                     patch.object(module,'perform',side_effect=e),patch.object(module,'usb_failure_incident',side_effect=classify_fixture),                     patch.object(module,'unmount_owned',side_effect=unmount),                     patch.object(module,'cleanup_result',return_value={'message':'Nettoyage terminé.'}),                     patch.object(module,'eject_disk') as eject:
                self.assertEqual(service_worker(job),1)
            eject.assert_not_called();self.assertEqual(fake.finish.call_args.args[0],'error')
            self.assertEqual(fake.state['removal']['status'],'not_confirmed')
            self.assertEqual((job/'recovery.json').read_text(),'checkpoint preserved')

        def test_usb_incident_record_inhibits_linked_write_and_preserves_alert(self):
            r=self.report;r.state.update(phase=2,percent=0,read_alert={'classification':'unstable_source'})
            a=dict(classification='usb_instance_lost',message='instance disparue',original_error='EIO',timestamp=100.)
            with patch.object(module,'usb_failure_incident',return_value=a):
                message=record_usb_failure(r,dict(disk={}),RuntimeError('EIO'))
            self.assertTrue(r.state['write_inhibited']);self.assertEqual(r.state['usb_incident'],a)
            self.assertEqual(r.state['read_alert']['classification'],'unstable_source')
            self.assertIn('instance disparue',message)
            self.assertEqual(unresolved_read_alert(r.state)['classification'],'usb_instance_lost')
            self.assertEqual(safe_recovery_mode('resume',r.state),'verify')

        def test_extra_preserve_et_reprise_refusee(self):
            extra = self.put(self.dst, 'autre.txt', b'ne pas effacer')
            with self.assertRaisesRegex(RuntimeError, 'supplémentaire'):
                self.copy(True)
            self.assertEqual(extra.read_bytes(), b'ne pas effacer')
            self.assertFalse((self.dst / 'efi').exists())

        def test_limite_fat32(self):
            with (self.src / 'too-large.bin').open('wb') as f:
                f.truncate(FAT_MAX + 1)
            with self.assertRaisesRegex(RuntimeError, 'trop grand'):
                inventory(self.src)

        def test_collision_de_noms(self):
            self.put(self.src, 'SMS/VALID.DAT', b'x')
            with self.assertRaisesRegex(RuntimeError, 'incompatible FAT32'):
                inventory(self.src)

        def test_annulation_puis_reprise(self):
            payload = self.src / 'SMS/large.dat'
            payload.write_bytes(b'X' * (3 * CHUNK))
            self.dirs, self.files = inventory(self.src)
            def stop_after_chunk(*args, **kwargs):
                raise Cancelled('interruption simulée')
            guard = Mock()
            guard.check.side_effect = stop_after_chunk
            with self.assertRaises(Cancelled):
                copy_file(payload, self.dst / 'large.partial', 3*CHUNK, guard, self.batch, lambda n: None)
            partial = self.dst / 'large.partial'
            self.assertEqual(partial.stat().st_size, CHUNK)
            (self.dst / 'SMS').mkdir()
            partial.rename(self.dst / 'SMS/large.dat')
            self.copy(True)
            self.verify()

        def test_annulation_par_marqueur(self):
            (self.root / 'cancel').touch()
            with self.assertRaises(Cancelled):
                Guard(self.root, self.report).check(force=True)

        def test_pression_memoire_et_reprise(self):
            guard = Guard(self.root, self.report)
            flush = Mock()
            now=[0.0]
            with patch.object(module, 'meminfo', side_effect=lambda: {'MemAvailable': 100*2**20 if now[0]<2 else 2*2**30}), \
                    patch.object(module, 'memory_pressure', return_value=0.0), \
                    patch.object(time, 'monotonic', side_effect=lambda: now[0]), \
                    patch.object(time, 'sleep', side_effect=lambda n: now.__setitem__(0,now[0]+n)):
                guard.check(flush, force=True)
            self.assertEqual(now[0],8)
            flush.assert_called_once()
            self.assertTrue(any(x.get('status') == 'paused' for x in self.report.events))
            self.assertIn('Reprise', self.report.state['message'])

        def test_pause_manuelle(self):
            flag = self.root / 'pause'
            flag.touch()
            guard = Guard(self.root, self.report)
            flush = Mock()
            with patch.object(module, 'meminfo', return_value={'MemAvailable': 2*2**30}), \
                    patch.object(module, 'memory_pressure', return_value=0.0), \
                    patch.object(time, 'sleep', side_effect=lambda n: flag.unlink()):
                guard.check(flush, force=True)
            flush.assert_called_once()
            self.assertTrue(any('Pause demandée' in x['message'] for x in self.report.events))
            self.assertIn('Reprise', self.report.state['message'])

        def test_seuil_memoire_souple(self):
            for ram, expected in [(13*2**30, 2*2**30), (4*2**30, 2*2**30), (2*2**30, 2**30)]:
                with patch.object(module, 'meminfo', return_value={'MemTotal': ram}):
                    self.assertEqual(memory_high(), expected)

        def test_etat_service_disparu(self):
            result = subprocess.CompletedProcess([], 1, 'LoadState=not-found\nActiveState=inactive\n', '')
            with patch.object(subprocess, 'run', return_value=result):
                self.assertEqual(unit_state('dummy.service'), 'inactive')

        def test_refus_disque_non_usb(self):
            with self.assertRaisesRegex(RuntimeError, 'disque USB'):
                check_disk({'type': 'disk', 'tran': 'nvme'}, 'test')

        def test_refus_montage_hors_session(self):
            node = {'type': 'disk', 'tran': 'usb', 'ro': False, 'kname': 'mock-fake-usb',
                    'mountpoints': ['/tmp/cle-usb-active']}
            with self.assertRaisesRegex(RuntimeError, 'montage non autorisé'):
                check_disk(node, 'test')

        def volume_fixture(self):
            part = {'type':'part', 'path':'/dev/mahal-test1', 'kname':'mahal-volume-test1',
                    'maj:min':'8:17', 'size':8*2**30, 'uuid':'ABCD-1234', 'partuuid':'GPT-UUID',
                    'parttype':ESP, 'fstype':'vfat', 'label':'TESTUSB', 'ro':False, 'mountpoints':[]}
            disk = {'type':'disk', 'path':'/dev/mahal-test', 'kname':'mahal-volume-test',
                    'maj:min':'8:16', 'size':9*2**30, 'model':'Test USB', 'serial':'serial-test',
                    'tran':'usb','ro':False,'pttype':'gpt','children':[part],'mountpoints':[]}
            expected = {'path':disk['path'],'major_minor':disk['maj:min'],'size':disk['size'],
                        'serial':disk['serial'],'model':disk['model'],'sysfs':'/fake/usb','diskseq':'test-seq'}
            return disk, part, expected

        def test_volume_unmounted_create_resume_verify(self):
            disk, part, expected = self.volume_fixture()
            with patch.object(module, 'identity', return_value=expected):
                for mode in ('create','resume','verify'):
                    rows = usb_volume_choices('test',mode,[disk])
                    self.assertEqual(len(rows),1)
                    self.assertEqual(rows[0]['volume'],volume_identity(part))
                    self.assertEqual(rows[0]['mounts'],[])
            self.assertEqual(usb_volume_choices('test','create',[]),[])

        def test_volume_blank_disk_only_create(self):
            disk, part, expected = self.volume_fixture()
            disk['children'] = []
            disk['pttype'] = None
            with patch.object(module, 'identity', return_value=expected):
                self.assertEqual(usb_volume_choices('test','create',[disk])[0]['volume']['type'],'disk')
                for mode in ('resume','verify','benchmark'):
                    self.assertEqual(usb_volume_choices('test',mode,[disk]),[])

        def test_volume_system_readonly_reserved_and_missing_sequence_excluded(self):
            disk, part, expected = self.volume_fixture()
            with patch.object(module, 'identity', return_value=expected):
                self.assertEqual(usb_volume_choices('test','create',[dict(disk,tran='sata')]),[])
                self.assertEqual(usb_volume_choices('test','create',[dict(disk,ro=True)]),[])
                self.assertEqual(usb_volume_choices('test','create',[disk],reserved=[expected]),[])
                self.assertEqual(usb_volume_choices('test','create',[dict(disk,mountpoints=['/'])]),[])
                self.assertEqual(usb_volume_choices('test','create',[dict(disk,children=[dict(part,ro=True)])]),[])
                part['mountpoints']=['/media/other/test']
                self.assertEqual(usb_volume_choices('test','create',[disk]),[])
            part['mountpoints']=[]
            with patch.object(module, 'identity', return_value=dict(expected,diskseq=None)):
                self.assertEqual(usb_volume_choices('test','create',[disk]),[])

        def test_volume_multiple_partitions_only_create(self):
            disk, part, expected = self.volume_fixture()
            second = dict(part,path='/dev/mahal-test2',kname='mahal-volume-test2',**{'maj:min':'8:18'})
            disk['children'].append(second)
            with patch.object(module,'identity',return_value=expected):
                self.assertEqual(len(usb_volume_choices('test','create',[disk])),2)
                self.assertEqual(usb_volume_choices('test','resume',[disk]),[])
                self.assertEqual(usb_volume_choices('test','verify',[disk]),[])

        def test_volume_incompatible_resume_or_verify_refused(self):
            disk, part, expected = self.volume_fixture()
            for field,value in [('fstype','ext4'),('uuid',None),('partuuid',None),('parttype','wrong')]:
                changed = dict(part,**{field:value})
                with self.assertRaises(RuntimeError):
                    volume_for_mode(dict(disk,children=[changed]),changed,'test','resume')

        def test_volume_benchmark_mounted_only(self):
            disk, part, expected = self.volume_fixture()
            with patch.object(module,'identity',return_value=expected):
                self.assertEqual(usb_volume_choices('test','benchmark',[disk]),[])
                part['mountpoints']=['/media/test/TESTUSB']
                with patch.object(module,'volume_mount',return_value=part['mountpoints'][0]) as mount:
                    rows=usb_volume_choices('test','benchmark',[disk])
                    self.assertEqual(rows[0]['mount'],part['mountpoints'][0])
                    mount.assert_called_once_with(part,'test')

        def test_volume_benchmark_mount_validates_device_and_single_path(self):
            disk, part, expected = self.volume_fixture()
            st=self.dst.stat()
            part['mountpoints']=[str(self.dst)]
            part['maj:min']=f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'
            with patch.object(module,'user_mount',return_value=True):
                self.assertEqual(volume_mount(part,'test'),str(self.dst))
                with self.assertRaisesRegex(RuntimeError,'ne correspond pas'):
                    volume_mount(dict(part,**{'maj:min':'999:999'}),'test')
                with self.assertRaisesRegex(RuntimeError,'une seule fois'):
                    volume_mount(dict(part,mountpoints=[str(self.dst),str(self.src)]),'test')
                with patch.object(os,'access',return_value=False):
                    with self.assertRaisesRegex(RuntimeError,'écriture'):
                        volume_mount(part,'test')

        def test_volume_stale_partition_rejected(self):
            disk, part, expected = self.volume_fixture()
            snapshot=volume_identity(part)
            with patch.object(module,'current_disk',return_value=disk):
                self.assertEqual(resolve_usb_volume(expected,snapshot,'test','create'),(disk,part,None))
                part['partuuid']='changed'
                with self.assertRaisesRegex(RuntimeError,'changé'):
                    resolve_usb_volume(expected,snapshot,'test','create')

        def test_volume_replug_same_path_rejected(self):
            disk, part, expected = self.volume_fixture()
            with patch.object(module,'disks',return_value=[disk]),patch.object(module,'identity',return_value=dict(expected,diskseq='new')):
                with self.assertRaisesRegex(RuntimeError,'changé'):
                    resolve_usb_volume(expected,volume_identity(part),'test','create')

        def test_volume_raw_resolver_whole_disk_checks_boundaries(self):
            disk, part, expected = self.volume_fixture()
            disk['path'] = expected['path'] = '/dev/sdz'
            with patch.object(module, 'current_disk', return_value=disk), patch.object(module, 'no_active_swap') as swap, patch.object(module, 'require_unmounted_target') as unmounted, patch.object(module, 'usb_single_storage') as single:
                self.assertEqual(resolve_usb_volume(expected, volume_identity(disk), 'test', 'raw'), (disk, disk, None))
                swap.assert_called_once_with(disk)
                unmounted.assert_called_once_with(disk)
                single.assert_called_once_with(disk)
                unmounted.side_effect = RuntimeError('montage présent')
                with self.assertRaisesRegex(RuntimeError, 'montage présent'):
                    resolve_usb_volume(expected, volume_identity(disk), 'test', 'raw')

        def test_volume_raw_resolver_partition_refused(self):
            disk, part, expected = self.volume_fixture()
            disk['path'] = expected['path'] = '/dev/sdz'
            with patch.object(module, 'current_disk', return_value=disk), patch.object(module, 'no_active_swap') as swap:
                with self.assertRaisesRegex(RuntimeError, 'disque USB entier'):
                    resolve_usb_volume(expected, volume_identity(part), 'test', 'raw')
                swap.assert_not_called()

        def test_volume_raw_disk_with_new_partitions_rejected(self):
            disk, part, expected = self.volume_fixture()
            token=volume_identity(dict(disk,children=[]))
            with patch.object(module,'current_disk',return_value=disk):
                with self.assertRaisesRegex(RuntimeError,'partition'):
                    resolve_usb_volume(expected,token,'test','create')

        def test_volume_privileged_unmounted_and_swap_control(self):
            disk,part,expected=self.volume_fixture()
            config=dict(uid=1000,disk=expected,iso=str(self.src/'test.iso'),iso_identity=['source'],
                        selected_volume=volume_identity(part),mode='create')
            with patch.object(module,'current_disk',return_value=disk),patch.object(module,'source_not_on_target'), \
                    patch.object(module,'source_identity',return_value=['source']),patch.object(pwd,'getpwuid',return_value=Mock(pw_name='test')), \
                    patch.object(module,'no_active_swap') as swap:
                self.assertEqual(ensure_selected(config),(disk,part,'test'))
                swap.assert_called_once_with(disk)
                swap.side_effect=RuntimeError('SWAP actif')
                with self.assertRaisesRegex(RuntimeError,'SWAP'):
                    ensure_selected(config)

        def test_partition_profiles(self):
            disk, part, expected = self.volume_fixture()
            self.assertIs(partition(disk), part)
            with self.assertRaisesRegex(RuntimeError, 'MBR'):
                partition(disk, require_mbr=True)
            with self.assertRaisesRegex(RuntimeError, 'type GPT EFI'):
                partition(dict(disk, children=[dict(part, parttype='wrong')]))
            mbr = dict(part, parttype='0xc', partuuid='1234abcd-01')
            dos = dict(disk, pttype='dos', children=[mbr])
            self.assertIs(partition(dos, mbr['path'], require_mbr=True), mbr)
            with patch.object(module, 'identity', return_value=expected):
                for mode in ('resume', 'verify'):
                    self.assertEqual(len(usb_volume_choices('test', mode, [dos])), 1)
            for bad in (dict(mbr, parttype='0xef'), dict(mbr, parttype='0x1c'),
                        dict(mbr, parttype='0xb'), dict(mbr, partuuid='00000000-01'),
                        dict(mbr, partuuid='1234abcd-02'), dict(mbr, partuuid=None)):
                with self.assertRaises(RuntimeError):
                    partition(dict(dos, children=[bad]))
            for children in ([], [mbr, mbr], [dict(mbr, children=[{'type':'crypt'}])]):
                with self.assertRaises(RuntimeError):
                    partition(dict(dos, children=children))
            with self.assertRaises(RuntimeError):
                partition(dos, '/dev/other1')

        def test_new_windows_layout_command_and_capacity(self):
            disk, _, _ = self.volume_fixture()
            self.assertEqual(creation_partition_args(disk),
                             ('parted', '--script', '--align', 'optimal', disk['path'],
                              'mklabel', 'msdos', 'mkpart', 'primary', 'fat32',
                              '4MiB', '100%', 'set', '1', 'lba', 'on'))
            for size in (None, 4*2**20, MBR_MAX_BYTES+1):
                with self.assertRaisesRegex(RuntimeError, 'Capacité hors profil MBR'):
                    creation_partition_args(dict(disk, size=size))

        def test_recovery_mbr_after_reboot(self):
            cp, disk, part, new = self.recovery_fixture()
            disk['pttype'] = 'dos'
            part.update(parttype='0xc', partuuid='1234abcd-01')
            cp['target']['partuuid'] = part['partuuid']
            with patch.object(module, 'boot_id', return_value='boot-new'), \
                    patch.object(module, 'identity', return_value=new):
                self.assertEqual(locate_recovery_disk(cp, [disk]), (disk, part))
                part['partuuid'] = 'abcd1234-01'
                with self.assertRaisesRegex(RuntimeError, 'identification ambiguë'):
                    locate_recovery_disk(cp, [disk])


        def recovery_fixture(self, serial='USB-SERIAL'):
            old = dict(path='/dev/sda', major_minor='8:0', size=256000000000,
                       serial=serial, model='Test USB', sysfs='/sys/devices/test/sda', diskseq='10')
            part = {'type': 'part', 'path': '/dev/sdb1', 'maj:min': '8:17',
                    'parttype': ESP, 'uuid': 'ABCD-1234', 'partuuid': '12345678-1234-1234-1234-123456789abc',
                    'fstype': 'vfat', 'label': 'BOOTUSB'}
            disk = {'type': 'disk', 'tran': 'usb', 'ro': False, 'pttype': 'gpt',
                    'path': '/dev/sdb', 'model': old['model'], 'size': old['size'], 'children': [part]}
            new = dict(old, path='/dev/sdb', major_minor='8:16', sysfs='/sys/devices/test/sdb', diskseq='23')
            cp = {'boot_id': 'boot-old', 'disk': old, 'mode': 'create', 'iso_sha256': 'a'*64,
                  'target': {'uuid': part['uuid'], 'partuuid': part['partuuid'], 'label': part['label']},
                  'copy_complete': False}
            return cp, disk, part, new

        def test_reprise_apres_redemarrage_renommage_disque(self):
            cp, disk, part, new = self.recovery_fixture()
            with patch.object(module, 'boot_id', return_value='boot-new'), \
                    patch.object(module, 'identity', return_value=new):
                self.assertEqual(locate_recovery_disk(cp, [disk]), (disk, part))

        def test_reprise_meme_instance_sans_serie(self):
            cp, disk, part, _ = self.recovery_fixture(None)
            with patch.object(module, 'boot_id', return_value='boot-old'), \
                    patch.object(module, 'identity', return_value=cp['disk']):
                self.assertEqual(locate_recovery_disk(cp, [disk]), (disk, part))

        def test_refus_sans_serie_apres_redemarrage(self):
            cp, disk, _, new = self.recovery_fixture(None)
            with patch.object(module, 'boot_id', return_value='boot-new'), \
                    patch.object(module, 'identity', return_value=new):
                with self.assertRaisesRegex(RuntimeError, 'identification ambiguë'):
                    locate_recovery_disk(cp, [disk])

        def test_refus_serie_differente(self):
            cp, disk, _, new = self.recovery_fixture()
            new['serial'] = 'AUTRE'
            with patch.object(module, 'boot_id', return_value='boot-new'), \
                    patch.object(module, 'identity', return_value=new):
                with self.assertRaisesRegex(RuntimeError, 'identification ambiguë'):
                    locate_recovery_disk(cp, [disk])

        def test_refus_uuid_ou_partuuid_different(self):
            for field in ('uuid', 'partuuid'):
                cp, disk, part, new = self.recovery_fixture()
                part[field] = 'AUTRE'
                with patch.object(module, 'boot_id', return_value='boot-new'), \
                        patch.object(module, 'identity', return_value=new):
                    with self.assertRaisesRegex(RuntimeError, 'identification ambiguë'):
                        locate_recovery_disk(cp, [disk])

        def test_refus_deux_cles_identiques(self):
            cp, disk, _, new = self.recovery_fixture()
            with patch.object(module, 'boot_id', return_value='boot-new'), \
                    patch.object(module, 'identity', return_value=new):
                with self.assertRaisesRegex(RuntimeError, 'identification ambiguë'):
                    locate_recovery_disk(cp, [disk, dict(disk, path='/dev/sdc')])

        def test_mode_reprise_sans_reformatage(self):
            cp, _, _, _ = self.recovery_fixture()
            self.assertEqual(recovery_mode(cp), 'resume')
            cp['copy_complete'] = True
            self.assertEqual(recovery_mode(cp), 'verify')
            cp['mode'], cp['copy_complete'] = 'verify', False
            self.assertEqual(recovery_mode(cp), 'verify')
            cp['target'] = None
            self.assertIsNone(recovery_mode(cp))
            self.assertIsNone(recovery_mode(None))

        def test_detection_fermeture_anormale(self):
            for active in ('active', 'activating', 'unknown'):
                self.assertEqual(recovery_status({'status': 'running'}, active), 'running')
            for stopped in ('inactive', 'failed'):
                self.assertEqual(recovery_status({'status': 'running'}, stopped), 'interrupted')
                self.assertEqual(recovery_status({'status': 'success'}, stopped), 'success')
                self.assertEqual(recovery_status({'status': 'cancelled'}, stopped), 'cancelled')

        def test_diagnostic_oom_et_redemarrage(self):
            result = subprocess.CompletedProcess([], 0, 'Result=oom-kill\nExecMainCode=2\nExecMainStatus=9\n', '')
            with patch.object(subprocess, 'run', return_value=result):
                self.assertIn('OOM', failure_detail('test.service'))
            with patch.object(module, 'boot_id', return_value='new'):
                self.assertIn('Redémarrage', failure_detail('test.service', {'boot_id': 'old'}))

        def test_checkpoint_atomique_et_persistant(self):
            cp, _, _, _ = self.recovery_fixture()
            # Test the real atomic write without requiring root ownership.
            atomic_json(self.root / 'recovery.json', cp)
            self.assertEqual(load_checkpoint(self.root), cp)
            cp['copy_complete'] = True
            atomic_json(self.root / 'recovery.json', cp)
            self.assertEqual(recovery_mode(load_checkpoint(self.root)), 'verify')
            self.assertFalse(list(self.root.glob('.state-*')))

        def test_iso_modifiee_refusee_avant_montage_ou_formatage(self):
            iso = self.root / 'reference.iso'
            iso.write_bytes(b'ISO modifiee de meme taille')
            job = self.root / 'job'
            job.mkdir()
            cp, disk, part, _ = self.recovery_fixture()
            config = {'mode': 'resume', 'disk': cp['disk'], 'iso': str(iso),
                      'iso_identity': source_identity(iso), 'expected_sha256': 'a'*64,
                      'gid': os.getgid()}
            with patch.object(module, 'ensure_selected', return_value=(disk, part, 'test')), \
                    patch.object(module, 'cmd') as command:
                with self.assertRaisesRegex(RuntimeError, 'empreinte SHA-256'):
                    perform(job, config, self.report, self.guard)
                command.assert_not_called()

        def test_recovery_lance_mode_non_destructif_et_historique(self):
            cp, disk, part, new = self.recovery_fixture()
            iso = self.root / 'reference.iso'
            iso.write_bytes(b'ISO')
            cp.update(iso=str(iso), iso_identity=source_identity(iso))
            job = self.root / ('1'*32)
            job.mkdir()
            atomic_json(job / 'config.json', {'uid': 1000, 'gid': 1000, 'unit': 'old.service',
                         'mode': 'create', 'iso': str(iso), 'disk': cp['disk']})
            atomic_json(job / 'state.json', {'status': 'running', 'message': 'Copie interrompue', 'phase': 2, 'percent': 23})
            atomic_json(job / 'recovery.json', cp)
            with patch.object(module, 'BASE', self.root), \
                    patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'prepare_launch', return_value=1000), \
                    patch.object(module, 'ensure_idle'), \
                    patch.object(module, 'job_by_id', return_value=job), \
                    patch.object(module, 'unit_state', return_value='failed'), \
                    patch.object(module, 'locate_recovery_disk', return_value=(disk, part)), \
                    patch.object(module.pwd, 'getpwuid', return_value=Mock(pw_name='test')), \
                    patch.object(module, 'check_disk'), \
                    patch.object(module, 'no_active_swap') as swap, \
                    patch.object(module, 'source_not_on_target'), \
                    patch.object(module, 'unmount_owned', return_value=[]) as clean, \
                    patch.object(module, 'identity', return_value=new), \
                    patch.object(module, 'failure_detail', return_value='arrêt anormal'), \
                    patch.object(module, 'Reporter') as reporter, \
                    patch.object(module, 'launch_locked') as launch_new:
                recover_latest(job.name)
                clean.assert_called_once_with(job)
                self.assertEqual(swap.call_count, 2)
                config, previous = launch_new.call_args.args
                self.assertEqual(config['mode'], 'resume')
                self.assertEqual(config['previous_job'], job.name)
                self.assertEqual(config['expected_sha256'], cp['iso_sha256'])
                self.assertTrue(config['allow_unmounted'])
                self.assertEqual(config['selected_partuuid'], part['partuuid'])
                self.assertEqual(previous, cp)
                self.assertEqual(reporter.return_value.finish.call_args.args[0], 'interrupted')

        def test_mise_a_jour_refuse_service_actif(self):
            with patch.object(module, 'BASE', self.root), \
                    patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'installed_location', return_value=True), \
                    patch.object(module, 'protected_dir'), \
                    patch.object(module, 'ensure_idle', side_effect=RuntimeError('service actif')), \
                    patch.object(module, 'load_updates') as updates:
                with self.assertRaisesRegex(RuntimeError, 'service actif'):
                    privileged_update('v2.0.0', 'stable', '1', '2', '3')
                updates.assert_not_called()

        def test_mise_a_jour_verrou_commun(self):
            def installed(*args, **kwargs):
                self.assertIs(kwargs['before_install'], require_safe_power)
                with (self.root / 'launch.lock').open('a') as other:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(module, 'BASE', self.root), \
                    patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'installed_location', return_value=True), \
                    patch.object(module, 'protected_dir'), \
                    patch.object(module, 'ensure_idle') as idle, \
                    patch.object(module, 'load_updates') as updates:
                updates.return_value.install_release.side_effect = installed
                privileged_update('v2.0.0', 'stable', '1', '2', '3')
                idle.assert_called_once()
                updates.return_value.install_release.assert_called_once_with('v2.0.0', 'stable', 1, 2, 3, before_install=require_safe_power)
            with (self.root / 'launch.lock').open('a') as other:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def test_mise_a_jour_refuse_verrou_occupe(self):
            with (self.root / 'launch.lock').open('a') as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                with patch.object(module, 'BASE', self.root), \
                        patch.object(module, 'auth_uid', return_value=1000), \
                        patch.object(module, 'installed_location', return_value=True), \
                        patch.object(module, 'protected_dir'), \
                        patch.object(module, 'ensure_idle') as idle:
                    with self.assertRaisesRegex(RuntimeError, 'déjà en cours'):
                        privileged_update('v2.0.0', 'stable', '1', '2', '3')
                    idle.assert_not_called()

        def test_mise_a_jour_refuse_source_non_installee(self):
            with patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'installed_location', return_value=False), \
                    patch.object(module, 'protected_dir') as protected:
                with self.assertRaisesRegex(RuntimeError, 'paquet Debian'):
                    privileged_update('v2.0.0', 'stable', '1', '2', '3')
                protected.assert_not_called()

        def test_report_storage_check_runs_unprivileged(self):
            with patch.object(module.pwd,'getpwuid',return_value=Mock(pw_gid=1000)),patch.object(subprocess,'run',return_value=Mock(returncode=0)) as run:
                self.real_report_storage(1000)
                argv=run.call_args.args[0]
                self.assertEqual(argv[0],'/usr/bin/setpriv');self.assertIn('--reuid=1000',argv);self.assertIn('--regid=1000',argv)
                self.assertIn('--bounding-set=-all',argv);self.assertIn('--reset-env',argv)
                self.assertEqual(argv[-2:],['/opt/mahal/reports.py','--check-storage'])
                run.return_value=Mock(returncode=1,stderr='USB',stdout='')
                with self.assertRaisesRegex(RuntimeError,'USB'): self.real_report_storage(1000)
        def test_report_watcher_drops_privileges(self):
            with patch.object(Path, 'is_file', return_value=True),                     patch.object(subprocess, 'Popen') as popen:
                report_watcher(self.root, {'uid': 1000, 'gid': 1000})
                argv = popen.call_args.args[0]
                self.assertEqual(argv[0], '/usr/bin/setpriv')
                self.assertIn('--reuid=1000', argv)
                self.assertIn('--regid=1000', argv)
                self.assertIn('--no-new-privs', argv)
                self.assertIn('--bounding-set=-all', argv)
                self.assertIn('/opt/mahal/reports.py', argv)
        def test_report_watcher_refuses_root_user(self):
            with patch.object(Path, 'is_file', return_value=True),                     patch.object(subprocess, 'Popen') as popen:
                self.assertIsNone(report_watcher(self.root, {'uid': 0, 'gid': 0}))
                popen.assert_not_called()

        def test_raw_supervisor_requires_confirmation_and_boot(self):
            with patch.object(module, 'BASE', self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(module,'ensure_idle'), patch.object(module,'require_safe_power'), \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_gid=1000)), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(module,'boot_id',return_value='boot'), patch.object(module,'load_raw_integrity') as raw:
                for request in ({},{'confirmation':'EFFACER','boot_id':'old'}):
                    with self.assertRaisesRegex(RuntimeError,'Confirmation'):
                        privileged_benchmark(json.dumps(request),'raw')
                raw.assert_not_called()

        def test_raw_supervisor_passes_only_pinned_disk_and_lock(self):
            with patch.object(module, 'BASE', self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(module,'ensure_idle'), patch.object(module,'require_safe_power') as power, \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_gid=1000,pw_name='user',pw_dir='/home/user')), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(module,'boot_id',return_value='boot'), patch.object(module,'local_block_path'), \
                    patch.object(module,'documents_for_uid',return_value=self.root), \
                    patch.object(module,'load_raw_integrity') as raw, patch.object(subprocess,'run',return_value=Mock(returncode=0)) as run:
                raw.return_value.open_target.return_value=os.open('/dev/null',os.O_RDONLY)
                self.assertEqual(privileged_benchmark(json.dumps({'confirmation':'EFFACER','boot_id':'boot','disk':{'path':'/dev/sda'}}),'raw'),0)
                self.assertEqual(self.incident_run.call_args.args[3],'raw-full')
                argv=run.call_args.args[0]
                self.assertIn('--raw-worker',argv)
                self.assertIn('--bounding-set=-all',argv)
                self.assertEqual(run.call_args.kwargs['pass_fds'],tuple(map(int,argv[-2:])))
                self.assertEqual(power.call_count,2)

        def test_benchmark_supervisor_drops_privileges_and_holds_lock(self):
            with patch.object(module, 'BASE', self.root), \
                    patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'installed_location', return_value=True), \
                    patch.object(module, 'protected_dir'), \
                    patch.object(module, 'ensure_idle') as idle, \
                    patch.object(module.pwd, 'getpwuid', return_value=Mock(pw_gid=1000)), \
                    patch.object(os, 'fstat', return_value=Mock(st_uid=0, st_mode=stat.S_IFREG | 0o600)), \
                    patch.object(subprocess, 'run', return_value=Mock(returncode=0)) as run:
                self.assertEqual(privileged_benchmark('{}', '64'), 0)
                self.incident_volume.assert_called_once()
                self.assertEqual(self.incident_run.call_args.args[3],'sequential')
                idle.assert_called_once()
                argv = run.call_args.args[0]
                self.assertEqual(argv[0], '/usr/bin/setpriv')
                self.assertIn('--reuid=1000', argv)
                self.assertIn('--regid=1000', argv)
                self.assertIn('--no-new-privs', argv)
                self.assertIn('--bounding-set=-all', argv)
                self.assertEqual(run.call_args.kwargs['pass_fds'], (int(argv[-1]),))

        def test_benchmark_supervisor_refuses_active_task(self):
            with patch.object(module, 'BASE', self.root), \
                    patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'installed_location', return_value=True), \
                    patch.object(module, 'protected_dir'), \
                    patch.object(module, 'ensure_idle', side_effect=RuntimeError('active')), \
                    patch.object(module.pwd, 'getpwuid', return_value=Mock(pw_gid=1000)), \
                    patch.object(os, 'fstat', return_value=Mock(st_uid=0, st_mode=stat.S_IFREG | 0o600)), \
                    patch.object(subprocess, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'active'):
                    privileged_benchmark('{}', '64')
                run.assert_not_called()

        def test_benchmark_supervisor_refuses_busy_lock(self):
            with patch.object(module, 'BASE', self.root), \
                    patch.object(module, 'auth_uid', return_value=1000), \
                    patch.object(module, 'installed_location', return_value=True), \
                    patch.object(module, 'protected_dir'), \
                    patch.object(module.pwd, 'getpwuid', return_value=Mock(pw_gid=1000)), \
                    patch.object(os, 'fstat', return_value=Mock(st_uid=0, st_mode=stat.S_IFREG | 0o600)), \
                    patch.object(fcntl, 'flock', side_effect=BlockingIOError), \
                    patch.object(subprocess, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'déjà en cours'):
                    privileged_benchmark('{}', '64')
                run.assert_not_called()

        def eject_fixture(self, mounted=False):
            disk = {'type':'disk', 'path':str(self.root/'fake-dev'), 'kname':'sda',
                    'maj:min':'8:0', 'tran':'usb', 'model':'Test', 'size':1000,
                    'serial':'SERIAL', 'mountpoints':[], 'children':[]}
            part = {'type':'part', 'maj:min':'8:1', 'uuid':'ABCD', 'partuuid':'1234',
                    'mountpoints':['/media/test/USB'] if mounted else []}
            disk['children'] = [part]
            usb = self.root/'usb-physical'; usb.mkdir()
            block = usb/'block'; block.mkdir()
            expected = {'path':disk['path'], 'major_minor':'8:0', 'diskseq':'10',
                        'model':'Test', 'serial':'SERIAL', 'size':1000, 'sysfs':str(block)}
            drive = '/org/freedesktop/UDisks2/drives/test'
            bp = '/org/freedesktop/UDisks2/block_devices/sda'
            pp = bp+'1'
            data = {drive:{DRIVE_IF:{'CanPowerOff':True, 'ConnectionBus':'usb', 'SiblingId':'test'}},
                    bp:{BLOCK_IF:{'DeviceNumber':os.makedev(8,0), 'Drive':drive, 'HintSystem':False}},
                    pp:{BLOCK_IF:{'DeviceNumber':os.makedev(8,1), 'Drive':drive, 'HintSystem':False},
                        UDISKS+'.Partition':{}, UDISKS+'.Filesystem':{}}}
            return disk, part, expected, usb, data, drive, pp

        def test_eject_confirmed_only_after_poweroff_and_disappearance(self):
            disk, _, expected, usb, data, drive, _ = self.eject_fixture()
            power = Mock(side_effect=lambda _: shutil.rmtree(usb))
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,power,Mock())):
                result = eject_disk(expected,'test')
            power.assert_called_once_with(drive)
            self.assertEqual(result['status'],'confirmed')
            self.assertEqual(result['disk'], expected)
            self.assertEqual(result['message'], SAFE_REMOVE)

        def test_eject_disappearance_without_positive_reply_not_success(self):
            disk, _, expected, usb, data, _, _ = self.eject_fixture()
            def error(_):
                shutil.rmtree(usb)
                raise RuntimeError('D-Bus interrompu')
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,error,Mock())):
                with self.assertRaisesRegex(RuntimeError,'interrompu'):
                    eject_disk(expected,'test')

        def test_eject_positive_reply_without_disappearance_refused(self):
            disk, _, expected, usb, data, _, _ = self.eject_fixture()
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,Mock(),Mock())), \
                    patch.object(time,'monotonic',side_effect=[0,6]):
                with self.assertRaisesRegex(RuntimeError,'disparition'):
                    eject_disk(expected,'test')

        def test_eject_refuses_missing_diskseq(self):
            with patch.object(module,'current_disk') as current:
                with self.assertRaisesRegex(RuntimeError,'instance'):
                    eject_disk({'diskseq':None},'test')
                current.assert_not_called()

        def test_eject_refuses_changed_identity(self):
            with patch.object(module,'current_disk',side_effect=RuntimeError('La clé USB a changé.')), \
                    patch.object(module,'udisks_connection') as connection:
                with self.assertRaisesRegex(RuntimeError,'changé'):
                    eject_disk({'diskseq':'1'},'test')
                connection.assert_not_called()

        def test_eject_refuses_swap(self):
            disk, _, expected, usb, _, _, _ = self.eject_fixture()
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap',side_effect=RuntimeError('SWAP actif')), \
                    patch.object(module,'udisks_connection') as connection:
                with self.assertRaisesRegex(RuntimeError,'SWAP'):
                    eject_disk(expected,'test')
                connection.assert_not_called()

        def test_eject_refuses_residual_mount_automatically(self):
            disk, _, expected, usb, data, _, _ = self.eject_fixture(True)
            power, unmount = Mock(), Mock()
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,power,unmount)):
                with self.assertRaisesRegex(RuntimeError,'Montage résiduel'):
                    eject_disk(expected,'test')
            power.assert_not_called(); unmount.assert_not_called()

        def test_eject_manual_normal_unmount(self):
            disk, part, expected, usb, data, drive, pp = self.eject_fixture(True)
            power = Mock(side_effect=lambda _:shutil.rmtree(usb))
            unmount = Mock(side_effect=lambda _:part.update(mountpoints=[]))
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,power,unmount)):
                self.assertEqual(eject_disk(expected,'test',allow_unmount=True)['status'],'confirmed')
            unmount.assert_called_once_with(pp); power.assert_called_once_with(drive)

        def test_eject_manual_busy_mount_refused(self):
            disk, _, expected, usb, data, _, _ = self.eject_fixture(True)
            power, unmount = Mock(), Mock(side_effect=RuntimeError('Volume occupé'))
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,power,unmount)):
                with self.assertRaisesRegex(RuntimeError,'occupé'):
                    eject_disk(expected,'test',allow_unmount=True)
            power.assert_not_called()

        def test_eject_manual_remount_refused(self):
            disk, _, expected, usb, data, _, _ = self.eject_fixture(True)
            power, unmount = Mock(), Mock()  # mount remains present or was immediately remounted
            with patch.object(module,'current_disk',return_value=disk), \
                    patch.object(module,'usb_single_storage',return_value=usb), \
                    patch.object(module,'no_active_swap'), \
                    patch.object(module,'udisks_connection',return_value=(lambda:data,power,unmount)):
                with self.assertRaisesRegex(RuntimeError,'montés'):
                    eject_disk(expected,'test',allow_unmount=True)
            power.assert_not_called()

        def test_udisks_refuses_shared_sibling(self):
            _, _, _, _, data, _, _ = self.eject_fixture()
            data['/other']={DRIVE_IF:{'SiblingId':'test'}}
            with self.assertRaisesRegex(RuntimeError,'partagé'):
                udisks_target(data,os.makedev(8,0))

        def test_udisks_refuses_system_drive(self):
            _, _, _, _, data, _, pp = self.eject_fixture()
            data[pp][BLOCK_IF]['HintSystem']=True
            with self.assertRaisesRegex(RuntimeError,'système'):
                udisks_target(data,os.makedev(8,0))

        def test_udisks_refuses_unsupported(self):
            _, _, _, _, data, drive, _ = self.eject_fixture()
            data[drive][DRIVE_IF]['CanPowerOff']=False
            with self.assertRaisesRegex(RuntimeError,'prise en charge'):
                udisks_target(data,os.makedev(8,0))

        def test_udisks_refuses_ambiguous_device_number(self):
            _, _, _, _, data, drive, _ = self.eject_fixture()
            data['/other']={BLOCK_IF:{'Drive':drive,'DeviceNumber':os.makedev(8,0)}}
            with self.assertRaisesRegex(RuntimeError,'ambigu'):
                udisks_target(data,os.makedev(8,0))

        def test_usb_topology_single_storage_and_multi_lun(self):
            sys_block=self.root/'sysblock'; sys_block.mkdir()
            usb=self.root/'controller'/'1-1'; usb.mkdir(parents=True)
            (usb/'uevent').write_text('DEVTYPE=usb_device\n')
            interface=usb/'1-1:1.0'; interface.mkdir()
            (interface/'bInterfaceClass').write_text('08\n')
            physical=interface/'block'/'sda'; physical.mkdir(parents=True)
            (sys_block/'sda').symlink_to(physical)
            part=physical/'sda1'; part.mkdir(); (part/'partition').write_text('1')
            (sys_block/'sda1').symlink_to(part)
            self.assertEqual(usb_single_storage({'kname':'sda'},sys_block),usb)
            second=interface/'block'/'sdb'; second.mkdir(); (sys_block/'sdb').symlink_to(second)
            with self.assertRaisesRegex(RuntimeError,'unités bloc'):
                usb_single_storage({'kname':'sda'},sys_block)
            (sys_block/'sdb').unlink()
            interface2=usb/'1-1:1.1'; interface2.mkdir(); (interface2/'bInterfaceClass').write_text('03')
            with self.assertRaisesRegex(RuntimeError,'composite'):
                usb_single_storage({'kname':'sda'},sys_block)

        def test_removal_reconnect_new_port_and_reboot_invalidates(self):
            disk, _, expected, usb, _, _, _ = self.eject_fixture()
            shutil.rmtree(usb)
            removal={'status':'confirmed','disk':expected,'usb_path':str(usb),'boot_id':'boot','confirmed_at':time.time()}
            with patch.object(module,'boot_id',return_value='boot'), patch.object(module,'disks',return_value=[]):
                self.assertTrue(removal_is_current(removal))
                self.assertTrue(removal_label({'removal':removal},'success',False).startswith(SAFE_REMOVE))
                self.assertFalse(removal_label({'removal':removal},'success',True).startswith(SAFE_REMOVE))
            with patch.object(module,'boot_id',return_value='boot'), patch.object(module,'disks',return_value=[dict(disk,path='/dev/sdz')]):
                self.assertFalse(removal_is_current(removal))
            with patch.object(module,'boot_id',return_value='newboot'), patch.object(module,'disks',return_value=[]):
                self.assertFalse(removal_is_current(removal))

        def capacity_worker_fixture(self, stage='preflight', *, error=None, cleanup_errors=(), cancelled=False):
            job=self.root/'job'; job.mkdir()
            if cancelled:
                (job/'cancel').touch()
            expected={'path':'/dev/test','diskseq':'123'}
            cfg={'uid':1000,'disk':expected,'coordinated':True}
            fake=Mock(); fake.state={'phase':1,'percent':21}
            failure=CapacityInsufficient('Capacité USB insuffisante',stage,8*2**30,10*2**30)
            result={'status':'confirmed','message':SAFE_REMOVE,'disk':expected}
            def run_eject(*args, **kwargs):
                kwargs['progress']('Éjection ciblée du disque réservé.')
                if error:
                    raise RuntimeError(error)
                return result
            with patch.object(module,'read_json',return_value=cfg), \
                    patch.object(os,'geteuid',return_value=0), patch.object(signal,'signal'), \
                    patch.object(module,'stop_requested',False), \
                    patch.object(module,'Reporter',return_value=fake), patch.object(module,'report_watcher'), \
                    patch.object(module,'finish_report_watcher'), patch.object(module,'perform',side_effect=failure), \
                    patch.object(module,'unmount_owned',return_value=list(cleanup_errors)), \
                    patch.object(module,'cleanup_result',return_value={'message':'Nettoyage terminé.'}), \
                    patch.object(module,'ensure_idle',side_effect=AssertionError('Ne pas attendre la seconde clé')), \
                    patch.object(module,'eject_disk',side_effect=run_eject) as eject, \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_name='test')):
                code=service_worker(job)
            return code, fake, eject, expected

        def test_capacity_failure_ejects_reserved_disk_during_parallel_work(self):
            code,report,eject,expected=self.capacity_worker_fixture()
            self.assertEqual(code,1)
            eject.assert_called_once()
            self.assertEqual(eject.call_args.args,(expected,'test'))
            self.assertTrue(eject.call_args.kwargs['allow_unmount'])
            self.assertEqual(report.state['removal']['status'],'confirmed')
            self.assertEqual(report.state['capacity_failure']['stage'],'preflight')
            self.assertEqual(report.finish.call_args.args[0],'error')
            self.assertIn('Éjection confirmée',report.finish.call_args.args[1])
            self.assertTrue(all(call.args[:2]==(1,21) for call in report.emit.call_args_list))

        def test_capacity_failure_ejection_failure_stays_error(self):
            code,report,eject,_=self.capacity_worker_fixture(error='Volume encore utilisé')
            self.assertEqual(code,1)
            eject.assert_called_once()
            self.assertEqual(report.state['removal']['status'],'not_confirmed')
            self.assertIn('Volume encore utilisé',report.state['removal']['message'])
            self.assertEqual(report.finish.call_args.args[0],'error')
            self.assertIn(UNSAFE_REMOVE,report.finish.call_args.args[1])

        def test_capacity_failure_refuses_ejection_after_cleanup_error(self):
            code,report,eject,_=self.capacity_worker_fixture(cleanup_errors=['Démontage impossible'])
            self.assertEqual(code,1)
            eject.assert_not_called()
            self.assertFalse(report.state['cleanup_unmount_ok'])
            self.assertEqual(report.state['removal']['status'],'not_confirmed')

        def test_capacity_failure_does_not_eject_after_cancellation(self):
            code,report,eject,_=self.capacity_worker_fixture(cancelled=True)
            self.assertEqual(code,1)
            eject.assert_not_called()
            self.assertEqual(report.state['removal']['status'],'not_confirmed')

        def test_capacity_failure_postformat_is_not_reported_as_untouched(self):
            code,report,eject,_=self.capacity_worker_fixture(stage='after_format')
            self.assertEqual(code,1)
            eject.assert_called_once()
            text=capacity_problem_text(report.state)
            self.assertIn('formatage déjà effectué',text)
            self.assertNotIn('avant partitionnement',text)
            self.assertIn('Manque : 2.00 Gio',text)

        def test_capacity_legacy_metadata_and_exact_amounts(self):
            state={'metrics':{'metadata':{'capacity_preflight':{'sufficient':False,'disk_bytes':8*2**30,'required_bytes':10*2**30}}}}
            text=capacity_problem_text(state)
            self.assertIn('CAPACITÉ USB INSUFFISANTE',text)
            self.assertIn('8.00 Gio',text)
            self.assertIn('10.00 Gio',text)
            self.assertIn('2.00 Gio',text)
            self.assertIn('avant partitionnement / formatage',text)
            state['metrics']['metadata']['capacity_preflight']['sufficient']=True
            self.assertEqual(capacity_problem_text(state),'')
            self.assertEqual(capacity_problem_text({}),'')

        def test_capacity_copy_prepare_shortage_is_explicit(self):
            with patch.object(shutil,'disk_usage',return_value=Mock(free=0)):
                with self.assertRaises(CapacityInsufficient) as failure:
                    stage_copy(self.src,self.dst,self.dirs,self.files,self.guard,self.report,self.batch,False)
            self.assertEqual(failure.exception.detail['stage'],'copy_prepare')
            self.assertGreater(failure.exception.detail['required_bytes'],0)
            self.assertEqual(failure.exception.detail['available_bytes'],0)
            self.assertEqual(self.report.metrics.counts['written_bytes'],0)

        def test_recovery_two_independent_chains(self):
            a,b,c,d,e = (f'{i:032x}' for i in range(1,6))
            states = {a:{'status':'interrupted','disk':'/dev/sda'},
                      b:{'status':'interrupted','disk':'/dev/sdb'},
                      c:{'status':'error','previous_job':a,'disk':'/dev/sdb'},
                      d:{'status':'running','previous_job':b,'disk':'/dev/sda'},
                      e:{'status':'queued','previous_job':c,'disk':'/dev/sda'}}
            self.assertEqual(recovery_successors(states,{c,d,e}),{a:e,c:e,b:d})

        def test_recovery_does_not_merge_independent_identical_keys(self):
            a,b = 'a'*32,'b'*32
            states={a:{'model':'USB','disk':'/dev/sda','status':'interrupted'},
                    b:{'model':'USB','disk':'/dev/sda','status':'interrupted'}}
            self.assertEqual(recovery_successors(states,{a,b}),{})

        def test_recovery_ambiguous_lineage_and_cycles_not_collapsed(self):
            a,b,c = 'a'*32,'b'*32,'c'*32
            self.assertEqual(recovery_successors({a:{},b:{'previous_job':a},c:{'previous_job':a}},{b,c}),{})
            self.assertEqual(recovery_successors({a:{'previous_job':b},b:{'previous_job':a}},{a,b}),{})
            self.assertEqual(recovery_successors({a:{'previous_job':a},b:{'previous_job':a}},{a,b}),{})
            self.assertEqual(recovery_successors({a:{'previous_job':c}},{a}),{})

        def test_recovery_invalid_successor_checkpoint_preserves_old_tab(self):
            a,b='a'*32,'b'*32
            old=self.root/a; new=self.root/b; old.mkdir(); new.mkdir()
            (old/'state.json').write_text(json.dumps({'status':'interrupted','unit':'old'}))
            (new/'state.json').write_text(json.dumps({'status':'error','unit':'new','previous_job':a}))
            (new/'recovery.json').write_text('invalid')
            states,reusable=attempt_inventory([old,new])
            self.assertEqual(recovery_successors(states,reusable),{})
            (new/'recovery.json').write_text(json.dumps({'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64}))
            states,reusable=attempt_inventory([old,new])
            self.assertEqual(recovery_successors(states,reusable),{a:b})
            (new/'recovery.json').unlink()
            (new/'state.json').write_text(json.dumps({'status':'success','unit':'new','previous_job':a}))
            states,reusable=attempt_inventory([old,new])
            self.assertEqual(recovery_successors(states,reusable),{a:b})

        def test_recovery_replacements_preserve_busy_unknown_and_cleanup(self):
            a,b,c,d,e,f = (f'{i:032x}' for i in range(1,7))
            def row(ident,busy=False,residual=False,cleanup=True):
                return (ident,{'cleanup_unmount_ok':cleanup},'unknown' if busy else 'inactive',
                        'interrupted',busy,{},residual,True)
            rows={a:row(a),b:row(b,busy=True),c:row(c,residual=True),d:row(d,cleanup=False),e:row(e),f:row(f)}
            self.assertEqual(replacement_tabs({a:f,b:f,c:f,d:f,e:'absent'},rows),{a:f})

        def test_recovery_same_widget_retargets_graph_and_selected_actions(self):
            a,b,c,d='a'*32,'b'*32,'c'*32,'d'*32
            first,second,graph=object(),object(),Mock()
            pages={None:{'page':object()},a:{'page':first,'estimator':'old','graph_window':graph,'restored':True,'absence_since':10},
                   b:{'page':second,'estimator':'second'}}
            remove=Mock(); estimator=object()
            rebind_task_page(pages,a,c,show_new=True,remove_page=remove,new_estimator=lambda:estimator)
            self.assertEqual(page_task_id(pages,first),c)
            self.assertEqual(page_task_id(pages,second),b)
            self.assertIs(pages[c]['estimator'],estimator)
            self.assertIsNone(pages[c]['absence_since'])
            self.assertFalse(pages[c]['restored'])
            graph.destroy.assert_called_once(); remove.assert_not_called()
            rebind_task_page(pages,b,d,show_new=True,remove_page=remove,new_estimator=lambda:object())
            self.assertEqual(page_task_id(pages,first),c)
            self.assertEqual(page_task_id(pages,second),d)
            self.assertNotIn(a,pages); self.assertNotIn(b,pages)

        def test_recovery_duplicate_widget_removed_without_closing_other_task(self):
            a,b,c='a'*32,'b'*32,'c'*32
            old,new,other=object(),object(),object()
            pages={a:{'page':old},b:{'page':new},c:{'page':other}}
            remove=Mock()
            rebind_task_page(pages,a,b,show_new=True,remove_page=remove,new_estimator=Mock())
            self.assertEqual(set(pages),{b,c})
            remove.assert_called_once_with(old)
            self.assertEqual(page_task_id(pages,new),b)
            self.assertEqual(page_task_id(pages,other),c)

        def test_recovery_completed_chain_does_not_reopen_old_page(self):
            a,b='a'*32,'b'*32
            old=object(); pages={a:{'page':old}}
            remove=Mock()
            rebind_task_page(pages,a,b,show_new=False,remove_page=remove,new_estimator=Mock())
            self.assertEqual(pages,{})
            remove.assert_called_once_with(old)
            self.assertFalse(tab_visible(False,'success',initial=True,hidden=False,attention=False))

        def test_interrupted_preparation_without_checkpoint_visible_no_resume(self):
            for state in ({'status':'running'},{'status':'queued'}):
                status=recovery_status(state,'inactive')
                self.assertEqual(status,'interrupted')
                attention=tab_needs_attention(state,status,{})
                self.assertTrue(tab_visible(False,status,initial=True,hidden=False,attention=attention))
                self.assertIsNone(recovery_mode({}))

        def test_archived_cancellation_already_resumed_not_offered(self):
            a,b='a'*32,'b'*32
            jobs=[self.root/a,self.root/b]
            for job in jobs: job.mkdir()
            (jobs[0]/'state.json').write_text(json.dumps({'status':'cancelled','unit':'a'}))
            (jobs[0]/'recovery.json').write_text(json.dumps({'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64,'disk':{'model':'USB'}}))
            (jobs[1]/'state.json').write_text(json.dumps({'status':'success','unit':'b','previous_job':a}))
            with patch.object(module,'user_jobs',return_value=jobs),patch.object(module,'unit_state',return_value='inactive'):
                self.assertEqual(archived_cancellations(1000),[])
            self.assertTrue((jobs[0]/'recovery.json').is_file())

        def test_startup_has_no_automatic_recovery_invocation(self):
            # Structural regression check; GTK itself is exercised on hardware.
            import ast, inspect
            tree=ast.parse(inspect.getsource(gui_main))
            startup=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='startup')
            calls={n.func.id for n in ast.walk(startup) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)}
            self.assertNotIn('offer_recovery',calls)
            self.assertNotIn('invoke',calls)
            self.assertIn('refresh',calls)
            self.assertIn('check_updates',calls)

        def test_dev41_archive_all_terminal_clean(self):
            for status in TERMINAL:
                state={'status':status,'cleanup_unmount_ok':True,'resource_cleanup':{'status':'confirmed'}}
                for unit in INACTIVE_UNITS:
                    self.assertIsNone(tab_archive_blocker(state,unit,False))

        def test_dev41_archive_refuses_busy_unknown_residual(self):
            state={'status':'error','cleanup_unmount_ok':True,'resource_cleanup':{'status':'confirmed'}}
            for unit in ('active','activating','deactivating','unknown','reloading'):
                self.assertIsNotNone(tab_archive_blocker(state,unit,False))
            self.assertIsNotNone(tab_archive_blocker(state,'inactive',True))
            self.assertIsNotNone(tab_archive_blocker(dict(state,cleanup_unmount_ok=False),'inactive',False))
            self.assertIsNotNone(tab_archive_blocker({'status':'error'},'inactive',False))

        def test_dev41_archive_preflight_without_loop_is_not_false_cleanup(self):
            state={'status':'error','cleanup_unmount_ok':True,'resource_cleanup':{
                'status':'not_confirmed','mount_errors':[],'monitor_stopped':True,
                'temporary':{'errors':[]},'loop':{'status':'not_tracked'}}}
            self.assertIsNone(tab_archive_blocker(state,'failed',False))
            for loop in ('remaining','unknown'):
                state['resource_cleanup']['loop']['status']=loop
                self.assertIsNotNone(tab_archive_blocker(state,'failed',False))
            state['resource_cleanup']['loop']['status']='not_tracked'
            state['resource_cleanup']['temporary']['errors']=['temp']
            self.assertIsNotNone(tab_archive_blocker(state,'failed',False))
            self.assertEqual(state['resource_cleanup']['status'],'not_confirmed')

        def test_dev41_closed_ids_are_exact_and_validated(self):
            one,two='a'*32,'b'*32
            self.assertEqual(closed_tab_ids({'schema':1,'ids':[one,two]}),{one,two})
            for malformed in ({}, {'schema':True,'ids':[]}, {'schema':1,'ids':[one,one]},
                    {'schema':1,'ids':['../x']}, {'schema':1,'ids':[None]}):
                with self.assertRaises(RuntimeError):
                    closed_tab_ids(malformed)

        def test_dev41_archive_store_roundtrip_and_corruption(self):
            class TestGuard:
                def open_file(self, path, flags):
                    return os.open(path,flags)
                def atomic_text(self,path,value):
                    atomic_json(path,json.loads(value))
            path=self.root/'closed-tabs.json'
            guard=TestGuard()
            self.assertEqual(read_closed_tabs(path,guard=guard),set())
            one,two='a'*32,'b'*32
            write_closed_tabs(path,{one,two},guard=guard)
            self.assertEqual(read_closed_tabs(path,guard=guard),{one,two})
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            path.write_text('broken')
            with self.assertRaises(ValueError):
                read_closed_tabs(path,guard=guard)
            self.assertEqual(path.read_text(),'broken')

        def test_dev41_archive_store_failed_write_preserves_index(self):
            class RefusingGuard:
                def atomic_text(self,path,value):
                    raise OSError('disk full')
            path=self.root/'closed-tabs.json'
            path.write_text('original')
            with self.assertRaises(OSError):
                write_closed_tabs(path,{'a'*32},guard=RefusingGuard())
            self.assertEqual(path.read_text(),'original')

        def test_tab_completed_hidden_on_startup_but_active_and_recovery_visible(self):
            for status in ('success','error','cancelled','interrupted'):
                self.assertFalse(tab_visible(False,status,initial=True,hidden=False,attention=False))
            self.assertTrue(tab_visible(True,'running',initial=True,hidden=False,attention=False))
            self.assertTrue(tab_visible(True,'error',initial=True,hidden=True,attention=False))
            self.assertTrue(tab_visible(False,'interrupted',initial=True,hidden=False,attention=True))
            self.assertTrue(tab_visible(False,'success',initial=False,hidden=False,attention=False))
            self.assertFalse(tab_visible(False,'success',initial=False,hidden=True,attention=False))

        def test_tab_recovery_and_residual_mounts_preserved(self):
            cp={'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64}
            self.assertTrue(tab_needs_attention({},'interrupted',cp))
            self.assertTrue(tab_needs_attention({},'error',cp))
            self.assertFalse(tab_needs_attention({},'success',cp))
            self.assertFalse(tab_needs_attention({},'error',{}))
            self.assertFalse(tab_needs_attention({'capacity_failure':{'stage':'preflight'}},'error',cp))
            self.assertTrue(tab_needs_attention({},'success',cp,True))
            self.assertTrue(tab_needs_attention({'cleanup_unmount_ok':False},'error',{}))

        def test_cancelled_checkpoint_does_not_restore_tab(self):
            cp={'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64}
            self.assertEqual(recovery_mode(cp), 'resume')
            attention=tab_needs_attention({'cleanup_unmount_ok':True},'cancelled',cp)
            self.assertFalse(attention)
            self.assertFalse(tab_visible(False,'cancelled',initial=True,hidden=False,attention=attention))
            self.assertTrue(tab_visible(True,'cancelled',initial=True,hidden=False,attention=attention))
            self.assertEqual(recovery_mode(cp),'resume')

        def test_cancelled_tab_closes_after_confirmed_absence(self):
            cp={'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64}
            protected=tab_needs_attention({'cleanup_unmount_ok':True},'cancelled',cp)
            self.assertEqual(tab_close_after_absence(False,'cancelled',False,None,10,protected=protected),(10,False))
            self.assertEqual(tab_close_after_absence(False,'cancelled',False,10,16,protected=protected),(10,True))
            self.assertEqual(tab_close_after_absence(False,'cancelled',None,10,20,protected=protected),(None,False))
            self.assertEqual(tab_close_after_absence(False,'cancelled',True,10,20,protected=protected),(None,False))
            self.assertFalse(tab_visible(False,'cancelled',initial=False,hidden=True,attention=False))

        def test_cancelled_residual_mount_still_protects_tab(self):
            cp={'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64}
            for state,residual in (({},True),({'cleanup_unmount_ok':False},False)):
                attention=tab_needs_attention(state,'cancelled',cp,residual)
                self.assertTrue(attention)
                self.assertTrue(tab_visible(False,'cancelled',initial=True,hidden=False,attention=attention))
                self.assertEqual(tab_close_after_absence(False,'cancelled',False,10,20,protected=attention),(None,False))

        def test_archived_cancellations_include_old_jobs_and_refuse_busy(self):
            jobs=[]
            for i,(status,service,valid) in enumerate((('cancelled','inactive',True),('cancelled','failed',True),
                    ('cancelled','active',True),('cancelled','unknown',True),('success','inactive',True),
                    ('cancelled','inactive',False),('interrupted','inactive',True))):
                job=self.root / f'{i:032x}'; job.mkdir(); jobs.append(job)
                (job/'state.json').write_text(json.dumps({'status':status,'unit':str(i)}))
                if valid:
                    (job/'recovery.json').write_text(json.dumps({'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64,'disk':{'model':'USB'}}))
            corrupt=self.root/'corrupt'; corrupt.mkdir(); jobs.append(corrupt)
            (corrupt/'state.json').write_text('invalid')
            services={'0':'inactive','1':'failed','2':'active','3':'unknown'}
            with patch.object(module,'user_jobs',return_value=jobs) as inventory, patch.object(module,'unit_state',side_effect=lambda u: services[u]):
                found=archived_cancellations(1000)
            inventory.assert_called_once_with(1000,recent=None)
            self.assertEqual([x[0] for x in found],jobs[:2])
            self.assertTrue((jobs[0]/'recovery.json').is_file())

        def test_tab_presence_requires_successful_inventory_and_identification(self):
            expected={'path':str(self.root/'gone-device'),'sysfs':str(self.root/'gone-sysfs'),
                      'size':8*2**30,'model':'USB test','serial':'xyz'}
            self.assertIsNone(tab_disk_present(expected,None))
            self.assertIsNone(tab_disk_present({},[]))
            self.assertFalse(tab_disk_present(expected,[]))
            disk={'type':'disk','tran':'usb','path':'/dev/test-new','serial':'xyz','size':expected['size'],'model':'USB test'}
            self.assertTrue(tab_disk_present(expected,[disk]))
            self.assertTrue(tab_disk_present(expected,[dict(disk,serial=None)]))
            self.assertFalse(tab_disk_present(expected,[dict(disk,serial='other')]))
            Path(expected['sysfs']).mkdir()
            self.assertTrue(tab_disk_present(expected,[]))

        def test_tab_auto_close_grace_and_no_reopen_after_dismissal(self):
            since,due=tab_close_after_absence(False,'success',False,None,10)
            self.assertEqual((since,due),(10,False))
            self.assertEqual(tab_close_after_absence(False,'success',False,since,15),(10,False))
            self.assertEqual(tab_close_after_absence(False,'success',False,since,16),(10,True))
            self.assertEqual(tab_close_after_absence(False,'error',False,since,16),(10,True))
            self.assertFalse(tab_visible(False,'success',initial=False,hidden=True,attention=False))
            self.assertTrue(tab_visible(True,'running',initial=False,hidden=True,attention=False))

        def test_tab_never_closes_active_unknown_or_recoverable_protected(self):
            for busy,status,present,protected in ((True,'success',False,False),(False,'running',False,False),
                    (False,'success',None,False),(False,'success',True,False),(False,'interrupted',False,True)):
                self.assertEqual(tab_close_after_absence(busy,status,present,10,20,protected=protected),(None,False))

        def cancellation_worker_fixture(self, *, phase=2, paused=False, marker=True,
                                        writable=True, sync_error=None, unmount_error=None,
                                        eject_error=None, external=False, signal_during_sync=False,
                                        outcome='cancel'):
            job = self.root / 'job'; job.mkdir()
            cp = job / 'recovery.json'
            cp.write_text('checkpoint preserved')
            if marker:
                (job / 'cancel').touch()
            expected = {'path': '/dev/test', 'diskseq': '123'}
            config = {'uid': 1000, 'disk': expected, 'coordinated': True}
            fake = Mock(); fake.state = {'phase': phase, 'percent': 42,
                                         'status': 'paused' if paused else 'running'}
            order = []
            def flush():
                order.append('sync')
                if signal_during_sync:
                    module.stop_requested = True
                if sync_error:
                    raise RuntimeError(sync_error)
            def operation(job, cfg, report, guard):
                self.assertTrue(guard.coordinated)
                guard.pause_flush = flush if writable else None
                if outcome == 'battery':
                    raise BatteryStop(dict(source='battery', percent=9, detected_at=1234, threshold_percent=10))
                if outcome == 'cancel':
                    raise Cancelled('Annulation demandée.')
                if outcome == 'error':
                    raise RuntimeError('Erreur E/S générique')
            def unmount(job):
                order.append('unmount')
                return [unmount_error] if unmount_error else []
            def eject(disk, user, **kwargs):
                order.append('eject')
                self.assertEqual(disk, expected)
                self.assertEqual(user, 'test')
                kwargs['progress']('Démontage contrôlé ; retrait de la seule clé réservée.')
                if eject_error:
                    raise RuntimeError(eject_error)
                return {'status': 'confirmed', 'message': SAFE_REMOVE, 'disk': disk}
            with patch.object(module, 'read_json', return_value=config), \
                    patch.object(os, 'geteuid', return_value=0), patch.object(signal, 'signal'), \
                    patch.object(module, 'stop_requested', external), \
                    patch.object(module, 'Reporter', return_value=fake), patch.object(module, 'report_watcher'), \
                    patch.object(module, 'finish_report_watcher'), patch.object(module, 'perform', side_effect=operation), \
                    patch.object(module, 'unmount_owned', side_effect=unmount), \
                    patch.object(module, 'cleanup_result', return_value={'message': 'Nettoyage terminé.'}), \
                    patch.object(module, 'ensure_idle', side_effect=AssertionError('Une autre clé peut continuer')), \
                    patch.object(module, 'eject_disk', side_effect=eject) as remove, \
                    patch.object(module.pwd, 'getpwuid', return_value=Mock(pw_name='test')):
                code = service_worker(job)
            self.assertEqual(cp.read_text(), 'checkpoint preserved')
            return code, fake, remove, order

        def power_supply(self, name, **values):
            path = self.power_root / name
            path.mkdir(exist_ok=True)
            for k, v in values.items():
                (path/k).write_text(str(v))
            return path

        def test_battery_on_ac_never_stops_even_at_one_percent(self):
            self.power_supply('AC', type='Mains', online=1)
            self.power_supply('BAT0', type='Battery', capacity=1, status='Charging')
            result = power_snapshot()
            self.assertEqual(result['source'], 'ac')
            self.assertEqual(result['percent'], 1)
            self.assertFalse(battery_low(result))
            require_safe_power()

        def test_battery_strict_threshold_and_admission(self):
            self.power_supply('AC', type='Mains', online=0)
            b = self.power_supply('BAT0', type='Battery', capacity=10, status='Discharging')
            self.assertFalse(battery_low(power_snapshot()))
            require_safe_power()
            (b/'capacity').write_text('9')
            self.assertTrue(battery_low(power_snapshot()))
            with self.assertRaisesRegex(RuntimeError,'sous 10'):
                require_safe_power()
            (self.power_root/'AC'/'online').write_text('1')
            self.assertFalse(battery_low(require_safe_power()))

        def test_battery_usb_pd_is_external_power(self):
            self.power_supply('USB-C', type='USB_PD', online=1, scope='System')
            self.power_supply('BAT0', type='Battery', capacity=5, status='Discharging')
            self.assertFalse(battery_low(power_snapshot()))
            self.assertEqual(power_snapshot()['source'],'ac')

        def test_battery_absent_desktop_and_unknown_not_zero(self):
            self.assertIsNone(power_snapshot()['percent'])
            self.assertFalse(battery_low(power_snapshot()))
            self.power_supply('AC', type='Mains', online=1)
            self.power_supply('BAT0', type='Battery', present=0, capacity=0)
            self.assertIsNone(power_snapshot()['percent'])
            self.assertFalse(battery_low(power_snapshot()))

        def test_battery_ignores_peripheral_and_invalid_capacity(self):
            self.power_supply('AC', type='Mains', online=0)
            self.power_supply('hid-keyboard', type='Battery', capacity=1, status='Discharging')
            self.power_supply('mouse', type='Battery', scope='Device', capacity=1)
            self.power_supply('BAT0', type='Battery', capacity='malformed', status='Discharging')
            result = power_snapshot()
            self.assertEqual(result['source'],'battery')
            self.assertIsNone(result['percent'])
            self.assertFalse(battery_low(result))
            self.assertEqual(len(result['batteries']),1)

        def test_battery_aggregate_energy_not_average_percentages(self):
            self.power_supply('AC', type='Mains', online=0)
            self.power_supply('BAT0', type='Battery', capacity=2, energy_now=2, energy_full=100)
            self.power_supply('BAT1', type='Battery', capacity=50, energy_now=50, energy_full=100)
            result = power_snapshot()
            self.assertEqual(result['percent'],26)
            self.assertEqual(result['method'],'energy')
            self.assertFalse(battery_low(result))
            (self.power_root/'BAT1'/'energy_now').write_text('5')
            self.assertEqual(power_snapshot()['percent'],3.5)
            self.assertTrue(battery_low(power_snapshot()))

        def test_battery_discharge_without_ac_attribute(self):
            self.power_supply('BAT0', type='Battery', capacity=9, status='Discharging')
            self.assertTrue(battery_low(power_snapshot()))
            (self.power_root/'BAT0'/'status').write_text('Unknown')
            self.assertFalse(battery_low(power_snapshot()))
            (self.power_root/'BAT0'/'status').write_text('Charging')
            self.assertEqual(power_snapshot()['source'],'ac')

        def test_battery_conflicting_charge_signal_not_assumed_offline(self):
            self.power_supply('AC', type='Mains', online=0)
            self.power_supply('BAT0', type='Battery', capacity=9, status='Charging')
            self.assertEqual(power_snapshot()['source'],'unknown')
            self.assertFalse(battery_low(power_snapshot()))

        def test_battery_monitor_polls_and_latches_after_ac_returns(self):
            reading = {'source':'battery','percent':11}
            now=[0.0]
            sample=Mock(side_effect=lambda: dict(reading))
            monitor=BatteryMonitor(sample, lambda: now[0])
            self.assertIsNone(monitor.poll())
            reading['percent']=9
            now[0]=.5
            self.assertIsNone(monitor.poll())
            self.assertEqual(sample.call_count,1)
            now[0]=1
            self.assertEqual(monitor.poll()['percent'],9)
            reading['source']='ac'
            now[0]=2
            self.assertEqual(monitor.poll()['source'],'battery')
            self.assertEqual(sample.call_count,2)

        def test_power_energy_estimate_and_health(self):
            self.power_supply('AC',type='Mains',online=0)
            self.power_supply('BAT0',type='Battery',status='Discharging',capacity=20,
                              energy_full=40000000,energy_now=8000000,energy_full_design=80000000,power_now=20000000)
            reading=power_snapshot()
            self.assertEqual(reading['estimate_method'],'energy/power')
            self.assertAlmostEqual(reading['seconds_to_stop'],720)
            self.assertEqual(reading['health_percent'],50)
            self.assertTrue(reading['health_complete'])
            self.assertIn('low_charge',battery_risks(reading))
            self.assertIn('worn_battery',battery_risks(reading))
            self.assertIn('short_reserve',battery_risks(reading))
            self.assertFalse(battery_low(reading))

        def test_power_charge_estimate_signed_current(self):
            self.power_supply('BAT0',type='Battery',status='Discharging',capacity=20,charge_full=4000000,
                              charge_now=800000,charge_full_design=5000000,current_now=-4000000)
            r=power_snapshot(); self.assertEqual(r['estimate_method'],'charge/current')
            self.assertAlmostEqual(r['seconds_to_stop'],360)
            self.assertEqual(r['health_percent'],80)

        def test_power_multiple_discharge_same_units(self):
            self.power_supply('BAT0',type='Battery',status='Discharging',energy_full=100,energy_now=20,power_now=100)
            self.power_supply('BAT1',type='Battery',status='Discharging',energy_full=300,energy_now=60,power_now=300)
            r=power_snapshot(); self.assertEqual(r['percent'],20)
            self.assertAlmostEqual(r['seconds_to_stop'],360)

        def test_power_inactive_pack_prevents_prediction(self):
            self.power_supply('BAT0',type='Battery',status='Discharging',energy_full=100,energy_now=20,power_now=100)
            self.power_supply('BAT1',type='Battery',status='Not charging',energy_full=100,energy_now=20,power_now=100)
            self.assertIsNone(reserve_seconds(power_snapshot()))

        def test_power_mixed_units_no_prediction(self):
            self.power_supply('BAT0',type='Battery',status='Discharging',energy_full=100,energy_now=20,power_now=100,capacity=20)
            self.power_supply('BAT1',type='Battery',status='Discharging',charge_full=100,charge_now=20,current_now=100,capacity=20)
            r=power_snapshot(); self.assertEqual(r['percent'],20)
            self.assertIsNone(reserve_seconds(r))

        def test_power_inconsistent_capacity_no_prediction(self):
            self.power_supply('BAT0',type='Battery',status='Discharging',energy_full=100,energy_now=20,power_now=100,capacity=80)
            self.assertIsNone(reserve_seconds(power_snapshot()))

        def test_power_zero_rate_and_unknown_no_prediction(self):
            p=self.power_supply('BAT0',type='Battery',status='Discharging',energy_full=100,energy_now=20,power_now=0)
            self.assertIsNone(reserve_seconds(power_snapshot()))
            (p/'power_now').write_text('invalid')
            self.assertIsNone(reserve_seconds(power_snapshot()))

        def test_power_ac_never_predicts_stop(self):
            self.power_supply('AC',type='Mains',online=1)
            self.power_supply('BAT0',type='Battery',status='Discharging',energy_full=100,energy_now=1,power_now=100,energy_full_design=400)
            r=power_snapshot(); self.assertEqual(r['source'],'ac')
            self.assertIsNone(reserve_seconds(r)); self.assertFalse(battery_low(r)); self.assertIn('ac_discharging',battery_risks(r)); self.assertTrue(power_warning(r))
            monitor=BatteryMonitor(lambda:r,lambda:0)
            self.assertIsNone(monitor.poll(force=True))

        def test_power_confirmed_ac_at_one_percent(self):
            self.power_supply('AC',type='Mains',online=1)
            self.power_supply('BAT0',type='Battery',status='Charging',capacity=1)
            r=power_snapshot(); self.assertEqual(r['source_quality'],'confirmed')
            self.assertEqual(r['external_supplies'],[dict(name='AC',type='Mains',online=True)])
            self.assertFalse(battery_low(r)); self.assertEqual(power_warning(r),'')

        def test_power_ac_discharging_warning_no_stop(self):
            self.power_supply('AC',type='USB_PD',online=1)
            self.power_supply('BAT0',type='Battery',status='Discharging',capacity=1)
            r=require_safe_power(); self.assertEqual(r['source'],'ac')
            self.assertEqual(r['source_quality'],'contradictory')
            self.assertIn('ac_discharging',r['power_issues']); self.assertIsNone(reserve_seconds(r))
            self.assertIn('décharge',power_warning(r)); self.assertIsNone(BatteryMonitor(lambda:r,lambda:0).poll())

        def test_power_inferred_ac_not_confirmed(self):
            self.power_supply('BAT0',type='Battery',status='Charging',capacity=9)
            r=power_snapshot(); self.assertEqual(r['source'],'ac'); self.assertEqual(r['source_quality'],'uncertain')
            self.assertIn('ac_inferred',battery_risks(r)); self.assertFalse(battery_low(r))

        def test_power_offline_charging_contradiction(self):
            self.power_supply('AC',type='Mains',online=0)
            self.power_supply('BAT0',type='Battery',status='Charging',capacity=5)
            r=power_snapshot(); self.assertEqual(r['source'],'unknown'); self.assertEqual(r['source_quality'],'contradictory')
            self.assertIn('offline_charging',battery_risks(r)); self.assertFalse(battery_low(r))

        def test_power_ups_alone_uncertain(self):
            self.power_supply('UPS',type='UPS',online=1)
            r=power_snapshot(); self.assertEqual(r['source'],'ac'); self.assertIn('ups_only',r['power_issues'])
            self.assertNotEqual(r['source_quality'],'confirmed')
            self.power_supply('AC',type='Mains',online=1)
            self.assertEqual(power_snapshot()['source_quality'],'confirmed')

        def test_power_unknown_status_on_ac(self):
            self.power_supply('AC',type='Mains',online=1)
            self.power_supply('BAT0',type='Battery',status='Unknown',capacity=50)
            r=power_snapshot(); self.assertEqual(r['source_quality'],'uncertain'); self.assertIn('pack_status_unknown',battery_risks(r))

        def test_power_peripheral_only_not_desktop_proof(self):
            self.power_supply('mouse',type='Battery',scope='Device',capacity=1,status='Discharging')
            self.power_supply('hid-keyboard',type='Battery',capacity=1,status='Discharging')
            r=power_snapshot(); self.assertEqual(r['source'],'unknown'); self.assertEqual(r['batteries'],[])
            self.assertNotEqual(r['source_quality'],'confirmed')

        def test_power_missing_type_and_invalid_online(self):
            self.power_supply('unreadable')
            self.power_supply('AC',type='Mains',online='invalid')
            r=power_snapshot(); self.assertEqual(r['source'],'unknown')
            self.assertIn('inventory_incomplete',r['power_issues']); self.assertIn('external_online_unknown',r['power_issues'])
            self.assertIsNone(r['external_supplies'][0]['online'])

        def test_power_desktop_known_online_and_absent_pack(self):
            self.power_supply('AC',type='Mains',online=1)
            self.power_supply('BAT0',type='Battery',present=0,status='Discharging',capacity=0)
            self.assertEqual(power_snapshot()['source_quality'],'confirmed')
            (self.power_root/'AC'/'online').write_text('0')
            r=power_snapshot(); self.assertEqual(r['source'],'no-battery'); self.assertEqual(r['source_quality'],'uncertain')
            self.assertIn('no_battery_unconfirmed',battery_risks(r))

        def test_power_multiple_supplies_and_normal_idle_pack(self):
            self.power_supply('AC',type='Mains',online=1)
            self.power_supply('USB',type='USB_PD',online=0)
            self.power_supply('BAT0',type='Battery',status='Not charging',capacity=80)
            self.power_supply('BAT1',type='Battery',status='Full',capacity=100)
            self.assertEqual(power_snapshot()['source_quality'],'confirmed')
            (self.power_root/'BAT1'/'status').write_text('Discharging')
            self.assertEqual(power_snapshot()['source_quality'],'contradictory')

        def test_power_monitor_ac_contradiction_and_recovery(self):
            self.power_supply('AC',type='Mains',online=1)
            b=self.power_supply('BAT0',type='Battery',status='Charging',capacity=9)
            clock=[0.0]; events=[]; monitor=BatteryMonitor(power_snapshot,lambda:clock[0],events.append)
            self.assertIsNone(monitor.poll()); (b/'status').write_text('Discharging'); clock[0]=1
            self.assertIsNone(monitor.poll()); self.assertIn('ac_discharging',events[-1]['risks'])
            clock[0]=2; self.assertIsNone(monitor.poll()); self.assertEqual(len(events),2)
            (b/'status').write_text('Charging'); clock[0]=3; self.assertIsNone(monitor.poll())
            self.assertEqual(events[-1]['reading']['source_quality'],'confirmed'); self.assertEqual(len(events),3)
            (self.power_root/'AC'/'online').write_text('0'); (b/'status').write_text('Discharging'); clock[0]=4
            self.assertEqual(monitor.poll()['stop_reason'],'charge_threshold')

        def test_power_adaptive_uncertain_ac_resets_expansion(self):
            for quality in ('contradictory','uncertain',None):
                p=self.adaptive_ready(); self.assertEqual(p.last['profile'],'expanded')
                d=p.choose(self.adaptive_sample(7),dict(source='ac',source_quality=quality),7,7)
                self.assertEqual((d['profile'],d['file_bytes'],d['volume_bytes'],d['volume_seconds']),('protected',32*2**20,128*2**20,5))
                self.assertEqual(p.fast_batches,0); self.assertIsNone(p.healthy_since)
                self.assertEqual(self.adaptive_choice(p,8)['profile'],'historical')

        def test_power_adaptive_stale_quality_not_current(self):
            p=self.adaptive_ready()
            self.assertEqual(p.choose(self.adaptive_sample(10),dict(source='ac',source_quality='contradictory'),6,10)['profile'],'historical')
            self.assertEqual(p.fast_batches,0)

        def test_power_warning_not_stop_on_age_or_unknown(self):
            r=dict(source='battery',percent=19,health_percent=30)
            self.assertIn('low_charge',battery_risks(r)); self.assertIn('worn_battery',battery_risks(r))
            self.assertIn('estimate_unknown',battery_risks(r)); self.assertTrue(power_warning(r))
            m=BatteryMonitor(lambda:r,lambda:0)
            self.assertIsNone(m.poll(force=True))
            self.assertTrue(power_warning(dict(source='unknown',percent=None)))
            self.assertFalse(battery_low(dict(source='unknown',percent=1)))

        def power_monitor_fixture(self):
            clock=[0.0]; reading=dict(source='battery',percent=30,seconds_to_stop=240,estimate_method='energy/power',batteries=[dict(name='BAT0')]); events=[]
            return clock,reading,events,BatteryMonitor(lambda:dict(reading),lambda:clock[0],events.append)

        def test_power_prediction_three_spaced_samples_and_latch(self):
            clock,r,events,m=self.power_monitor_fixture()
            self.assertIsNone(m.poll()); clock[0]=1; self.assertIsNone(m.poll()); clock[0]=2
            stop=m.poll(); self.assertEqual(stop['stop_reason'],'estimated_reserve'); self.assertEqual(stop['reserve_confirmations'],3)
            self.assertEqual(events[-1]['kind'],'stop'); self.assertIn('5 min',battery_stop_reason(stop))
            r['source']='ac'; clock[0]=3; self.assertEqual(m.poll(),stop)

        def test_power_force_does_not_count_duplicate_time(self):
            clock,r,events,m=self.power_monitor_fixture()
            for i in range(10): self.assertIsNone(m.poll(force=True))
            self.assertEqual(m.risk_count,1)
            clock[0]=1; self.assertIsNone(m.poll(force=True)); clock[0]=2
            self.assertEqual(m.poll(force=True)['stop_reason'],'estimated_reserve')

        def test_power_prediction_resets_on_safe_sample_or_ac(self):
            clock,r,events,m=self.power_monitor_fixture()
            self.assertIsNone(m.poll()); clock[0]=1; r['seconds_to_stop']=901; self.assertIsNone(m.poll())
            clock[0]=2; r['seconds_to_stop']=240; self.assertIsNone(m.poll()); clock[0]=3; r['source']='ac'; self.assertIsNone(m.poll())
            clock[0]=4; r['source']='battery'; self.assertIsNone(m.poll()); clock[0]=5; self.assertIsNone(m.poll()); clock[0]=6
            self.assertEqual(m.poll()['stop_reason'],'estimated_reserve')
            self.assertTrue(any(e['kind']=='unplugged' for e in events))

        def test_power_prediction_resets_after_gap_or_pack_change(self):
            clock,r,events,m=self.power_monitor_fixture()
            self.assertIsNone(m.poll()); clock[0]=10; self.assertIsNone(m.poll()); clock[0]=11; self.assertIsNone(m.poll())
            r['batteries']=[dict(name='BAT1')]; clock[0]=12; self.assertIsNone(m.poll()); clock[0]=13; self.assertIsNone(m.poll()); clock[0]=14
            self.assertEqual(m.poll()['stop_reason'],'estimated_reserve')

        def test_power_hard_threshold_ignores_missing_or_long_estimate(self):
            for r in (dict(source='battery',percent=9),dict(source='battery',percent=9,seconds_to_stop=50000,estimate_method='energy/power')):
                m=BatteryMonitor(lambda:r,lambda:0)
                self.assertEqual(m.poll()['stop_reason'],'charge_threshold')

        def test_power_unplugged_warns_even_when_charge_high(self):
            clock,r,events,m=self.power_monitor_fixture(); r.update(source='ac',percent=95,seconds_to_stop=None)
            self.assertIsNone(m.poll()); r['source']='battery'; clock[0]=1; self.assertIsNone(m.poll())
            self.assertEqual(events[-1]['kind'],'unplugged'); self.assertIn('Secteur',events[-1]['message'])
            clock[0]=2; self.assertIsNone(m.poll()); self.assertEqual(len(events),2)
            self.assertEqual(m.audit()['power_event_count'],2)

        def test_power_event_failure_never_suppresses_stop(self):
            def broken(_): raise OSError('journal indisponible')
            m=BatteryMonitor(lambda:dict(source='battery',percent=9),lambda:0,on_event=broken)
            self.assertEqual(m.poll()['stop_reason'],'charge_threshold')
            self.assertIn('journal indisponible',m.audit()['power_event_error'])

        def test_power_event_history_bounded(self):
            clock,r,events,m=self.power_monitor_fixture(); r.update(percent=90,seconds_to_stop=None)
            for i in range(80):
                clock[0]=i; r['source']='battery' if i%2 else 'ac'; self.assertIsNone(m.poll())
            self.assertEqual(m.audit()['power_event_count'],80)
            self.assertEqual(len(m.audit()['power_events']),64)

        def test_power_no_estimate_from_bad_method_or_nonfinite(self):
            for change in (dict(estimate_method='other'),dict(seconds_to_stop=float('inf')),dict(seconds_to_stop=float('nan')),dict(seconds_to_stop=True),dict(seconds_to_stop=-1)):
                r=dict(source='battery',percent=30,estimate_method='energy/power',seconds_to_stop=10)
                r.update(change); self.assertIsNone(reserve_seconds(r))

        def test_power_event_preserves_phase_status_and_message(self):
            fake=Mock(); fake.state=dict(phase=2,percent=47,status='paused',message='Pause mémoire')
            notice=dict(message='Secteur débranché.',reading=dict(source='battery',percent=19))
            Reporter.power_event(fake,notice)
            fake.emit.assert_called_once_with(2,47,'Pause mémoire',status='paused',force=True,
                journal_message=notice['message'],power_events=[notice],power_last=notice['reading'],power_event_count=1)
            self.assertEqual(fake.state['status'],'paused')

        def test_battery_each_worker_protected_including_memory_pause(self):
            for name in ('first','second'):
                job=self.root/name; job.mkdir()
                guard=Guard(job, self.report)
                guard.power_monitor=BatteryMonitor(lambda:{'source':'battery','percent':9})
                with self.assertRaises(BatteryStop):
                    guard.cancel()
                # Pause loop calls cancel at each iteration, too.
                guard.coordinated=True
                with patch.object(module,'coordinated_reason',return_value='critical'):
                    with self.assertRaises(BatteryStop):
                        guard.check_coordinated(None)

        def test_battery_transition_during_cooperative_memory_pause(self):
            job=self.root/'paused'; job.mkdir()
            now=[0.0]
            guard=Guard(job,self.report)
            guard.coordinated=True
            guard.power_monitor=BatteryMonitor(lambda:{'source':'battery','percent':11 if now[0]==0 else 9},lambda:now[0])
            flush=Mock()
            with patch.object(module,'coordinated_reason',return_value='priority'), \
                    patch.object(module,'acknowledge_pause'), patch.object(module,'current_cgroup_memory',return_value={}), \
                    patch.object(module,'meminfo',return_value={'MemAvailable':2**30}), patch.object(module,'memory_pressure',return_value=0), \
                    patch.object(time,'sleep',side_effect=lambda n:now.__setitem__(0,now[0]+n)):
                with self.assertRaises(BatteryStop):
                    guard.check_coordinated(flush)
            flush.assert_called_once()
            self.assertEqual(self.report.state['status'],'paused')
            self.assertEqual(self.report.state['pause_reason'],'priority')

        def test_battery_partial_copy_is_repaired_by_existing_resume(self):
            job=self.root/'copy'; job.mkdir()
            valid=self.put(self.dst,'SMS/valid.dat',b'valid')
            mtime=valid.stat().st_mtime_ns
            source=self.src/'SMS/partial.dat'
            target=self.dst/'SMS/partial.dat'
            guard=Guard(job,self.report)
            guard.power_monitor=BatteryMonitor(lambda:{'source':'battery','percent':9})
            with patch.object(module,'CHUNK',4):
                with self.assertRaises(BatteryStop):
                    copy_file(source,target,source.stat().st_size,guard,self.batch,lambda n:None)
            self.assertEqual(target.read_bytes(),b'part')
            self.copy(True)
            self.verify()
            self.assertEqual(target.read_bytes(),source.read_bytes())
            self.assertEqual(valid.stat().st_mtime_ns,mtime)

        def test_battery_critical_preparation_defers_only_battery_not_cancel(self):
            job=self.root/'critical'; job.mkdir()
            guard=Guard(job,self.report)
            guard.power_monitor=BatteryMonitor(lambda:{'source':'battery','percent':9})
            guard.cancel(check_power=False)
            with self.assertRaises(BatteryStop):
                guard.cancel()
            (job/'cancel').touch()
            with self.assertRaises(Cancelled):
                guard.cancel(check_power=False)

        def test_battery_service_flush_then_unmount_keeps_recovery_not_eject(self):
            code,report,eject,order=self.cancellation_worker_fixture(outcome='battery',marker=False)
            self.assertEqual(order,['sync','unmount'])
            self.assertEqual(code,1)
            eject.assert_not_called()
            self.assertEqual(report.finish.call_args.args[0],'interrupted')
            self.assertTrue(report.state['battery_stop']['clean'])
            self.assertEqual(report.state['battery_stop']['sync_status'],'confirmed')
            self.assertEqual(report.state['removal']['status'],'not_confirmed')
            self.assertNotIn('cancellation',report.state)

        def test_battery_stop_paused_worker_and_read_only_worker(self):
            _,report,eject,order=self.cancellation_worker_fixture(outcome='battery',marker=False,paused=True,writable=False,phase=3)
            self.assertEqual(order,['unmount'])
            report.metrics.mark_pause.assert_called_once()
            eject.assert_not_called()
            self.assertTrue(report.state['battery_stop']['clean'])
            self.assertEqual(report.state['battery_stop']['sync_status'],'not_needed')
            self.assertEqual(report.finish.call_args.args[0],'interrupted')

        def test_battery_failed_sync_not_clean(self):
            _,report,eject,order=self.cancellation_worker_fixture(outcome='battery',marker=False,sync_error='E/S')
            self.assertEqual(order,['sync','unmount'])
            self.assertFalse(report.state['battery_stop']['clean'])
            self.assertEqual(report.state['battery_stop']['sync_status'],'failed')
            self.assertEqual(report.finish.call_args.args[0],'error')
            eject.assert_not_called()

        def test_battery_failed_unmount_not_clean(self):
            _,report,eject,order=self.cancellation_worker_fixture(outcome='battery',marker=False,unmount_error='montage occupé')
            self.assertEqual(order,['sync','unmount'])
            self.assertFalse(report.state['battery_stop']['clean'])
            self.assertEqual(report.finish.call_args.args[0],'error')
            eject.assert_not_called()

        def test_battery_sigterm_during_finalization_not_confirmed(self):
            _,report,eject,order=self.cancellation_worker_fixture(outcome='battery',marker=False,signal_during_sync=True)
            self.assertEqual(order,['sync','unmount'])
            self.assertFalse(report.state['battery_stop']['clean'])
            self.assertEqual(report.finish.call_args.args[0],'interrupted')
            eject.assert_not_called()

        def test_battery_summary_records_clean_stop_and_no_success(self):
            m=SessionMetrics()
            state={'status':'interrupted','metrics':m.snapshot(),'battery_stop':{
                'source':'battery','percent':9,'detected_at':1234,'clean':True,'sync_message':'Synchronisation réussie.'}}
            text=task_summary(state)
            self.assertIn('ARRÊT PRÉVENTIF BATTERIE',text)
            self.assertIn('9.0 %',text)
            self.assertIn('Finalisation propre : Confirmée',text)
            self.assertIn('État : interrupted',text)

        def test_battery_tab_restored_after_power_cut(self):
            state={'status':'interrupted','battery_stop':{'clean':True},'cleanup_unmount_ok':True}
            cp={'target':{'uuid':'FAT','partuuid':'GPT'},'iso_sha256':'a'*64}
            self.assertTrue(tab_needs_attention(state,'interrupted',cp))
            self.assertEqual(recovery_mode(cp),'resume')
            self.assertTrue(tab_visible(False,'interrupted',initial=True,hidden=False,attention=True))
            self.assertTrue(tab_needs_attention(state,'interrupted',{}))
            self.assertIsNone(recovery_mode({}))

        def test_cancel_clean_sync_unmount_eject_only_selected_disk(self):
            code, report, eject, order = self.cancellation_worker_fixture()
            self.assertEqual(order, ['sync', 'unmount', 'eject'])
            self.assertEqual(code, 1)
            self.assertEqual(report.finish.call_args.args[0], 'cancelled')
            self.assertEqual(report.state['removal']['status'], 'confirmed')
            self.assertTrue(report.state['cancellation']['clean'])
            self.assertEqual(report.state['cancellation']['sync_status'], 'confirmed')
            self.assertTrue(eject.call_args.kwargs['allow_unmount'])
            self.assertTrue(all(call.args[:2] == (2, 42) for call in report.emit.call_args_list))
            self.assertIn('Création non validée', report.finish.call_args.args[1])

        def test_cancel_while_paused_ends_pause_before_cleanup(self):
            _, report, _, order = self.cancellation_worker_fixture(paused=True)
            self.assertEqual(order, ['sync', 'unmount', 'eject'])
            report.metrics.mark_pause.assert_called_once_with()
            self.assertEqual(report.metrics.method_calls[0][0], 'mark_pause')
            self.assertEqual(report.finish.call_args.args[0], 'cancelled')

        def test_cancel_preparation_unmount_original_volume_with_udisks(self):
            _, report, eject, order = self.cancellation_worker_fixture(phase=1, writable=False)
            self.assertEqual(order, ['unmount', 'eject'])
            self.assertEqual(report.state['cancellation']['sync_status'], 'not_needed')
            self.assertTrue(eject.call_args.kwargs['allow_unmount'])
            self.assertTrue(all(call.args[:2] == (1, 42) for call in report.emit.call_args_list))

        def test_cancel_verify_readonly_preserves_partial_verification(self):
            _, report, _, order = self.cancellation_worker_fixture(phase=3, writable=False)
            self.assertEqual(order, ['unmount', 'eject'])
            self.assertEqual(report.finish.call_args.args[0], 'cancelled')
            self.assertTrue(all(call.args[:2] == (3, 42) for call in report.emit.call_args_list))

        def test_cancel_sync_failure_never_powers_off(self):
            _, report, eject, order = self.cancellation_worker_fixture(sync_error='syncfs EIO')
            self.assertEqual(order, ['sync', 'unmount'])
            eject.assert_not_called()
            self.assertFalse(report.state['cancellation']['clean'])
            self.assertEqual(report.state['cancellation']['sync_status'], 'failed')
            self.assertEqual(report.state['removal']['status'], 'not_confirmed')
            self.assertEqual(report.finish.call_args.args[0], 'error')
            self.assertIn('syncfs EIO', report.finish.call_args.args[1])

        def test_cancel_unmount_failure_never_powers_off(self):
            _, report, eject, order = self.cancellation_worker_fixture(unmount_error='Montage occupé')
            self.assertEqual(order, ['sync', 'unmount'])
            eject.assert_not_called()
            self.assertFalse(report.state['cleanup_unmount_ok'])
            self.assertFalse(report.state['cancellation']['clean'])
            self.assertEqual(report.finish.call_args.args[0], 'error')

        def test_cancel_ejection_failure_keeps_cancelled_and_warns(self):
            _, report, eject, order = self.cancellation_worker_fixture(eject_error='PowerOff refusé')
            self.assertEqual(order, ['sync', 'unmount', 'eject'])
            eject.assert_called_once()
            self.assertTrue(report.state['cancellation']['clean'])
            self.assertEqual(report.state['removal']['status'], 'not_confirmed')
            self.assertEqual(report.finish.call_args.args[0], 'cancelled')
            self.assertIn(UNSAFE_REMOVE, report.finish.call_args.args[1])

        def test_cancel_external_signal_even_with_marker_is_not_clean_cancel(self):
            _, report, eject, order = self.cancellation_worker_fixture(external=True)
            self.assertEqual(order, ['unmount'])
            eject.assert_not_called()
            self.assertNotIn('cancellation', report.state)
            self.assertEqual(report.finish.call_args.args[0], 'interrupted')

        def test_cancel_missing_marker_is_not_clean_cancel(self):
            _, report, eject, order = self.cancellation_worker_fixture(marker=False)
            self.assertEqual(order, ['unmount'])
            eject.assert_not_called()
            self.assertEqual(report.finish.call_args.args[0], 'interrupted')

        def test_cancel_signal_during_sync_prevents_ejection(self):
            _, report, eject, order = self.cancellation_worker_fixture(signal_during_sync=True)
            self.assertEqual(order, ['sync', 'unmount'])
            eject.assert_not_called()
            self.assertFalse(report.state['cancellation']['clean'])
            self.assertEqual(report.finish.call_args.args[0], 'interrupted')

        def test_cancel_marker_does_not_convert_generic_error_to_ejection(self):
            _, report, eject, order = self.cancellation_worker_fixture(outcome='error')
            self.assertEqual(order, ['unmount'])
            eject.assert_not_called()
            self.assertEqual(report.finish.call_args.args[0], 'error')

        def test_cancel_late_marker_after_success_does_not_skip_ejection(self):
            code, report, eject, order = self.cancellation_worker_fixture(outcome='success', writable=False)
            self.assertEqual(code, 0)
            self.assertEqual(order, ['unmount', 'eject'])
            self.assertNotIn('allow_unmount', eject.call_args.kwargs)
            self.assertEqual(report.finish.call_args.args[0], 'success')

        def test_eject_service_preserves_creation_result_on_ejection_failure(self):
            job=self.root/'job'; job.mkdir()
            cfg={'uid':1000,'disk':{'path':'/dev/test'}}
            fake=Mock(); fake.state={}
            with patch.object(module,'read_json',return_value=cfg), \
                    patch.object(os,'geteuid',return_value=0), patch.object(signal,'signal'), \
                    patch.object(module,'Reporter',return_value=fake), patch.object(module,'report_watcher'), \
                    patch.object(module,'finish_report_watcher'), patch.object(module,'perform'), \
                    patch.object(module,'unmount_owned',return_value=[]), \
                    patch.object(module,'eject_disk',side_effect=RuntimeError('Éjection refusée')), \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_name='test')):
                self.assertEqual(service_worker(job),0)
            self.assertEqual(fake.state['removal']['status'],'not_confirmed')
            self.assertEqual(fake.finish.call_args.args[0],'success')
            self.assertIn(UNSAFE_REMOVE,fake.finish.call_args.args[1])

        def test_eject_service_error_does_not_poweroff(self):
            job=self.root/'job'; job.mkdir()
            fake=Mock(); fake.state={}
            with patch.object(module,'read_json',return_value={}), \
                    patch.object(os,'geteuid',return_value=0), patch.object(signal,'signal'), \
                    patch.object(module,'Reporter',return_value=fake), patch.object(module,'report_watcher'), \
                    patch.object(module,'finish_report_watcher'), \
                    patch.object(module,'perform',side_effect=RuntimeError('Erreur SHA-256')), \
                    patch.object(module,'unmount_owned',return_value=[]), patch.object(module,'eject_disk') as eject:
                self.assertEqual(service_worker(job),1)
            eject.assert_not_called()
            self.assertEqual(fake.state['removal']['status'],'not_confirmed')
            self.assertEqual(fake.finish.call_args.args[0],'error')

        def test_eject_manual_lock_refuses_concurrent_operation(self):
            with patch.object(module,'BASE',self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(fcntl,'flock',side_effect=BlockingIOError), patch.object(module,'eject_disk') as eject:
                with self.assertRaisesRegex(RuntimeError,'déjà en cours'):
                    privileged_eject('{}')
            eject.assert_not_called()

        def test_eject_manual_refuses_active_service(self):
            with patch.object(module,'BASE',self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(module,'ensure_idle',side_effect=RuntimeError('Service actif')), \
                    patch.object(module,'eject_disk') as eject:
                with self.assertRaisesRegex(RuntimeError,'actif'):
                    privileged_eject('{}')
            eject.assert_not_called()


        def test_progress_phase_active_excludes_only_its_pauses(self):
            now=[0.0]
            m=SessionMetrics(clock=lambda: now[0],wall=lambda: 10.0)
            now[0]=1; m.switch('copy')
            now[0]=2; m.mark_pause('manual')
            now[0]=5
            self.assertEqual(m.snapshot()['phase_active_seconds']['copy'],1)
            now[0]=6; m.mark_pause()
            now[0]=8; m.switch('verify')
            now[0]=11; m.finish()
            s=m.snapshot()
            self.assertEqual(s['phase_active_seconds']['copy'],3)
            self.assertEqual(s['phase_active_seconds']['verify'],3)
            self.assertEqual(s['pause_seconds'],4)

        def test_audit_swap_file_on_target_and_escaped_name(self):
            disk, part, expected = self.volume_fixture()
            st = Mock(st_mode=stat.S_IFREG, st_dev=os.makedev(8,17))
            stat_fn = Mock(return_value=st)
            with self.assertRaisesRegex(RuntimeError,'SWAP actif'):
                no_active_swap(disk, text='Filename Type Size Used Priority\n/media/test/swap\\040file file 1024 0 -2\n',stat_fn=stat_fn)
            stat_fn.assert_called_once_with('/media/test/swap file')

        def test_audit_swap_block_device_and_unrelated_swap(self):
            disk, part, expected = self.volume_fixture()
            header='Filename Type Size Used Priority\n/dev/test partition 1024 0 -2\n'
            with self.assertRaisesRegex(RuntimeError,'SWAP actif'):
                no_active_swap(disk,text=header,stat_fn=lambda p:Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,17)))
            no_active_swap(disk,text=header,stat_fn=lambda p:Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(253,0)))
            no_active_swap(disk,text='Filename Type Size Used Priority\n')

        def test_audit_swap_unknown_is_not_safe(self):
            disk, part, expected = self.volume_fixture()
            for text in ('','wrong header','Filename Type Size Used Priority\ntruncated'):
                with self.assertRaisesRegex(RuntimeError,'SWAP'):
                    no_active_swap(disk,text=text)
            with self.assertRaisesRegex(RuntimeError,'SWAP actif non vérifiable'):
                no_active_swap(disk,text='Filename Type Size Used Priority\n/dev/test partition 1 0 0\n',stat_fn=Mock(side_effect=FileNotFoundError('disparu')))

        def test_audit_legacy_resume_runs_swap_guard(self):
            disk, part, expected = self.volume_fixture()
            config=dict(uid=1000,disk=expected,iso=str(self.src/'test.iso'),iso_identity=['source'],
                        selected_major=part['maj:min'],selected_uuid=part['uuid'],
                        selected_partuuid=part['partuuid'],allow_unmounted=True,mode='resume')
            with patch.object(module,'current_disk',return_value=disk),patch.object(module,'source_not_on_target'), \
                    patch.object(module,'source_identity',return_value=['source']),patch.object(pwd,'getpwuid',return_value=Mock(pw_name='test')), \
                    patch.object(module,'no_active_swap',side_effect=RuntimeError('SWAP actif')) as swap:
                with self.assertRaisesRegex(RuntimeError,'SWAP actif'):
                    ensure_selected(config)
                swap.assert_called_once_with(disk)

        def test_audit_mountinfo_detects_unlisted_bind_mount(self):
            disk, part, expected = self.volume_fixture()
            safe='1 0 253:0 / / rw - ext4 /dev/dm-0 rw\n'
            require_unmounted_target(disk,text=safe)
            with self.assertRaisesRegex(RuntimeError,'bind mount'):
                require_unmounted_target(disk,text=safe+'2 1 8:17 /sub /hidden rw - vfat /dev/test1 rw\n')
            for bad in ('','corrupt'):
                with self.assertRaisesRegex(RuntimeError,'montages'):
                    require_unmounted_target(disk,text=bad)

        def test_audit_boundary_rejects_late_swap_or_partition_change(self):
            disk, part, expected = self.volume_fixture()
            old = volume_identity(part)
            with patch.object(module,'current_disk',return_value=disk),patch.object(module,'require_unmounted_target') as unmounted, \
                    patch.object(module,'no_active_swap') as swap:
                self.assertIs(destructive_boundary(expected,'test',old),disk)
                unmounted.assert_called_once_with(disk)
                swap.side_effect=RuntimeError('SWAP actif')
                with self.assertRaisesRegex(RuntimeError,'SWAP actif'):
                    destructive_boundary(expected,'test',old)
                swap.side_effect=None
                part['partuuid']='new-partuuid'
                with self.assertRaisesRegex(RuntimeError,'changé avant écriture'):
                    destructive_boundary(expected,'test',old)

        def test_audit_boundary_rejects_changed_disk_or_remount(self):
            disk, part, expected = self.volume_fixture()
            with patch.object(module,'current_disk',side_effect=RuntimeError('clé changée')), \
                    patch.object(module,'no_active_swap') as swap:
                with self.assertRaisesRegex(RuntimeError,'clé changée'):
                    destructive_boundary(expected,'test')
                swap.assert_not_called()
            with patch.object(module,'current_disk',return_value=disk),patch.object(module,'no_active_swap'), \
                    patch.object(module,'require_unmounted_target',side_effect=RuntimeError('remonté')):
                with self.assertRaisesRegex(RuntimeError,'remonté'):
                    destructive_boundary(expected,'test')

        def audit_preparation_boundary_fixture(self, refusal):
            disk, part, expected = self.volume_fixture()
            iso = self.root/'audit.iso'; iso.write_bytes(b'ISO')
            job = self.root/'audit-job'; job.mkdir()
            new_path = self.root/'prepared-partition'; new_path.touch()
            fresh = dict(part, path=str(new_path), partuuid='1234abcd-01', parttype='0xc', uuid=None, fstype=None)
            prepared = dict(disk, pttype='dos', children=[fresh])
            current = [disk]
            commands, boundaries = [], []
            storage_calls=[]
            def storage_check(*args):
                storage_calls.append(args)
                if (refusal=='storage-gpt' and len(storage_calls)==3) or (refusal=='storage-mkfs' and len(storage_calls)==4):
                    fail('Stockage Mahal non sûr')
            def command(*args):
                commands.append(args[0])
                if args[0] == 'parted':
                    self.assertEqual(args, creation_partition_args(disk))
                    current[0] = prepared
                return ''
            def unmounted(target):
                boundaries.append(target)
                if refusal == 'partition' and len(boundaries) == 2:
                    fail('Montage bloc résiduel avant partitionnement.')
                if refusal == 'format' and len(boundaries) == 4:
                    # Snapshot captured immediately after creation of the MBR.
                    fresh['partuuid'] = 'unexpected-uuid'
            config=dict(mode='create',disk=expected,iso=str(iso),iso_identity=source_identity(iso),gid=os.getgid())
            with patch.object(module,'ensure_selected',return_value=(disk,part,'test')), \
                    patch.object(module,'current_disk',side_effect=lambda *a:current[0]), \
                    patch.object(module,'no_active_swap'),patch.object(module,'require_unmounted_target',side_effect=unmounted), \
                    patch.object(module,'inventory',return_value=(self.dirs,self.files)), \
                    patch.object(module,'loop_inventory',return_value=[]),patch.object(module,'mount_entries',return_value=[]), \
                    patch.object(module,'run_wim_verify'),patch.object(os,'fchown'),patch.object(module,'cmd',side_effect=command), \
                    patch.object(module,'require_job_storage',side_effect=storage_check):
                with self.assertRaisesRegex(RuntimeError,'Montage bloc résiduel|changé avant écriture|Stockage Mahal non sûr'):
                    perform(job,config,self.report,self.guard)
            return commands

        def test_audit_perform_refuses_before_parted(self):
            self.assertEqual(self.audit_preparation_boundary_fixture('partition'),['mount'])

        def test_audit_perform_refuses_before_mkfs(self):
            self.assertEqual(self.audit_preparation_boundary_fixture('format'),['mount','parted','partprobe','udevadm'])

        def test_storage_refusal_before_parted(self):
            self.assertEqual(self.audit_preparation_boundary_fixture('storage-gpt'),['mount'])
        def test_storage_refusal_before_mkfs(self):
            self.assertEqual(self.audit_preparation_boundary_fixture('storage-mkfs'),['mount','parted','partprobe','udevadm'])
        def test_audit_source_on_fuse_tree_even_with_different_device(self):
            disk, part, expected = self.volume_fixture()
            part['mountpoints']=[str(self.src)]
            iso=self.src/'reference.iso'; iso.write_bytes(b'ISO')
            with self.assertRaisesRegex(RuntimeError,'arborescence'):
                source_not_on_target(iso,disk)
            outside=self.dst/'reference.iso'; outside.write_bytes(b'ISO')
            source_not_on_target(outside,disk)
            alias=self.dst/'alias.iso'; alias.symlink_to(iso)
            with self.assertRaisesRegex(RuntimeError,'arborescence'):
                source_not_on_target(alias,disk)

        def fat_preflight_fixture(self, code=0, error=None, late_change=False):
            disk, part, expected = self.volume_fixture()
            job = self.root / 'fat-job'; job.mkdir()
            old = volume_identity(part)
            calls = []
            def run(node, identity, path, guard, gid, boundary):
                calls.append((node, identity))
                path.write_bytes(b'fsck simulated output\n')
                if late_change:
                    part['partuuid'] = 'changed'
                if error is not None:
                    raise error
                return code
            def boundary(identity, user, selected):
                self.assertEqual(selected, old)
                if volume_identity(part) != old:
                    fail('partition changée')
                return disk
            with patch.object(module, 'destructive_boundary', side_effect=boundary), \
                    patch.object(module, 'run_readonly_fat_check', side_effect=run):
                if code == 0 and error is None and not late_change:
                    fat_preflight(job, expected, 'test', old, self.report, self.guard, os.getgid())
                else:
                    with self.assertRaises((RuntimeError, Cancelled, BatteryStop)):
                        fat_preflight(job, expected, 'test', old, self.report, self.guard, os.getgid())
            self.assertEqual(len(calls), 1)
            self.assertIn('fsck simulated output', self.report.state['fat_check']['output_excerpt'])
            return self.report.state['fat_check']

        def test_fat_preflight_clean(self):
            result = self.fat_preflight_fixture()
            self.assertEqual((result['status'], result['returncode']), ('clean', 0))

        def test_fat_preflight_anomaly_blocks(self):
            result = self.fat_preflight_fixture(1)
            self.assertEqual((result['status'], result['returncode']), ('anomaly', 1))

        def test_fat_preflight_usage_error_blocks(self):
            result = self.fat_preflight_fixture(2)
            self.assertEqual((result['status'], result['returncode']), ('unavailable', 2))

        def test_fat_preflight_io_error_blocks(self):
            result = self.fat_preflight_fixture(6)
            self.assertEqual((result['status'], result['returncode']), ('unavailable', 6))

        def test_fat_preflight_missing_tool_blocks(self):
            result = self.fat_preflight_fixture(error=FileNotFoundError('fsck.fat'))
            self.assertEqual(result['status'], 'unavailable')
            self.assertIsNone(result['returncode'])

        def test_fat_preflight_interruption_blocks(self):
            result = self.fat_preflight_fixture(error=Cancelled('annulation'))
            self.assertEqual(result['status'], 'interrupted')

        def test_fat_preflight_changed_partition_blocks(self):
            result = self.fat_preflight_fixture(late_change=True)
            self.assertEqual(result['status'], 'unavailable')

        def test_fat_preflight_initial_boundary_blocks_before_fsck(self):
            disk, part, expected = self.volume_fixture()
            with patch.object(module, 'destructive_boundary', side_effect=RuntimeError('volume remonté')), \
                    patch.object(module, 'run_readonly_fat_check') as check:
                with self.assertRaisesRegex(RuntimeError, 'volume remonté'):
                    fat_preflight(self.root, expected, 'test', volume_identity(part), self.report, self.guard, os.getgid())
                check.assert_not_called()
            self.assertEqual(self.report.state['fat_check']['status'], 'unavailable')

        def test_fat_check_log_excerpt_is_bounded(self):
            path = self.root / 'large.log'; path.write_bytes(b'x' * 10000 + b'END')
            excerpt, size, truncated = fat_check_log(path)
            self.assertEqual(size, 10003)
            self.assertTrue(truncated)
            self.assertEqual(len(excerpt), 8192)
            self.assertTrue(excerpt.endswith('END'))

        def test_hash_stable_mismatch_records_both_reads(self):
            rel = Path('SMS/corrupt.dat')
            self.put(self.dst, str(rel), b'XXXXX')
            reopen = Mock()
            self.assertFalse(compare_file_hashes(self.src, self.dst, rel, 5, self.guard,
                             self.report, phase=3, recheck=reopen))
            reopen.assert_called_once_with()
            incident = self.report.state['hash_incidents'][0]
            self.assertEqual(incident['classification'], 'stable_mismatch')
            self.assertEqual(incident['attempts'][0]['target_sha256'], hashlib.sha256(b'XXXXX').hexdigest())
            self.assertEqual(incident['attempts'][0]['target_sha256'], incident['attempts'][1]['target_sha256'])
            self.assertTrue(self.report.state['write_inhibited'])
            self.assertEqual(self.report.metrics.counts['hash_diagnostic_bytes'], 10)

        def test_hash_conforming_does_not_reopen(self):
            rel = Path('SMS/valid.dat')
            self.put(self.dst, str(rel), b'valid')
            reopen = Mock()
            self.assertTrue(compare_file_hashes(self.src, self.dst, rel, 5, self.guard,
                            self.report, phase=3, recheck=reopen))
            reopen.assert_not_called()
            self.assertEqual(self.report.state['hash_incidents'], [])

        def test_hash_unstable_target_blocks_resume_before_write(self):
            rel = Path('SMS/corrupt.dat')
            target = self.put(self.dst, str(rel), b'XXXXX')
            prepare = Mock()
            with self.assertRaisesRegex(RuntimeError, 'cible instable'):
                stage_copy(self.src, self.dst, self.dirs, self.files, self.guard,
                           self.report, self.batch, True, prepare_write=prepare,
                           recheck=lambda: target.write_bytes(b'YYYYY'))
            prepare.assert_not_called()
            self.assertFalse((self.dst / 'efi').exists())
            self.assertEqual(self.report.metrics.counts['written_bytes'], 0)
            self.assertTrue(self.report.state['write_inhibited'])
            self.assertEqual(self.report.state['hash_incidents'][0]['classification'], 'unstable_target')

        def test_hash_transient_match_is_not_success(self):
            rel = Path('SMS/corrupt.dat')
            target = self.put(self.dst, str(rel), b'XXXXX')
            with self.assertRaisesRegex(RuntimeError, 'transitoire'):
                compare_file_hashes(self.src, self.dst, rel, 5, self.guard, self.report,
                                    phase=3, recheck=lambda: target.write_bytes(b'ABCDE'))
            self.assertEqual(self.report.state['hash_incidents'][0]['classification'], 'transient_match')
            self.assertTrue(self.report.state['write_inhibited'])

        def test_hash_source_instability_is_distinct(self):
            rel = Path('SMS/corrupt.dat')
            self.put(self.dst, str(rel), b'XXXXX')
            with self.assertRaisesRegex(RuntimeError, 'source instable'):
                compare_file_hashes(self.src, self.dst, rel, 5, self.guard, self.report,
                                    phase=2, recheck=lambda: (self.src / rel).write_bytes(b'YYYYY'))
            self.assertEqual(self.report.state['hash_incidents'][0]['classification'], 'unstable_source')
            self.assertTrue(self.report.state['write_inhibited'])

        def test_hash_eio_separate_from_mismatch(self):
            rel = Path('SMS/corrupt.dat')
            self.put(self.dst, str(rel), b'XXXXX')
            with patch.object(module, 'digest_file', side_effect=[b'a'*32, OSError(5, 'EIO')]):
                with self.assertRaisesRegex(RuntimeError, 'Erreur de lecture/contrôle cible'):
                    compare_file_hashes(self.src, self.dst, rel, 5, self.guard, self.report, phase=3)
            item = self.report.state['hash_incidents'][0]
            self.assertEqual(item['classification'], 'read_error')
            self.assertEqual(item['attempts'][0]['errno'], 5)
            self.assertEqual(self.report.metrics.counts['divergent_files_observed'], 0)

        def test_hash_cancel_persists_first_mismatch(self):
            rel = Path('SMS/corrupt.dat')
            self.put(self.dst, str(rel), b'XXXXX')
            with self.assertRaises(Cancelled):
                compare_file_hashes(self.src, self.dst, rel, 5, self.guard, self.report, phase=2,
                                    recheck=Mock(side_effect=Cancelled('annulé')))
            item = self.report.state['hash_incidents'][0]
            self.assertEqual(item['classification'], 'pending')
            self.assertEqual(len(item['attempts']), 1)
            self.assertTrue(self.report.state['write_inhibited'])

        def test_hash_reopen_failure_inhibits_writes(self):
            rel = Path('SMS/corrupt.dat')
            self.put(self.dst, str(rel), b'XXXXX')
            with self.assertRaisesRegex(RuntimeError, 'remontage'):
                compare_file_hashes(self.src, self.dst, rel, 5, self.guard, self.report, phase=2,
                                    recheck=Mock(side_effect=RuntimeError('remontage impossible')))
            self.assertEqual(self.report.state['hash_incidents'][0]['classification'], 'confirmation_failed')
            self.assertTrue(self.report.state['write_inhibited'])

        def test_hash_stable_resume_reopens_before_writes(self):
            rel = Path('SMS/corrupt.dat')
            target = self.put(self.dst, str(rel), b'XXXXX')
            order = []
            def prepare():
                self.assertEqual(target.read_bytes(), b'XXXXX')
                self.assertFalse((self.dst / 'efi').exists())
                order.append('rw')
            stage_copy(self.src, self.dst, self.dirs, self.files, self.guard,
                       self.report, self.batch, True, prepare_write=prepare,
                       recheck=lambda: order.append('ro'))
            self.assertEqual(order, ['ro', 'rw'])
            self.assertEqual(target.read_bytes(), b'ABCDE')
            self.verify()

        def test_hash_limit_blocks_before_any_write(self):
            rel = Path('SMS/corrupt.dat')
            target = self.put(self.dst, str(rel), b'XXXXX')
            prepare = Mock()
            with patch.object(module, 'HASH_INCIDENT_LIMIT', 1):
                with self.assertRaisesRegex(RuntimeError, 'Limite'):
                    stage_copy(self.src, self.dst, self.dirs, self.files, self.guard,
                               self.report, self.batch, True, prepare_write=prepare)
            prepare.assert_not_called()
            self.assertEqual(target.read_bytes(), b'XXXXX')
            self.assertTrue(self.report.state['write_inhibited'])

        def test_hash_recovery_inhibited_is_readonly(self):
            self.assertEqual(safe_recovery_mode('resume', {'write_inhibited': True}), 'verify')
            self.assertEqual(safe_recovery_mode('resume', {'write_inhibited': False}), 'resume')
            self.assertEqual(safe_recovery_mode('verify', {'write_inhibited': True}), 'verify')

        def test_audit_exhaustive_mixed_categories(self):
            self.copy()
            (self.dst / 'SMS/valid.dat').unlink()
            self.put(self.dst, 'SMS/corrupt.dat', b'XXXXX')
            self.put(self.dst, 'SMS/partial.dat', b'x')
            self.put(self.dst, 'extra.dat', b'extra')
            (self.dst / 'emptydir').rmdir()
            with self.assertRaisesRegex(RuntimeError, 'vérification exhaustive'):
                self.verify()
            a = self.report.state['verification_audit']; c = a['categories']
            self.assertTrue(a['complete'])
            self.assertEqual(c['divergent']['files'], 2)
            self.assertEqual(c['missing']['files'], 1)
            self.assertEqual(c['unchecked']['files'], 0)
            self.assertEqual(c['conforming']['files'], len(self.files)-3)
            self.assertEqual(a['extra_bytes'], 5)
            self.assertEqual(a['missing_dirs'], 1)
            self.assertEqual(sum(x['bytes'] for x in c.values()), sum(n for _, n in self.files))
            self.assertEqual(self.report.state['integrity'], 'échec — vérification complète')
            self.assertEqual((self.dst / 'SMS/corrupt.dat').read_bytes(), b'XXXXX')

        def test_audit_complete_healthy(self):
            self.copy(); self.verify()
            a = self.report.state['verification_audit']
            self.assertTrue(a['complete'])
            self.assertEqual(a['categories']['conforming']['files'], len(self.files))
            self.assertEqual(a['categories']['unchecked']['bytes'], 0)
            self.assertEqual(a['issue_records'], 0)

        def test_audit_stable_divergences_no_resume_limit(self):
            self.copy()
            self.put(self.dst, 'SMS/corrupt.dat', b'XXXXX')
            self.put(self.dst, 'SMS/valid.dat', b'YYYYY')
            with patch.object(module, 'HASH_INCIDENT_LIMIT', 1):
                with self.assertRaisesRegex(RuntimeError, 'vérification exhaustive'):
                    self.verify()
            a = self.report.state['verification_audit']
            self.assertTrue(a['complete'])
            self.assertEqual(a['categories']['divergent']['files'], 2)
            self.assertEqual(a['hash_events'], 4)
            self.assertEqual(len(self.report.state['hash_incidents']), 1)
            final = [x['diagnostic'] for x in self.report.verification_events if x['kind']=='hash_diagnostic' and x['diagnostic']['classification']=='stable_mismatch']
            self.assertEqual(len(final), 2)
            self.assertTrue(all(len(x['attempts'])==2 for x in final))

        def test_audit_unstable_stops_with_unchecked(self):
            self.copy()
            target = self.dst / 'SMS/corrupt.dat'
            target.write_bytes(b'XXXXX')
            with self.assertRaisesRegex(RuntimeError, 'cible instable'):
                stage_verify(self.src,self.dst,self.dirs,self.files,self.guard,self.report,recheck=lambda:target.write_bytes(b'YYYYY'))
            a = self.report.state['verification_audit']; c=a['categories']
            self.assertFalse(a['complete'])
            self.assertEqual(c['unstable']['files'],1)
            self.assertGreater(c['unchecked']['files'],0)
            self.assertTrue(self.report.state['write_inhibited'])
            self.assertIn('Support non fiable', qualification_axes(self.report.state)['support'])

        def test_audit_eio_is_unreadable_not_divergent(self):
            self.copy()
            with patch.object(module,'digest_file',side_effect=[b'a'*32,OSError(5,'EIO')]):
                with self.assertRaisesRegex(RuntimeError,'Erreur de lecture'):
                    self.verify()
            a = self.report.state['verification_audit']; c=a['categories']
            self.assertEqual(c['unreadable']['files'],1)
            self.assertEqual(c['divergent']['files'],0)
            self.assertFalse(a['complete'])
            self.assertEqual(unresolved_read_alert(self.report.state)['error_side'],'target')

        def test_audit_conflict_never_follows_symlink(self):
            self.copy()
            target = self.dst/'SMS/valid.dat'; target.unlink()
            target.symlink_to(self.src/'SMS/valid.dat')
            with self.assertRaisesRegex(RuntimeError, 'vérification exhaustive'):
                self.verify()
            a=self.report.state['verification_audit']
            self.assertTrue(a['complete'])
            self.assertEqual(a['categories']['conflict']['files'],1)
            self.assertTrue(target.is_symlink())

        def test_audit_casefold_actual_file_and_conflict(self):
            self.copy()
            target=self.dst/'SMS/valid.dat'
            target.rename(target.with_name('VALID.DAT'))
            self.verify()
            target.write_bytes(b'valid')
            with self.assertRaisesRegex(RuntimeError, 'vérification exhaustive'):
                self.verify()
            self.assertEqual(self.report.state['verification_audit']['categories']['conflict']['files'],1)

        def test_audit_cancel_keeps_unchecked(self):
            self.copy()
            self.guard.check.side_effect=Cancelled('annulé')
            with self.assertRaises(Cancelled):
                self.verify()
            a=self.report.state['verification_audit']
            self.assertFalse(a['complete'])
            self.assertFalse(a['tree_complete'])
            self.assertEqual(a['categories']['unchecked']['files'],len(self.files))
            self.assertEqual(self.report.state['integrity'],'vérification incomplète')

        def test_audit_prior_unstable_no_automatic_rehabilitation(self):
            self.copy()
            self.report.state['prior_read_alert']={'classification':'unstable_target','message':'lecture incohérente'}
            with self.assertRaisesRegex(RuntimeError,'alerte antérieure non levée'):
                self.verify()
            a=self.report.state['verification_audit']
            self.assertTrue(a['complete'])
            self.assertEqual(a['categories']['conforming']['files'],len(self.files))
            self.assertEqual(self.report.state['integrity'],'contrôle conforme — alerte antérieure non levée')
            self.assertEqual(safe_recovery_mode('resume',self.report.state),'verify')
            self.assertIn('Support non fiable',qualification_axes(self.report.state)['support'])

        def test_audit_legacy_alert_distinct_from_stable_mismatch(self):
            self.assertIsNone(unresolved_read_alert({'hash_incidents':[{'classification':'stable_mismatch'}]}))
            old={'hash_incidents':[{'classification':'unstable_source','path':'x','attempts':[]}]}
            self.assertEqual(unresolved_read_alert(old)['classification'],'unstable_source')
            self.assertEqual(safe_recovery_mode('resume',old),'verify')
            self.assertIn('source instable',qualification_axes(old)['support'])

        def test_audit_tree_read_error_not_false_missing(self):
            self.copy()
            with patch.object(os,'walk',side_effect=OSError(5,'EIO')):
                with self.assertRaisesRegex(RuntimeError,'Erreur E/S'):
                    self.verify()
            a=self.report.state['verification_audit']
            self.assertFalse(a['tree_complete'])
            self.assertFalse(a['complete'])
            self.assertEqual(a['categories']['missing']['files'],0)
            self.assertEqual(a['categories']['unchecked']['files'],len(self.files))
            self.assertEqual(a['tree_errors'],1)

        def test_audit_missing_known_before_read_error(self):
            self.copy()
            (self.dst/'SMS/missing.dat').unlink()
            with patch.object(module, 'digest_file', side_effect=OSError(5,'EIO')):
                with self.assertRaisesRegex(RuntimeError,'Erreur de lecture'):
                    self.verify()
            a=self.report.state['verification_audit']
            self.assertTrue(a['tree_complete'])
            self.assertFalse(a['complete'])
            self.assertEqual(a['categories']['missing']['files'],1)
            self.assertEqual(a['categories']['unreadable']['files'],1)

        def test_audit_queued_inherited_alert(self):
            alert={'classification':'unstable_target','message':'lecture incohérente'}
            r=Reporter(self.root,{'gid':os.getgid(),'unit':'test','mode':'verify','iso':'ref.iso',
                                  'disk':{'path':'/dev/test'},'prior_read_alert':alert})
            self.assertEqual(r.state['prior_read_alert'],alert)
            self.assertTrue(r.state['write_inhibited'])
            self.assertEqual(unresolved_read_alert(dict(prior_read_alert={'classification':'unstable_source'},
                                                        read_alert=alert)),alert)

        def test_audit_protected_journal(self):
            r=Reporter(self.root,{'gid':os.getgid(),'unit':'test','mode':'verify','iso':'ref.iso','disk':{'path':'/dev/test'}})
            with patch.object(os,'fchown'):
                r.verification_issue({'kind':'missing','path':'épreuve.dat'})
                r.verification_issue({'kind':'divergent','path':'x'})
            p=self.root/'verification-issues.jsonl'
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o640)
            self.assertEqual([json.loads(x)['kind'] for x in p.read_text().splitlines()],['missing','divergent'])

        def repair_fixture(self, *, missing=True, short=True, empty_dir=True):
            self.copy()
            self.put(self.dst, 'SMS/corrupt.dat', b'XXXXX')
            if missing:
                (self.dst / 'SMS/missing.dat').unlink()
            if short:
                self.put(self.dst, 'SMS/partial.dat', b'partial')
            if empty_dir:
                (self.dst / 'emptydir').rmdir()
            self.report = Report()
            self.batch.metrics = self.report.metrics
            with self.assertRaisesRegex(RuntimeError, 'vérification exhaustive'):
                stage_verify(self.src, self.dst, self.dirs, self.files, self.guard, self.report, recheck=Mock())
            self.report.state['status'] = 'error'
            self.audit_job = self.root / 'prior-audit'
            self.audit_job.mkdir()
            (self.audit_job / 'verification-issues.jsonl').write_text(
                ''.join(json.dumps(e) + '\n' for e in self.report.verification_events), encoding='utf-8')
            authorization = repair_authorization(self.audit_job, self.report.state)
            self.prior_repair_state = json.loads(json.dumps(self.report.state))
            self.report = Report()
            self.batch.metrics = self.report.metrics
            return authorization

        def repair_run(self, authorization, *, prepare=None, reopen=None):
            stage_repair(self.src, self.dst, self.dirs, self.files, self.guard, self.report,
                         self.batch, authorization, prepare_write=prepare or Mock(), recheck=reopen or Mock())

        def test_repair_exact_authorized_plan(self):
            p = self.repair_fixture()
            self.assertEqual(set(p['files']), {'SMS/corrupt.dat', 'SMS/partial.dat', 'SMS/missing.dat'})
            self.assertEqual(p['dirs'], ['emptydir'])
            self.assertEqual(p['files']['SMS/corrupt.dat']['target_sha256'], hashlib.sha256(b'XXXXX').hexdigest())
            self.assertEqual(p['files']['SMS/partial.dat']['actual_bytes'], 7)
            self.assertIsNone(p['files']['SMS/missing.dat']['actual_bytes'])

        def test_repair_preserves_conforming_and_final_verification(self):
            p = self.repair_fixture()
            good = self.dst / 'SMS/valid.dat'
            old = good.stat()
            calls = []
            def prepare():
                self.assertEqual((self.dst / 'SMS/corrupt.dat').read_bytes(), b'XXXXX')
                self.assertFalse((self.dst / 'SMS/missing.dat').exists())
                self.assertFalse((self.dst / 'emptydir').exists())
                calls.append('rw')
            self.repair_run(p, prepare=prepare, reopen=lambda: calls.append('ro'))
            self.assertEqual(calls, ['ro', 'ro', 'ro', 'rw'])
            self.assertEqual(good.stat().st_ino, old.st_ino)
            self.assertEqual(good.stat().st_mtime_ns, old.st_mtime_ns)
            self.assertEqual(self.report.metrics.counts['written_bytes'], sum(v['expected_bytes'] for v in p['files'].values()))
            self.assertEqual(self.report.state['repair']['status'], 'awaiting_final_verification')
            self.assertNotEqual(self.report.state['integrity'], 'verified')
            self.assertEqual(len(self.report.state['repair']['completed']), 3)
            self.assertFalse(list(self.dst.rglob('.mahal-repair-*.tmp')))
            self.verify()
            self.assertTrue(self.report.state['verification_audit']['complete'])
            self.assertEqual(self.report.metrics.counts['verified_files'], len(self.files))

        def test_repair_new_defect_refuses_before_write(self):
            p = self.repair_fixture()
            self.put(self.dst, 'SMS/valid.dat', b'WRONG')
            prepare = Mock()
            with self.assertRaisesRegex(RuntimeError, 'hors autorisation'):
                self.repair_run(p, prepare=prepare)
            prepare.assert_not_called()
            self.assertEqual((self.dst / 'SMS/corrupt.dat').read_bytes(), b'XXXXX')
            self.assertFalse((self.dst / 'SMS/missing.dat').exists())
            self.assertEqual(self.report.metrics.counts['written_bytes'], 0)

        def test_repair_new_extra_refuses_before_write(self):
            p = self.repair_fixture()
            self.put(self.dst, 'extra.txt', b'leave')
            prepare = Mock()
            with self.assertRaisesRegex(RuntimeError, 'supplémentaire'):
                self.repair_run(p, prepare=prepare)
            prepare.assert_not_called()
            self.assertEqual((self.dst / 'extra.txt').read_bytes(), b'leave')

        def test_repair_hash_changed_from_prior_blocks(self):
            p = self.repair_fixture(missing=False, short=False, empty_dir=False)
            self.put(self.dst, 'SMS/corrupt.dat', b'YYYYY')
            prepare = Mock()
            with self.assertRaisesRegex(RuntimeError, 'diagnostic précédent'):
                self.repair_run(p, prepare=prepare)
            prepare.assert_not_called()
            self.assertEqual(self.report.state['read_alert']['classification'], 'unstable_target')

        def test_repair_unstable_confirmation_blocks(self):
            p = self.repair_fixture(missing=False, short=False, empty_dir=False)
            prepare = Mock()
            with self.assertRaisesRegex(RuntimeError, 'Lectures instables'):
                self.repair_run(p, prepare=prepare, reopen=lambda: self.put(self.dst, 'SMS/corrupt.dat', b'YYYYY'))
            prepare.assert_not_called()
            self.assertEqual(self.report.state['read_alert']['classification'], 'unstable_target')

        def test_repair_fresh_size_check_refuses_before_write(self):
            p = self.repair_fixture()
            self.put(self.dst, 'SMS/partial.dat', b'new-size')
            prepare = Mock()
            with self.assertRaisesRegex(RuntimeError, 'autorisé a changé'):
                self.repair_run(p, prepare=prepare)
            prepare.assert_not_called()

        def test_repair_insufficient_temp_space_refuses_before_write(self):
            p = self.repair_fixture()
            prepare = Mock()
            with patch.object(shutil, 'disk_usage', return_value=Mock(free=0)):
                with self.assertRaisesRegex(RuntimeError, 'Espace libre insuffisant'):
                    self.repair_run(p, prepare=prepare)
            prepare.assert_not_called()
            self.assertEqual((self.dst / 'SMS/corrupt.dat').read_bytes(), b'XXXXX')

        def test_repair_rw_inventory_change_refuses(self):
            p = self.repair_fixture()
            with self.assertRaisesRegex(RuntimeError, 'supplémentaire'):
                self.repair_run(p, prepare=lambda: self.put(self.dst, 'extra.dat', b'leave'))
            self.assertEqual(self.report.metrics.counts['written_bytes'], 0)
            self.assertFalse((self.dst / 'SMS/missing.dat').exists())

        def test_repair_failed_temporary_keeps_original(self):
            p = self.repair_fixture(missing=False, short=False, empty_dir=False)
            def corrupt_copy(source, target, size, guard, batch, tick, *, exclusive=False):
                self.assertTrue(exclusive)
                with target.open('xb') as f:
                    f.write(b'ZZZZZ')
            with patch.object(module, 'copy_file', side_effect=corrupt_copy):
                with self.assertRaisesRegex(RuntimeError, 'temporaire incorrecte'):
                    self.repair_run(p)
            self.assertEqual((self.dst / 'SMS/corrupt.dat').read_bytes(), b'XXXXX')
            info = self.report.state['repair']
            self.assertEqual((self.dst / info['pending_temp']).read_bytes(), b'ZZZZZ')
            self.assertEqual(info['attempts'], 1)
            self.assertEqual(info['completed'], [])
            self.assertTrue(self.report.state['write_inhibited'])

        def test_repair_cancelled_copy_preserves_temporary_and_original(self):
            p = self.repair_fixture(missing=False, short=False, empty_dir=False)
            def interrupted(source, target, size, guard, batch, tick, *, exclusive=False):
                with target.open('xb') as f:
                    f.write(b'AB')
                raise Cancelled('annulé')
            with patch.object(module, 'copy_file', side_effect=interrupted):
                with self.assertRaises(Cancelled):
                    self.repair_run(p)
            info = self.report.state['repair']
            self.assertEqual(info['status'], 'interrupted')
            self.assertEqual((self.dst / info['pending_temp']).read_bytes(), b'AB')
            self.assertEqual((self.dst / 'SMS/corrupt.dat').read_bytes(), b'XXXXX')
            self.assertEqual(safe_recovery_mode('resume', self.report.state), 'verify')

        def test_repair_bad_journal_rejected(self):
            self.repair_fixture()
            with (self.audit_job / 'verification-issues.jsonl').open('a') as f:
                f.write('{incomplete')
            with self.assertRaisesRegex(RuntimeError, 'incomplet'):
                repair_authorization(self.audit_job, self.prior_repair_state)

        def test_repair_eligibility_limits_and_alerts(self):
            self.repair_fixture()
            original = self.prior_repair_state
            self.assertIsNotNone(repair_counts(original))
            for change in ({'repair_attempted': True}, {'read_alert': {'classification': 'unstable_target'}}, {'status': 'interrupted'}):
                self.assertIsNone(repair_counts(dict(original, **change)))
            for key, value in (('complete', False), ('extra_entries', 1), ('missing_dirs', REPAIR_LIMIT)):
                s = json.loads(json.dumps(original)); s['verification_audit'][key] = value
                self.assertIsNone(repair_counts(s))
            self.assertEqual(safe_recovery_mode('resume', {'repair_attempted': True}), 'verify')

        def test_repair_path_traversal_and_exclusive_write(self):
            for value in ('../outside', '/etc/passwd', 'a/../b', 'a//b', './a', 'a\\b'):
                with self.assertRaisesRegex(RuntimeError, 'Chemin'):
                    repair_relative(value)
            dest = self.put(self.dst, 'existing', b'old')
            with self.assertRaises(FileExistsError):
                copy_file(self.src / 'SMS/valid.dat', dest, 5, self.guard, self.batch, lambda n: None, exclusive=True)
            self.assertEqual(dest.read_bytes(), b'old')

        def test_probe_supervisor_confirmation_distinct(self):
            with patch.object(module, 'BASE', self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(module,'ensure_idle'), patch.object(module,'require_safe_power'), \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_gid=1000)), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(module,'boot_id',return_value='boot'), patch.object(module,'load_raw_integrity') as raw:
                for request,profile in (({'confirmation':'EFFACER','boot_id':'boot'},'probe'),
                        ({'confirmation':'F3PROBE','boot_id':'old'},'probe'),
                        ({'confirmation':'F3PROBE','boot_id':'boot'},'raw')):
                    with self.assertRaisesRegex(RuntimeError,'Confirmation'):
                        privileged_benchmark(json.dumps(request),profile)
                raw.assert_not_called()

        def test_probe_supervisor_preflight_and_unprivileged_descriptor(self):
            benchmark=load_benchmark(); probe=Mock()
            with patch.object(module, 'BASE', self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(module,'ensure_idle'), patch.object(module,'require_safe_power') as power, \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_gid=1000,pw_name='user',pw_dir='/home/user')), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(module,'boot_id',return_value='boot'), patch.object(module,'local_block_path'), \
                    patch.object(module,'documents_for_uid',return_value=self.root), \
                    patch.object(benchmark,'load_probe',return_value=probe), \
                    patch.object(module,'load_raw_integrity') as raw, patch.object(subprocess,'run',return_value=Mock(returncode=0)) as run:
                raw.return_value.open_target.return_value=os.open('/dev/null',os.O_RDONLY)
                self.assertEqual(privileged_benchmark(json.dumps({'confirmation':'F3PROBE','boot_id':'boot','disk':{'path':'/dev/sda'}}),'probe'),0)
                self.assertEqual(self.incident_run.call_args.args[3],'f3probe')
                probe.prerequisites.assert_called_once()
                argv=run.call_args.args[0]
                self.assertIn('--probe-worker',argv)
                self.assertIn('--no-new-privs',argv)
                self.assertIn('--bounding-set=-all',argv)
                self.assertEqual(run.call_args.kwargs['pass_fds'],tuple(map(int,argv[-2:])))
                self.assertEqual(power.call_count,2)

        def test_probe_supervisor_missing_compiler_never_opens_disk(self):
            benchmark=load_benchmark(); probe=Mock(); probe.prerequisites.side_effect=RuntimeError('Compilateur absent')
            with patch.object(module, 'BASE', self.root), patch.object(module,'auth_uid',return_value=1000), \
                    patch.object(module,'installed_location',return_value=True), patch.object(module,'protected_dir'), \
                    patch.object(module,'ensure_idle'), patch.object(module,'require_safe_power'), \
                    patch.object(module.pwd,'getpwuid',return_value=Mock(pw_gid=1000,pw_name='user',pw_dir='/home/user')), \
                    patch.object(os,'fstat',return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o600)), \
                    patch.object(module,'boot_id',return_value='boot'), patch.object(module,'local_block_path'), \
                    patch.object(module,'documents_for_uid',return_value=self.root), \
                    patch.object(benchmark,'load_probe',return_value=probe), \
                    patch.object(module,'load_raw_integrity') as raw:
                with self.assertRaisesRegex(RuntimeError,'Compilateur absent'):
                    privileged_benchmark(json.dumps({'confirmation':'F3PROBE','boot_id':'boot','disk':{'path':'/dev/sda'}}),'probe')
                raw.assert_not_called()

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == '__main__':
    try:
        if len(sys.argv) == 1:
            gui()
        elif sys.argv[1:] == ['--version']:
            print('Mahal ' + VERSION)
        elif sys.argv[1:] == ['--self-test']:
            engine_result = self_test()
            diagnostic_result = load_diagnostics().self_test()
            file_diagnostic_result = load_file_diagnostic().self_test()
            update_result = load_updates().self_test()
            ports_result = load_ports().self_test()
            benchmark_result = load_benchmark().self_test()
            f3_result = load_benchmark().load_f3().self_test()
            raw_result = load_raw_integrity().self_test()
            reports_result = load_reports().self_test()
            storage_result = load_storage_guard().self_test()
            usage_result = load_archive_usage().self_test()
            monitor_result = load_io_monitor().self_test()
            progress_result = load_progress().self_test()
            comparison_result = load_comparison().self_test()
            graph_result = load_graph_archive().self_test()
            qualification_module = load_qualification_history()
            qualification_result = qualification_module.self_test()
            requalification_result = qualification_module.load_requalification().self_test(qualification_module)
            rq = qualification_module.load_requalification()
            requalification_write_result = rq.load_write().self_test(rq,qualification_module,load_raw_integrity())
            requalification_persistence_result = rq.load_persistence().self_test(rq,qualification_module,load_raw_integrity())
            requalification_decision_result = rq.load_decision().self_test(rq,qualification_module)
            requalification_derogation_result = rq.load_derogation().self_test(rq,qualification_module)
            requalification_grant_result = rq.load_grant().self_test(rq,qualification_module)
            requalification_recipe_result = load_requalification_recipe().self_test(rq,qualification_module,sys.modules[__name__])
            incident_result = load_incidents().self_test(qualification_module)
            exchange_result = qualification_module.load_exchange().self_test(qualification_module)
            qualification_exchange_result = qualification_module.load_exchange().load_qualification_exchange().self_test(qualification_module,qualification_module.load_exchange())
            probe_result = load_benchmark().load_probe().self_test(qualification_module)
            cold_result = load_f3_cold().self_test(load_benchmark().load_f3(),load_benchmark(),qualification_module)
            prepare_result = load_test_volume_prepare().self_test()
            archive_result = load_tool_output().self_test()
            reread_result = load_reconnect_check().self_test(qualification_module, load_raw_integrity(), load_benchmark().load_f3(), load_benchmark())
            sys.exit(1 if engine_result or diagnostic_result or file_diagnostic_result or update_result or ports_result or benchmark_result or f3_result or raw_result or reports_result or monitor_result or progress_result or comparison_result or qualification_result or exchange_result or probe_result or reread_result or cold_result or prepare_result or archive_result or qualification_exchange_result or graph_result or storage_result or incident_result or usage_result or requalification_result or requalification_write_result or requalification_persistence_result or requalification_decision_result or requalification_derogation_result or requalification_grant_result or requalification_recipe_result else 0)
        elif len(sys.argv) == 3 and sys.argv[1] == '--prepare-test-volume':
            sys.exit(load_test_volume_prepare().supervise(sys.modules[__name__],sys.argv[2]))
        elif len(sys.argv) == 4 and sys.argv[1] == '--benchmark':
            sys.exit(privileged_benchmark(*sys.argv[2:]))
        elif len(sys.argv) == 6 and sys.argv[1] in ('--benchmark-worker','--raw-worker','--probe-worker','--f3-cold-worker'):
            sys.exit(qualification_worker(*sys.argv[1:]))
        elif len(sys.argv) == 5 and sys.argv[1] == '--benchmark-worker':
            sys.exit(benchmark_worker(*sys.argv[2:]))
        elif len(sys.argv) == 5 and sys.argv[1] == '--f3-cold-worker':
            sys.exit(f3_cold_worker(*sys.argv[2:]))
        elif len(sys.argv) == 5 and sys.argv[1] in ('--raw-worker','--probe-worker','--raw-read-worker'):
            sys.exit(raw_worker(*sys.argv[2:], probe=sys.argv[1]=='--probe-worker', reread=sys.argv[1]=='--raw-read-worker'))
        elif len(sys.argv) == 3 and sys.argv[1] == '--check-update':
            print(json.dumps(load_updates().check(sys.argv[2]), ensure_ascii=False, indent=2))
        elif len(sys.argv) == 7 and sys.argv[1] == '--install-update':
            privileged_update(*sys.argv[2:])
        elif sys.argv[1:] == ['--usb-ports']:
            print(json.dumps(load_ports().snapshot(), ensure_ascii=False, indent=2))
        elif len(sys.argv) == 3 and sys.argv[1] == '--support-warning-json':
            reports = load_reports()
            reports.require_user()
            module = load_qualification_history()
            entries = [e for e in load_diagnostics().discover() if e['identity']['path'] == sys.argv[2]]
            if len(entries) != 1:
                fail('Sélectionne un disque USB détecté par mahal --list-usb.')
            support = support_metadata(entries[0]['disk'])
            local = module.selection_assessment(module.load_history(reports.documents_root(), *module.legacy_paths()), support, 'create')
            protected = module.selection_assessment(module.protected_history(user_dir(os.getuid())), support, 'create')
            print(json.dumps(dict(schema=1, local=local, protected=protected), ensure_ascii=False, indent=2, allow_nan=False))
        elif len(sys.argv) == 4 and sys.argv[1] == '--export-file-diagnostic':
            reports = load_reports(); reports.require_user()
            job = job_by_id(os.getuid(), sys.argv[2])
            refs = load_file_diagnostic().archived_refs(sys.modules[__name__], job)
            matches = [r for r in refs if r.get('path') == sys.argv[3]]
            if len(matches) != 1:
                fail('Référence de fichier archivée absente ou ambiguë.')
            print(load_qualification_history().load_exchange().export_bundle(reports.ensure_folders(), matches[0]))
        elif len(sys.argv) == 3 and sys.argv[1] == '--preview-usb-diagnostic':
            reports = load_reports(); reports.require_user()
            exchange = load_qualification_history().load_exchange()
            print(exchange.preview(exchange.read_json(sys.argv[2])))
        elif len(sys.argv) == 4 and sys.argv[1] == '--import-usb-diagnostic' and sys.argv[3] == '--confirm':
            reports = load_reports(); reports.require_user()
            exchange = load_qualification_history().load_exchange()
            value = exchange.read_json(sys.argv[2])
            print(exchange.preview(value))
            path, created = exchange.import_result(reports.ensure_folders(), value)
            print(('Import enregistré : ' if created else 'Déjà importé : ') + str(path))
        elif len(sys.argv) == 4 and sys.argv[1] == '--export-usb-qualification' and sys.argv[3] == '--confirm':
            reports = load_reports(); reports.require_user()
            module = load_qualification_history(); exchange = module.load_exchange()
            transfer = exchange.load_qualification_exchange()
            root = reports.ensure_folders()
            row = transfer.local_row(module.load_history(root,*module.legacy_paths()),sys.argv[2])
            print(transfer.preview(transfer.make(row)))
            path,created = transfer.export_record(root,row,exchange)
            print(('Export enregistré : ' if created else 'Déjà exporté : ') + str(path))
        elif len(sys.argv)==3 and sys.argv[1]=='--requalification-plan-json':
            value=load_qualification_history().load_requalification().plan(sys.modules[__name__],sys.argv[2])
            print(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv)==4 and sys.argv[1]=='--requalification-read':
            sys.exit(load_qualification_history().load_requalification().supervise(sys.modules[__name__],sys.argv[2],sys.argv[3]))
        elif len(sys.argv)==3 and sys.argv[1]=='--requalification-write-plan-json':
            rq=load_qualification_history().load_requalification()
            print(json.dumps(rq.load_write().plan(sys.modules[__name__],rq,sys.argv[2]),ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv)==5 and sys.argv[1]=='--requalification-write':
            rq=load_qualification_history().load_requalification()
            sys.exit(rq.load_write().supervise(sys.modules[__name__],rq,*sys.argv[2:]))
        elif len(sys.argv)==3 and sys.argv[1]=='--requalification-persistence-plan-json':
            rq=load_qualification_history().load_requalification()
            print(json.dumps(rq.load_persistence().plan(sys.modules[__name__],rq,sys.argv[2]),ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv)==4 and sys.argv[1]=='--requalification-persistence-read':
            rq=load_qualification_history().load_requalification()
            sys.exit(rq.load_persistence().supervise(sys.modules[__name__],rq,*sys.argv[2:]))
        elif len(sys.argv)==3 and sys.argv[1]=='--requalification-decision-plan-json':
            rq=load_qualification_history().load_requalification()
            print(json.dumps(rq.load_decision().plan(sys.modules[__name__],rq,sys.argv[2]),ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv)==5 and sys.argv[1]=='--requalification-decision-record':
            rq=load_qualification_history().load_requalification()
            sys.exit(rq.load_decision().supervise(sys.modules[__name__],rq,*sys.argv[2:]))
        elif len(sys.argv) in (3,4) and sys.argv[1]=='--requalification-derogation-plan-json':
            rq=load_qualification_history().load_requalification()
            mode=sys.argv[3] if len(sys.argv)==4 else 'create'
            print(json.dumps(rq.load_derogation().plan(sys.modules[__name__],rq,sys.argv[2],mode),ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv) in (3,4) and sys.argv[1]=='--recipe-plan-json':
            rq=load_qualification_history().load_requalification()
            iso=sys.argv[3] if len(sys.argv)==4 else None
            value=load_requalification_recipe().plan(sys.modules[__name__],rq,sys.argv[2],iso)
            print(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv) in (3,4) and sys.argv[1]=='--urgent-recipe-plan-json':
            rq=load_qualification_history().load_requalification()
            iso=sys.argv[3] if len(sys.argv)==4 else None
            value=load_requalification_recipe().plan(sys.modules[__name__],rq,sys.argv[2],iso,urgent=True)
            print(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv)==7 and sys.argv[1] in ('--recipe-create','--urgent-recipe-create'):
            rq=load_qualification_history().load_requalification()
            sys.exit(load_requalification_recipe().supervise(sys.modules[__name__],rq,*sys.argv[2:],urgent=sys.argv[1]=='--urgent-recipe-create'))
        elif len(sys.argv)==3 and sys.argv[1]=='--requalification-grant-plan-json':
            rq=load_qualification_history().load_requalification()
            print(json.dumps(rq.load_grant().plan(sys.modules[__name__],rq,sys.argv[2]),ensure_ascii=False,indent=2,allow_nan=False))
        elif sys.argv[1:] == ['--requalification-grant-list-json']:
            rq=load_qualification_history().load_requalification()
            print(json.dumps(rq.load_grant().listing(sys.modules[__name__],rq),ensure_ascii=False,indent=2,allow_nan=False))
        elif len(sys.argv)==5 and sys.argv[1] in ('--requalification-grant-issue','--requalification-grant-test-use'):
            rq=load_qualification_history().load_requalification()
            action='issue' if sys.argv[1]=='--requalification-grant-issue' else 'use'
            sys.exit(rq.load_grant().supervise(sys.modules[__name__],rq,action,*sys.argv[2:]))
        elif len(sys.argv)==4 and sys.argv[1]=='--requalification-grant-revoke':
            rq=load_qualification_history().load_requalification()
            sys.exit(rq.load_grant().supervise(sys.modules[__name__],rq,'revoke',sys.argv[2],None,sys.argv[3]))
        elif sys.argv[1:] == ['--qualification-system-history-json']:
            load_reports().require_user()
            print(json.dumps(load_qualification_history().protected_history(user_dir(os.getuid())),ensure_ascii=False,indent=2,allow_nan=False))
        elif sys.argv[1:] == ['--qualification-history-json']:
            load_reports().require_user()
            module = load_qualification_history()
            result = module.load_history(load_reports().documents_root(), *module.legacy_paths())
            print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        elif sys.argv[1:] == ['--comparison-json']:
            load_reports().require_user()
            legacy = Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')/'mahal'/'benchmarks'
            rows, errors = load_comparison().load_history(load_reports().documents_root(),legacy)
            print(json.dumps(dict(schema=1, rows=rows, errors=errors), ensure_ascii=False, indent=2, allow_nan=False))
        elif len(sys.argv) in (2,3) and sys.argv[1]=='--recover-tool-outputs':
            result=load_tool_output().reconcile(sys.modules[__name__],operation=sys.argv[2] if len(sys.argv)==3 else None)
            print(json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False))
            sys.exit(1 if result['partial_scan'] else 0)
        elif sys.argv[1:] in (['--archive-usage'], ['--archive-usage-json']):
            module=load_archive_usage()
            result=module.measure(sys.modules[__name__])
            if sys.argv[1]=='--archive-usage-json':
                print(json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False))
            else:
                print(module.detail_text(result))
            sys.exit(1 if result['partial'] else 0)
        elif sys.argv[1:] == ['--power-status']:
            reading = power_snapshot()
            print(json.dumps(dict(reading, risks=list(battery_risks(reading)), warning=power_warning(reading)), ensure_ascii=False, indent=2))
        elif sys.argv[1:] == ['--memory-status']:
            reading = memory_snapshot()
            reading['instantaneous_policy'] = memory_policy(reading['available_bytes'],reading['psi_full_avg10'],{},sample=reading)
            print(json.dumps(reading, ensure_ascii=False, indent=2, allow_nan=False))
        elif sys.argv[1:] == ['--list-usb']:
            print(json.dumps(load_diagnostics().discover(), ensure_ascii=False, indent=2))
        elif len(sys.argv) == 3 and sys.argv[1] == '--diagnostic-json':
            module = load_diagnostics()
            entries = [e for e in module.discover() if e['identity']['path'] == sys.argv[2]]
            if len(entries) != 1:
                fail('Selectionne un disque USB detecte par mahal --list-usb.')
            print(json.dumps(module.record_diagnostic(entries[0]['identity'], load_reports(), environment=dict(kernel=os.uname().release, machine=history_machine()), mahal_version=VERSION), ensure_ascii=False, indent=2))
        elif len(sys.argv) in (7, 8) and sys.argv[1] == '--launch':
            launch(*sys.argv[2:])
        elif len(sys.argv) == 3 and sys.argv[1] == '--eject':
            privileged_eject(sys.argv[2])
        elif len(sys.argv) == 3 and sys.argv[1] == '--file-references':
            if os.geteuid() == 0:
                fail('Consulter les références sans sudo.')
            job = job_by_id(os.getuid(), sys.argv[2])
            print(json.dumps(load_file_diagnostic().archived_refs(sys.modules[__name__], job), ensure_ascii=False, indent=2))
        elif len(sys.argv) == 4 and sys.argv[1] == '--diagnose-file':
            launch_file_diagnostic(sys.argv[2], sys.argv[3])
        elif len(sys.argv) in (3, 4) and sys.argv[1] == '--recover':
            if len(sys.argv) == 4 and sys.argv[3] != 'repair':
                fail('Option de reprise invalide.')
            recover_latest(sys.argv[2], repair=len(sys.argv) == 4)
        elif len(sys.argv) == 3 and sys.argv[1] == '--service':
            sys.exit(service_worker(Path(sys.argv[2])))
        elif len(sys.argv) in (2,3) and sys.argv[1] in ('--cancel','--cleanup','--pause','--priority'):
            if sys.argv[1]=='--priority' and len(sys.argv)!=3:
                fail('Identifiant de tâche obligatoire pour une priorité.')
            control(sys.argv[1][2:], sys.argv[2] if len(sys.argv)==3 else None)
        else:
            fail('Arguments invalides.')
    except Exception as exc:
        print(f'ERREUR : {exc}', file=sys.stderr)
        sys.exit(1)

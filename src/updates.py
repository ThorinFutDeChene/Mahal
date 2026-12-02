"""Mahal release updater. No GitHub credentials, fixed repository, no user-supplied package paths."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse

REPO = 'ThorinFutDeChene/Mahal'
API = 'https://api.github.com/repos/' + REPO
DOWNLOAD = 'https://github.com/' + REPO + '/releases/download/'
TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc([1-9][0-9]*))?(?:-dev([1-9][0-9]*))?\Z')
MAX_PACKAGE = 128 * 1024 * 1024
HOSTS = {'api.github.com', 'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
TIMEOUT = 8


# UI deadline is independent of DNS/socket timeouts. A late reply cannot
# reopen a decision dialog after the user has been allowed to work offline.
CHECK_DEADLINE_MS = 12000


class UpdateFlow:
    """Single GTK-thread state machine; network workers only return results."""
    def __init__(self):
        self.phase = 'startup'
        self.ticket = 0
        self.checking = False

    @property
    def blocked(self):
        return self.phase in ('startup', 'checking', 'decision', 'installing', 'restart', 'repair')

    def defer(self):
        if self.phase in ('startup', 'checking', 'decision'):
            self.phase = 'ready'

    def begin(self, automatic=False):
        if self.checking or self.phase in ('decision', 'installing', 'restart', 'repair'):
            return None
        self.ticket += 1
        self.checking = True
        if automatic and self.phase == 'startup':
            self.phase = 'checking'
        return self.ticket

    def current(self, ticket):
        return self.checking and ticket == self.ticket

    def resolve(self, ticket, result, error, can_offer):
        if not self.current(ticket):
            return None
        self.checking = False
        self.phase = 'decision' if result and not error and can_offer else 'ready'
        return self.phase

    def offer(self):
        if self.checking or self.phase not in ('ready', 'decision'):
            return False
        self.phase = 'decision'
        return True

    def decide(self, accepted):
        if self.phase != 'decision':
            return False
        self.phase = 'installing' if accepted else 'ready'
        return accepted

    def finish(self, running_version, expected_version, actual_version):
        if self.phase != 'installing':
            raise RuntimeError('Aucune installation en cours.')
        # Do not keep executing old code if dpkg changed files during an
        # unsuccessful installation. An unknown/partial package is not usable.
        if actual_version == expected_version and actual_version != running_version:
            self.phase = 'restart'
        elif actual_version == running_version:
            self.phase = 'ready'
        else:
            self.phase = 'repair'
        return self.phase


def version_info(tag):
    m = TAG.fullmatch(tag) if isinstance(tag, str) and len(tag) < 80 else None
    if not m:
        raise ValueError('Tag Mahal non reconnu.')
    major, minor, patch, rc, dev = m.groups()
    deb = '.'.join((major, minor, patch))
    if rc:
        deb += '~rc' + rc
    if dev:
        deb += '~dev' + dev
    return deb, bool(rc or dev)


def compare(a, op, b):
    return subprocess.run(['/usr/bin/dpkg', '--compare-versions', a, op, b],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def installed_version():
    p = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${db:Status-Status}\t${Version}', 'mahal'],
                       capture_output=True, text=True, timeout=5)
    status, _, version = p.stdout.partition('\t')
    if p.returncode or status != 'installed' or not version.strip():
        raise RuntimeError('Mahal doit etre installe par son paquet Debian.')
    return version.strip()


def config_path():
    return Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'mahal' / 'updates.json'


def save_channel(channel, path=None):
    if channel not in ('dev', 'stable'):
        raise ValueError('Canal invalide.')
    path = path or config_path()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.updates-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump({'channel': channel}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def channel_for(version, path=None):
    path = path or config_path()
    try:
        channel = json.loads(path.read_text(encoding='utf-8'))['channel']
        if channel in ('stable', 'dev'):
            return channel
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return 'dev' if '~' in version else 'stable'


def validate_url(url):
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != 'https' or parts.hostname not in HOSTS or parts.username is not None
            or parts.password is not None or parts.port not in (None, 443)):
        raise RuntimeError('Destination HTTPS non autorisee.')
    return url


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def transfer(url, limit, sink, deadline=25):
    validate_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect())
    req = urllib.request.Request(url, headers={'User-Agent': 'Mahal-Updater/1',
                                              'Accept': 'application/vnd.github+json' if url.startswith(API) else '*/*'})
    started = time.monotonic()
    count = 0
    with opener.open(req, timeout=TIMEOUT) as response:
        validate_url(response.geturl())
        while True:
            if time.monotonic() - started > deadline:
                raise TimeoutError('Delai de telechargement depasse.')
            data = response.read(min(65536, limit - count + 1))
            if not data:
                break
            count += len(data)
            if count > limit:
                raise RuntimeError('Taille de telechargement excessive.')
            sink(data)
    return count


def fetch(url, limit=8 * 1024 * 1024):
    data = bytearray()
    transfer(url, limit, data.extend)
    return bytes(data)


def get_json(url):
    return json.loads(fetch(url))


def candidate(release, channel):
    if channel not in ('stable', 'dev'):
        raise ValueError('Canal invalide.')
    if not isinstance(release, dict) or release.get('draft') is not False:
        return None
    tag = release.get('tag_name')
    try:
        version, pre = version_info(tag)
    except ValueError:
        return None
    if release.get('prerelease') is not pre or (pre and channel == 'stable'):
        return None
    name = 'mahal_' + tag[1:] + '_all.deb'
    assets = release.get('assets') or []
    def exact(n):
        found = [a for a in assets if isinstance(a, dict) and a.get('name') == n and a.get('state') == 'uploaded']
        return found[0] if len(found) == 1 else None
    package, sums = exact(name), exact('SHA256SUMS.txt')
    if not package or not sums:
        return None
    size = package.get('size')
    if type(size) is not int or not 0 < size <= MAX_PACKAGE:
        return None
    if type(release.get('id')) is not int or type(package.get('id')) is not int or type(sums.get('id')) is not int:
        return None
    digest = package.get('digest')
    if digest and (not isinstance(digest, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest)):
        return None
    return {'tag': tag, 'version': version, 'name': name, 'size': size, 'digest': digest,
            'release_id': release['id'], 'asset_id': package['id'], 'sums_id': sums['id'],
            'channel': channel}


def select(releases, current, channel):
    best = None
    for release in releases:
        c = candidate(release, channel)
        if c and compare(c['version'], 'gt', current) and (best is None or compare(c['version'], 'gt', best['version'])):
            best = c
    return best


def check(channel):
    current = installed_version()
    releases = []
    # Bounded pagination, normally a single public GitHub request.
    for page in range(1, 4):
        records = get_json(API + '/releases?per_page=100&page=' + str(page))
        if not isinstance(records, list):
            raise RuntimeError('Reponse GitHub inattendue.')
        releases.extend(records)
        if len(records) < 100:
            break
    return select(releases, current, channel)


def checksum(text, name):
    found = []
    for line in text.splitlines():
        m = re.fullmatch(r'([a-fA-F0-9]{64}) [ *]([^\r\n]+)', line)
        if m and m[2] == name:
            found.append(m[1].lower())
    if len(found) != 1:
        raise RuntimeError('Empreinte SHA-256 absente ou ambigue.')
    return found[0]


def confirm_release(tag, channel, release_id, asset_id, sums_id):
    version_info(tag)
    c = candidate(get_json(API + '/releases/tags/' + tag), channel)
    if not c or (c['release_id'], c['asset_id'], c['sums_id']) != (release_id, asset_id, sums_id):
        raise RuntimeError('Publication modifiee ou non disponible : relancer la verification.')
    if not compare(c['version'], 'gt', installed_version()):
        raise RuntimeError('Mise a jour obsolete : aucun retour de version autorise.')
    return c


def validate_deb(path, expected_version):
    for field, expected in [('Package', 'mahal'), ('Version', expected_version), ('Architecture', 'all')]:
        got = subprocess.run(['/usr/bin/dpkg-deb', '-f', str(path), field], check=True,
                             capture_output=True, text=True, timeout=20).stdout.strip()
        if got != expected:
            raise RuntimeError('Metadonnees du paquet incompatibles : ' + field)


def download_package(c, folder):
    base = DOWNLOAD + c['tag'] + '/'
    want = checksum(fetch(base + 'SHA256SUMS.txt', 65536).decode('utf-8'), c['name'])
    if c['digest'] and c['digest'] != 'sha256:' + want:
        raise RuntimeError('Empreintes GitHub et SHA256SUMS incompatibles.')
    path = folder / c['name']
    h = hashlib.sha256()
    with path.open('xb') as f:
        def write(data):
            h.update(data)
            f.write(data)
        n = transfer(base + c['name'], c['size'], write, deadline=120)
        f.flush()
        os.fsync(f.fileno())
    if n != c['size'] or h.hexdigest() != want:
        raise RuntimeError('Telechargement incomplet ou empreinte SHA-256 incorrecte.')
    validate_deb(path, c['version'])
    return path


def install_release(tag, channel, release_id, asset_id, sums_id, *, before_install=None):
    # Caller must be authenticated root and hold the engine's global launch lock.
    if os.geteuid() != 0:
        raise RuntimeError('Autorisation administrative requise.')
    c = confirm_release(tag, channel, release_id, asset_id, sums_id)
    with tempfile.TemporaryDirectory(prefix='mahal-update-', dir='/var/tmp') as folder:
        folder = Path(folder)
        path = download_package(c, folder)
        # Allow the APT sandbox to read the verified package; only root can modify it.
        path.chmod(0o644)
        folder.chmod(0o755)
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8', 'DEBIAN_FRONTEND': 'noninteractive'}
        # Recheck battery after download and validation, immediately before APT.
        if before_install is not None:
            before_install()
        p = subprocess.run(['/usr/bin/apt-get', '-o', 'DPkg::Lock::Timeout=15', '--no-remove',
                            '--only-upgrade', '-y', 'install', str(path)], env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, errors='replace')
        if p.returncode:
            raise RuntimeError('APT : ' + p.stdout[-5000:])
        if installed_version() != c['version']:
            raise RuntimeError('Version installee inattendue apres APT.')
    print('Mahal ' + tag[1:] + ' installe.', flush=True)


def self_test():
    import io
    import unittest
    from unittest.mock import patch, Mock
    def release(tag, pre=True, draft=False, **kw):
        return dict(tag_name=tag, prerelease=pre, draft=draft, id=1, assets=[
            dict(name='mahal_' + tag[1:] + '_all.deb', state='uploaded', size=5, id=2),
            dict(name='SHA256SUMS.txt', state='uploaded', size=99, id=3)], **kw)
    class Tests(unittest.TestCase):
        def test_startup_no_update(self):
            flow = UpdateFlow()
            self.assertTrue(flow.blocked)
            ticket = flow.begin(True)
            self.assertTrue(flow.blocked)
            self.assertEqual(flow.resolve(ticket, None, None, True), 'ready')
            self.assertFalse(flow.blocked)
        def test_startup_offline(self):
            flow = UpdateFlow()
            ticket = flow.begin(True)
            self.assertEqual(flow.resolve(ticket, None, 'offline', True), 'ready')
            self.assertFalse(flow.blocked)
        def test_startup_timeout_discards_late_result(self):
            flow = UpdateFlow()
            ticket = flow.begin(True)
            self.assertEqual(flow.resolve(ticket, None, 'timeout', True), 'ready')
            self.assertIsNone(flow.resolve(ticket, {'tag': 'new'}, None, True))
            new = flow.begin()
            self.assertIsNone(flow.resolve(ticket, {'tag': 'new'}, None, True))
            self.assertTrue(flow.current(new))
        def test_startup_decline(self):
            flow = UpdateFlow()
            self.assertEqual(flow.resolve(flow.begin(True), {'tag': 'new'}, None, True), 'decision')
            self.assertTrue(flow.blocked)
            self.assertFalse(flow.decide(False))
            self.assertFalse(flow.blocked)
        def test_startup_accept_and_restart(self):
            flow = UpdateFlow()
            flow.resolve(flow.begin(True), {'tag': 'new'}, None, True)
            self.assertTrue(flow.decide(True))
            self.assertTrue(flow.blocked)
            self.assertIsNone(flow.begin())
            self.assertEqual(flow.finish('1', '2', '2'), 'restart')
            self.assertTrue(flow.blocked)
        def test_startup_failed_install_old_version(self):
            flow = UpdateFlow()
            flow.resolve(flow.begin(True), {'tag': 'new'}, None, True)
            flow.decide(True)
            self.assertEqual(flow.finish('1', '2', '1'), 'ready')
            self.assertFalse(flow.blocked)
        def test_startup_partial_or_unexpected_install(self):
            for version in (None, '3'):
                flow = UpdateFlow()
                flow.resolve(flow.begin(True), {'tag': 'new'}, None, True)
                flow.decide(True)
                self.assertEqual(flow.finish('1', '2', version), 'repair')
                self.assertTrue(flow.blocked)
        def test_startup_active_service_defers(self):
            flow = UpdateFlow()
            flow.defer()
            ticket = flow.begin(True)
            self.assertFalse(flow.blocked)
            self.assertEqual(flow.resolve(ticket, {'tag': 'new'}, None, False), 'ready')
            self.assertTrue(flow.offer())
            self.assertTrue(flow.blocked)
        def test_manual_check_nonblocking_and_single_ticket(self):
            flow = UpdateFlow()
            flow.defer()
            ticket = flow.begin()
            self.assertFalse(flow.blocked)
            self.assertIsNone(flow.begin())
            flow.resolve(ticket, {'tag': 'new'}, None, True)
            self.assertTrue(flow.blocked)
            self.assertFalse(flow.decide(False))
            self.assertTrue(flow.offer())
        def test_versions(self):
            self.assertEqual(version_info('v2.0.0-rc3-dev2'), ('2.0.0~rc3~dev2', True))
            self.assertEqual(version_info('v2.0.0'), ('2.0.0', False))
            self.assertEqual(version_info('v2.1.0-dev1'), ('2.1.0~dev1', True))
            for t in ('../../x', 'v2.0.0/evil', 'v02.0.0', 'v2.0.0-rc0', None):
                with self.assertRaises(ValueError):
                    version_info(t)
        def test_debian_order(self):
            self.assertTrue(compare('2.0.0~rc3~dev10', 'gt', '2.0.0~rc3~dev2'))
            self.assertTrue(compare('2.0.0', 'gt', '2.0.0~rc6'))
        def test_stable_filter(self):
            rs = [release('v2.1.0-rc1'), release('v2.0.0', False)]
            self.assertEqual(select(rs, '2.0.0~rc3', 'stable')['tag'], 'v2.0.0')
        def test_dev_latest(self):
            rs = [release('v2.1.0-rc1-dev2'), release('v2.1.0-rc1-dev10'), release('v2.0.0', False)]
            self.assertEqual(select(rs, '2.0.0~rc3', 'dev')['tag'], 'v2.1.0-rc1-dev10')
        def test_draft_flag_and_downgrade(self):
            rs = [release('v2.2.0', False, True), release('v2.2.0-rc1', False), release('v2.0.0', False)]
            self.assertIsNone(select(rs, '2.0.0', 'dev'))
        def test_missing_and_duplicate_assets(self):
            r = release('v2.0.0-rc3-dev2')
            r['assets'].append(r['assets'][0])
            self.assertIsNone(candidate(r, 'dev'))
            r['assets'] = []
            self.assertIsNone(candidate(r, 'dev'))
        def test_checksum(self):
            line = 'a'*64 + '  mahal.deb\n'
            self.assertEqual(checksum(line, 'mahal.deb'), 'a'*64)
            for s in ('', line+line, 'a'*64+'  ../mahal.deb'):
                with self.assertRaises(RuntimeError):
                    checksum(s, 'mahal.deb')
        def test_redirect(self):
            for url in ('http://github.com/x', 'https://evil.example/x', 'https://github.com.evil.example/x', 'https://user@github.com/x', 'https://github.com:123/x'):
                with self.assertRaises(RuntimeError):
                    validate_url(url)
            self.assertEqual(validate_url('https://release-assets.githubusercontent.com/x'), 'https://release-assets.githubusercontent.com/x')
        def test_channel(self):
            with tempfile.TemporaryDirectory() as d:
                p = Path(d)/'updates.json'
                self.assertEqual(channel_for('2.0.0~rc3', p), 'dev')
                self.assertEqual(channel_for('2.0.0', p), 'stable')
                save_channel('dev', p)
                self.assertEqual(channel_for('2.0.0', p), 'dev')
                p.write_text('{broken')
                self.assertEqual(channel_for('2.0.0', p), 'stable')
        def test_release_changed(self):
            with patch(__name__+'.get_json', return_value=release('v2.0.0-rc3-dev2')), patch(__name__+'.installed_version', return_value='2.0.0~rc3~dev1'):
                with self.assertRaisesRegex(RuntimeError, 'modifiee'):
                    confirm_release('v2.0.0-rc3-dev2', 'dev', 99, 2, 3)
                self.assertEqual(confirm_release('v2.0.0-rc3-dev2', 'dev', 1, 2, 3)['asset_id'], 2)
        def test_download_integrity(self):
            c = candidate(release('v2.0.0-rc3-dev2'), 'dev')
            data = b'hello'
            h = hashlib.sha256(data).hexdigest()
            with tempfile.TemporaryDirectory() as d, patch(__name__+'.fetch', return_value=(h+'  '+c['name']+'\n').encode()), patch(__name__+'.transfer', side_effect=lambda u,l,s,**kw: (s(data),len(data))[1]), patch(__name__+'.validate_deb') as valid:
                p = download_package(c, Path(d))
                self.assertEqual(p.read_bytes(), data)
                valid.assert_called_once_with(p, c['version'])
            with tempfile.TemporaryDirectory() as d, patch(__name__+'.fetch', return_value=('a'*64+'  '+c['name']+'\n').encode()), patch(__name__+'.transfer', side_effect=lambda u,l,s,**kw: (s(data),len(data))[1]), patch(__name__+'.validate_deb') as valid:
                with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
                    download_package(c, Path(d))
                valid.assert_not_called()
        def test_package_fields(self):
            with patch(__name__+'.subprocess.run', side_effect=[Mock(stdout='mahal\n'), Mock(stdout='2.0.0~rc3~dev2\n'), Mock(stdout='all\n')]):
                validate_deb(Path('/tmp/test.deb'), '2.0.0~rc3~dev2')
            with patch(__name__+'.subprocess.run', return_value=Mock(stdout='autre\n')):
                with self.assertRaisesRegex(RuntimeError, 'Package'):
                    validate_deb(Path('/tmp/test.deb'), '2.0.0~rc3~dev2')
        def test_offline(self):
            with patch(__name__+'.installed_version', return_value='2.0.0'), patch(__name__+'.get_json', side_effect=OSError('offline')):
                with self.assertRaises(OSError):
                    check('stable')
        def test_install_failure_before_apt(self):
            c = candidate(release('v2.0.0-rc3-dev2'), 'dev')
            with patch(__name__+'.os.geteuid', return_value=0), patch(__name__+'.confirm_release', return_value=c), patch(__name__+'.download_package', side_effect=RuntimeError('SHA-256')), patch(__name__+'.subprocess.run') as apt:
                with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
                    install_release('v2.0.0-rc3-dev2', 'dev', 1, 2, 3)
                apt.assert_not_called()
        def test_install_calls_apt_without_remove(self):
            c = candidate(release('v2.0.0-rc3-dev2'), 'dev')
            def fake_download(candidate, folder):
                p = folder / candidate['name']
                p.write_bytes(b'fake')
                return p
            with patch(__name__+'.os.geteuid', return_value=0), patch(__name__+'.confirm_release', return_value=c), patch(__name__+'.download_package', side_effect=fake_download), patch(__name__+'.subprocess.run', return_value=Mock(returncode=0, stdout='ok')) as apt, patch(__name__+'.installed_version', return_value=c['version']):
                install_release('v2.0.0-rc3-dev2', 'dev', 1, 2, 3)
                args = apt.call_args.args[0]
                self.assertIn('--no-remove', args)
                self.assertIn('--only-upgrade', args)
                self.assertEqual(args[0], '/usr/bin/apt-get')
        def test_audit_power_check_after_download_blocks_apt(self):
            c = candidate(release('v2.0.0-rc3-dev2'), 'dev')
            events = []
            def fake_download(candidate, folder):
                events.append('download')
                p = folder / candidate['name']; p.write_bytes(b'fake'); return p
            def power():
                events.append('power')
                raise RuntimeError('Batterie critique')
            with patch(__name__+'.os.geteuid',return_value=0),patch(__name__+'.confirm_release',return_value=c), \
                    patch(__name__+'.download_package',side_effect=fake_download),patch(__name__+'.subprocess.run') as apt:
                with self.assertRaisesRegex(RuntimeError,'Batterie critique'):
                    install_release('v2.0.0-rc3-dev2','dev',1,2,3,before_install=power)
                self.assertEqual(events,['download','power'])
                apt.assert_not_called()

        def test_apt_error(self):
            c = candidate(release('v2.0.0-rc3-dev2'), 'dev')
            def fake_download(candidate, folder):
                p = folder / candidate['name']
                p.write_bytes(b'fake')
                return p
            with patch(__name__+'.os.geteuid', return_value=0), patch(__name__+'.confirm_release', return_value=c), patch(__name__+'.download_package', side_effect=fake_download), patch(__name__+'.subprocess.run', return_value=Mock(returncode=100, stdout='locked')), patch(__name__+'.installed_version') as version:
                with self.assertRaisesRegex(RuntimeError, 'locked'):
                    install_release('v2.0.0-rc3-dev2', 'dev', 1, 2, 3)
                version.assert_not_called()
        def test_refuse_nonroot(self):
            with patch(__name__+'.os.geteuid', return_value=1000), patch(__name__+'.confirm_release') as confirmed:
                with self.assertRaises(RuntimeError):
                    install_release('v2.0.0', 'stable', 1, 2, 3)
                confirmed.assert_not_called()
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

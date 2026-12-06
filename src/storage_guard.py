"""Read-only validation of Mahal's persistent local storage (GPL-3.0-only).

This is a point-in-time observation, not a reservation of a filesystem or a
protection against a user deliberately changing paths after validation. A USB
root filesystem, ambiguous backing, network/FUSE or virtual storage is refused.
No device is opened, no directory is created, and no existing data is moved.
"""
import os
from pathlib import Path
import re
import stat

FILESYSTEMS = frozenset(('ext2','ext3','ext4','xfs','f2fs','vfat','exfat','ntfs3'))
FOLDERS = ('Rapports','Journaux','Benchmarks','Historique','Graphiques','Echanges USB','Imports USB')
DEV = re.compile(r'\d+:\d+\Z')


def require(ok, message):
    if not ok:
        raise RuntimeError('Stockage Mahal non sûr : '+message)


def unescape(value):
    return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m.group(1),8)),value)


def parse_mountinfo(text):
    rows={}
    for line in text.splitlines():
        fields=line.split(' ')
        try:
            sep=fields.index('-')
            ident=fields[0]; dev=fields[2]; path=Path(unescape(fields[4])); fs=fields[sep+1]
            require(len(fields)>=10 and sep>=6 and ident.isdigit() and DEV.fullmatch(dev)
                    and path.is_absolute() and ident not in rows,'table des montages illisible.')
        except (ValueError,IndexError) as exc:
            raise RuntimeError('Stockage Mahal non sûr : table des montages illisible.') from exc
        rows[ident]=(dev,path,fs)
    require(bool(rows),'table des montages vide.')
    return rows


def block_backing(number, sysdev=Path('/sys/dev/block')):
    """All resolved backing leaves must be verifiable non-USB block devices."""
    require(isinstance(number,str) and DEV.fullmatch(number),'numéro bloc invalide.')
    seen=set(); active=set()
    def visit(node):
        real=node.resolve(strict=True)
        require(real not in active,'dépendance bloc cyclique.')
        if real in seen: return
        require(len(seen)+len(active)<128,'topologie bloc trop complexe.')
        require(not any(re.fullmatch(r'usb\d+',p) for p in real.parts),
                'support USB détecté ('+number+').')
        active.add(real)
        try:
            if (real/'partition').exists():
                visit(real.parent)
            else:
                slaves=real/'slaves'
                children=list(slaves.iterdir()) if slaves.is_dir() else []
                if children:
                    for child in children: visit(child)
                else:
                    require('virtual' not in real.parts and not real.name.startswith(('loop','ram','zram')),
                            'stockage bloc virtuel ou non vérifiable ('+number+').')
            seen.add(real)
        finally:
            active.remove(real)
    visit(Path(sysdev)/number)
    return True


def fd_mount_id(fd):
    text=Path('/proc/self/fdinfo')/str(fd)
    matches=re.findall(r'^mnt_id:\s*(\d+)\s*$',text.read_text(),re.M)
    require(len(matches)==1,'identifiant de montage non disponible.')
    return matches[0]


class Guard:
    def __init__(self, *, mountinfo=None, backing=block_backing, mount_id=fd_mount_id):
        self.mounts=parse_mountinfo(Path('/proc/self/mountinfo').read_text(errors='surrogateescape') if mountinfo is None else mountinfo)
        self.backing=backing; self.mount_id=mount_id; self.checked=set()

    def mount(self, row):
        dev,path,fs=row
        require(fs in FILESYSTEMS, f'{path} : système de fichiers {fs} non vérifiable.')
        if dev not in self.checked:
            try: self.backing(dev)
            except (OSError,ValueError,RuntimeError) as exc:
                raise RuntimeError(f'Stockage Mahal non sûr : {path} ({dev}) : {exc}') from exc
            self.checked.add(dev)

    def fd(self, fd, *, regular=False):
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 if regular else stat.S_ISDIR(st.st_mode),
                'type de fichier/répertoire ou nombre de liens inattendu.')
        row=self.mounts.get(self.mount_id(fd))
        require(row is not None and row[0]==f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}',
                'montage modifié ou périphérique non vérifiable.')
        self.mount(row)
        return st

    def existing(self, path, st, *, regular=False):
        flags=os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC
        if not regular: flags|=os.O_DIRECTORY
        fd=os.open(path,flags)
        try:
            current=self.fd(fd,regular=regular)
            require((st.st_dev,st.st_ino)==(current.st_dev,current.st_ino),
                    'chemin modifié pendant le contrôle : '+str(path))
        finally: os.close(fd)

    def directory(self, path):
        """Validate every existing prefix and all links; allow absent suffix.

        Return the canonical existing directory, or None for a missing final
        directory. A link stored on USB is rejected even if it points to a
        local disk. Broken links are not mistaken for absent directories.
        """
        path=Path(path)
        require(path.is_absolute() and '..' not in path.parts,'chemin absolu requis : '+str(path))
        pending=list(path.parts[1:]); current=Path('/'); links=0
        self.existing(current,current.lstat())
        while pending:
            part=pending.pop(0)
            if part=='..': current=current.parent; continue
            if part in ('','.'): continue
            candidate=current/part
            try: st=candidate.lstat()
            except FileNotFoundError:
                require('..' not in pending,'suffixe de chemin ambigu : '+str(path))
                return None
            if stat.S_ISLNK(st.st_mode):
                links+=1
                require(links<=40,'trop de liens symboliques : '+str(path))
                # Reject a dangling link; traverse the actual link chain below.
                try: candidate.resolve(strict=True)
                except (OSError,RuntimeError) as exc:
                    raise RuntimeError('Stockage Mahal non sûr : lien brisé ou cyclique : '+str(candidate)) from exc
                target=Path(os.readlink(candidate))
                if target.is_absolute():
                    current=Path('/'); pending=list(target.parts[1:])+pending
                else: pending=list(target.parts)+pending
                continue
            require(stat.S_ISDIR(st.st_mode),'répertoire attendu : '+str(candidate))
            self.existing(candidate,st)
            current=candidate
        return current

    def tree(self, path):
        actual=self.directory(path)
        if actual is None: return
        # A local parent does not make a nested USB/bind-mounted directory safe.
        for row in self.mounts.values():
            location=row[1]
            if actual==location or actual in location.parents:
                self.mount(row)

    def file(self, path):
        path=Path(path)
        self.directory(path.parent)
        try: st=path.lstat()
        except FileNotFoundError: return
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,
                'fichier de rapport non ordinaire, lié ou ambigu : '+str(path))
        self.existing(path,st,regular=True)


    def open_directory(self, path, *, no_follow=False):
        require(self.directory(path) is not None, 'répertoire de destination absent : '+str(path))
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|(os.O_NOFOLLOW if no_follow else 0))
        try: self.fd(fd); return fd
        except BaseException: os.close(fd); raise

    def open_file(self, path, flags, mode=0o600):
        path=Path(path); self.file(path)
        require(not flags&os.O_TRUNC,'ouverture tronquante refusée.')
        dfd=self.open_directory(path.parent)
        try:
            fd=os.open(path.name,flags|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,mode,dir_fd=dfd)
            try:
                self.fd(fd,regular=True)
                require(os.fstat(fd).st_dev==os.fstat(dfd).st_dev,'fichier monté séparément.')
                return fd
            except BaseException: os.close(fd); raise
        finally: os.close(dfd)

    def atomic_text(self,path,value):
        path=Path(path); self.file(path)
        dfd=self.open_directory(path.parent); tmp=None
        try:
            name='.mahal-'+os.urandom(16).hex()
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
            tmp=name
            with os.fdopen(fd,'w',encoding='utf-8') as f:
                self.fd(f.fileno(),regular=True)
                f.write(value);f.flush();os.fsync(f.fileno())
            # Replace only within the checked directory descriptor. Never open
            # an existing target for truncation, even if it has been replaced.
            os.replace(tmp,path.name,src_dir_fd=dfd,dst_dir_fd=dfd);tmp=None
            os.fsync(dfd)
        finally:
            if tmp is not None:
                try: os.unlink(tmp,dir_fd=dfd)
                except FileNotFoundError: pass
            os.close(dfd)


def check_paths(root,index, *, internal=(), guard=None):
    g=Guard() if guard is None else guard
    root=Path(root); index=Path(index)
    g.tree(root)
    for name in FOLDERS: g.tree(root/name)
    g.tree(index)
    for path in internal: g.tree(path)
    return g


def self_test():
    import tempfile
    import unittest
    from unittest.mock import Mock, patch
    class Tests(unittest.TestCase):
        def setUp(self):
            tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.root=Path(tmp.name).resolve(strict=True)
            # Keep the actual mount IDs and st_dev values for every existing
            # ancestor. A single fabricated root row is wrong when /tmp or
            # TMPDIR lives on its own mount, or on a bind mount. Only the
            # filesystem classification and backing topology are simulated.
            rows={}
            for path in (*reversed(self.root.parents),self.root):
                fd=os.open(path,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
                try:
                    ident=fd_mount_id(fd); st=os.fstat(fd)
                    dev=f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'
                finally: os.close(fd)
                location=re.sub(r'[ \t\n\\]',lambda m:'\\'+format(ord(m.group()),'03o'),str(path))
                rows.setdefault(ident,(dev,location))
                self.assertEqual(rows[ident][0],dev)
            self.rows=''.join(f'{ident} 0 {dev} / {location} rw - ext4 /dev/fake rw\n'
                              for ident,(dev,location) in rows.items())
            self.external_id=str(max(map(int,rows))+1)
            numbers={dev for dev,_ in rows.values()}
            n=0
            while f'999999:{n}' in numbers: n+=1
            self.external_dev=f'999999:{n}'
        def guard(self,extra='',**kw):
            return Guard(mountinfo=self.rows+extra,backing=kw.get('backing',lambda n:True),mount_id=kw.get('mount_id',fd_mount_id))
        def test_valid_existing_and_missing_paths_no_write(self):
            g=self.guard(); g.tree(self.root/'Documents'/'Mahal'); self.assertFalse((self.root/'Documents').exists())
            self.assertEqual(g.directory(self.root),self.root.resolve())
        def test_fixture_covers_all_ancestor_mount_ids(self):
            g=self.guard()
            for path in (*reversed(self.root.parents),self.root):
                fd=os.open(path,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
                try:
                    st=g.fd(fd); self.assertEqual(st.st_dev,path.stat().st_dev)
                finally: os.close(fd)
            self.assertEqual(g.directory(self.root),self.root)
        def test_paths_reject_relative_and_traversal(self):
            for p in ('relative',self.root/'..'/'outside'):
                with self.assertRaises(RuntimeError): self.guard().directory(p)
        def test_non_directory_refused(self):
            p=self.root/'file'; p.write_text('safe')
            with self.assertRaises(RuntimeError): self.guard().tree(p/'Mahal')
        def test_valid_local_link(self):
            d=self.root/'actual';d.mkdir();link=self.root/'alias';link.symlink_to(d)
            self.assertEqual(self.guard().directory(link),d)
        def test_relative_local_link(self):
            d=self.root/'actual';d.mkdir();sub=self.root/'sub';sub.mkdir();link=sub/'alias';link.symlink_to('../actual')
            self.assertEqual(self.guard().directory(link),d)
        def test_broken_and_cyclic_links(self):
            for name,target in (('broken','absent'),('cycle','cycle')):
                p=self.root/name;p.symlink_to(target)
                with self.assertRaises(RuntimeError): self.guard().directory(p/'child')
        def test_mount_id_mismatch(self):
            with self.assertRaisesRegex(RuntimeError,'montage modifié'):
                self.guard(mount_id=lambda fd:self.external_id).directory(self.root)
        def test_mount_number_mismatch(self):
            g=Guard(mountinfo=f'1 0 {self.external_dev} / / rw - ext4 /dev/fake rw\n',mount_id=lambda fd:'1')
            with self.assertRaisesRegex(RuntimeError,'montage modifié'): g.directory(self.root)
        def test_unsupported_filesystem(self):
            g=self.guard(); g.mounts=parse_mountinfo(self.rows.replace('ext4','fuse.sshfs'))
            with self.assertRaisesRegex(RuntimeError,'non vérifiable'): g.directory(self.root)
        def test_nested_mount_usb_refused(self):
            d=self.root/'Documents'/'Mahal'; d.mkdir(parents=True)
            def backing(n):
                if n==self.external_dev: raise RuntimeError('USB')
            location=re.sub(r'[ \t\n\\]',lambda m:'\\'+format(ord(m.group()),'03o'),str(d/'Journaux'))
            g=self.guard(f'{self.external_id} 0 {self.external_dev} / {location} rw - vfat /dev/sdb1 rw\n',backing=backing)
            with self.assertRaisesRegex(RuntimeError,'USB'): g.tree(d)
        def test_mount_escape(self):
            rows=parse_mountinfo('1 0 8:1 / /a\\040b rw - ext4 /dev/sda1 rw\n')
            self.assertEqual(rows['1'][1],Path('/a b'))
        def test_malformed_mountinfo(self):
            for text in ('','junk','1 0 8:1 / / rw - ext4 /dev/sda1 rw\n'*2):
                with self.assertRaises(RuntimeError): parse_mountinfo(text)
        def test_guard_all_named_folders_and_index(self):
            g=Mock(); root=self.root/'Mahal'; index=self.root/'state'; internal=self.root/'data'
            check_paths(root,index,internal=(internal,),guard=g)
            self.assertEqual([x.args[0] for x in g.tree.call_args_list],[root,*[root/n for n in FOLDERS],index,internal])
        def test_file_existing_and_missing(self):
            p=self.root/'log';self.guard().file(p);self.assertFalse(p.exists());p.write_text('keep');self.guard().file(p)
        def test_file_link_hardlink_and_fifo(self):
            p=self.root/'log';p.write_text('keep'); link=self.root/'link';link.symlink_to(p);hard=self.root/'hard';os.link(p,hard);fifo=self.root/'fifo';os.mkfifo(fifo)
            for q in (link,hard,p,fifo):
                with self.assertRaises(RuntimeError): self.guard().file(q)
            self.assertEqual(p.read_text(),'keep')
        def test_open_file_append_and_atomic_text(self):
            p=self.root/'log';g=self.guard();fd=g.open_file(p,os.O_WRONLY|os.O_CREAT|os.O_APPEND)
            with os.fdopen(fd,'w') as f:f.write('one')
            self.assertEqual(p.read_text(),'one');g.atomic_text(p,'two');self.assertEqual(p.read_text(),'two')
            self.assertFalse(list(self.root.glob('.mahal-*')))
        def test_refused_output_link_preserves_target(self):
            p=self.root/'log';p.write_text('keep');q=self.root/'link';q.symlink_to(p)
            with self.assertRaises(RuntimeError): self.guard().open_file(q,os.O_WRONLY|os.O_APPEND)
            with self.assertRaises(RuntimeError): self.guard().atomic_text(q,'replace')
            self.assertEqual(p.read_text(),'keep');self.assertTrue(q.is_symlink())
        def test_open_file_refuses_truncate(self):
            p=self.root/'log';p.write_text('keep')
            with self.assertRaises(RuntimeError): self.guard().open_file(p,os.O_WRONLY|os.O_TRUNC)
            self.assertEqual(p.read_text(),'keep')
        def topology(self):
            sys=self.root/'sys'/'dev'/'block';sys.mkdir(parents=True)
            local=self.root/'devices'/'pci0000'/'ata1'/'block'/'sda';part=local/'sda1';part.mkdir(parents=True);(part/'partition').touch()
            usb=self.root/'devices'/'pci0000'/'usb1'/'1-1'/'block'/'sdb';usb.mkdir(parents=True)
            dm=self.root/'devices'/'virtual'/'block'/'dm-0';(dm/'slaves').mkdir(parents=True)
            for number,p in (('8:1',part),('8:16',usb),('253:0',dm)): (sys/number).symlink_to(p)
            return sys,local,usb,dm
        def test_block_partition_local(self):
            sys,*_=self.topology();self.assertTrue(block_backing('8:1',sys))
        def test_block_usb_refused(self):
            sys,*_=self.topology()
            with self.assertRaisesRegex(RuntimeError,'USB'):block_backing('8:16',sys)
        def test_dm_local_and_mixed_slaves(self):
            sys,local,usb,dm=self.topology();(dm/'slaves'/'a').symlink_to(local/'sda1');self.assertTrue(block_backing('253:0',sys))
            (dm/'slaves'/'b').symlink_to(usb)
            with self.assertRaisesRegex(RuntimeError,'USB'):block_backing('253:0',sys)
        def test_virtual_and_missing_refused(self):
            sys,local,usb,dm=self.topology()
            with self.assertRaises(RuntimeError):block_backing('253:0',sys)
            with self.assertRaises(OSError):block_backing('99:99',sys)
        def test_backing_cycle_refused(self):
            sys,local,usb,dm=self.topology();(dm/'slaves'/'self').symlink_to(dm)
            with self.assertRaisesRegex(RuntimeError,'cyclique'):block_backing('253:0',sys)
        def test_ancestor_usb_link_refused(self):
            d=self.root/'external';d.mkdir(); actual=self.root/'local';actual.mkdir();link=d/'alias';link.symlink_to(actual)
            g=self.guard(); old=g.existing
            def inspect(path,st,**kw):
                if path==d: raise RuntimeError('USB')
                return old(path,st,**kw)
            with patch.object(g,'existing',side_effect=inspect):
                with self.assertRaisesRegex(RuntimeError,'USB'): g.directory(link)
        def test_link_to_usb_subfolder_refused(self):
            d=self.root/'external';d.mkdir();link=self.root/'alias';link.symlink_to(d);g=self.guard();old=g.existing
            def inspect(path,st,**kw):
                if path==d: raise RuntimeError('USB')
                return old(path,st,**kw)
            with patch.object(g,'existing',side_effect=inspect):
                with self.assertRaisesRegex(RuntimeError,'USB'): g.directory(link)
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

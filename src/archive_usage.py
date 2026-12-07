"""Read-only archive inventory for Mahal (GPL-3.0-only).

Metadata only; no file content, cleanup, quota, privilege elevation or USB
operation. Estimates are a bounded, non-atomic snapshot, not an admission gate.
"""
import os
from pathlib import Path
import stat
import time

GIB = 2**30
MAX_ENTRIES = 50000
MAX_DEPTH = 32
MAX_SECONDS = 4.0
MAX_ERRORS = 20
ARCHIVE_WARNING = 2*GIB
FREE_WARNING = 5*GIB
FREE_CRITICAL = GIB
REFRESH_SECONDS = 300


class Limit(RuntimeError):
    pass


def size_text(value):
    if value is None:
        return 'n.d.'
    for unit,scale in (('Tio',2**40),('Gio',GIB),('Mio',2**20),('Kio',2**10)):
        if value >= scale:
            return f'{value/scale:.1f} {unit}'
    return f'{value} o'


def filesystem_level(total, available):
    if total is None or total <= 0 or available is None or available < 0 or available > total:
        return 'unknown'
    if available <= FREE_CRITICAL or available*100 <= total:
        return 'critical'
    if available <= FREE_WARNING or available*100 <= 5*total:
        return 'warning'
    return 'normal'


def scope_paths(engine):
    reports=engine.load_reports()
    reports.require_user()
    if os.getuid()==0 or os.geteuid()==0:
        raise RuntimeError('Bilan du stockage réservé à la session utilisateur, sans sudo.')
    uid=str(os.getuid())
    state=Path(reports.state_root()).parent
    data=Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')/'mahal'
    base=Path(engine.BASE)
    return [('documents',Path(reports.documents_root()),None),
            ('etat-utilisateur',state,None),
            ('etat-historique',state.parent/'thorinux-cle-usb-v2',None),
            ('donnees-utilisateur',data,None),
            ('taches-systeme',base/uid,base),
            ('sorties-systeme',base/'tool-outputs'/uid,base),
            ('preparations-systeme',base/'test-volume-preparation'/uid,base)]


def measure(engine):
    return scan(scope_paths(engine),engine.load_storage_guard().Guard())


class Inventory:
    def __init__(self, guard, entries, depth, seconds, clock):
        self.guard=guard
        self.entry_limit=entries
        self.depth_limit=depth
        self.time_limit=seconds
        self.clock=clock
        self.started=clock()
        self.entries=0
        self.seen_files=set()
        self.seen_dirs=set()
        self.mount_paths={row[1] for row in guard.mounts.values()}
        self.filesystems={}
        self.errors=[]
        self.error_count=0
        self.limited=False

    def issue(self,row,reason):
        self.error_count+=1
        row['partial']=True
        if len(self.errors)<MAX_ERRORS:
            self.errors.append({'scope':row['scope'],'reason':str(reason)[:500]})

    def budget(self, *, entry=False):
        if self.clock()-self.started >= self.time_limit:
            raise Limit('Temps de parcours maximal atteint.')
        if entry:
            if self.entries>=self.entry_limit:
                raise Limit('Nombre maximal d’entrées atteint.')
            self.entries+=1

    @staticmethod
    def protected(path,base):
        # Never traverse an alias under a protected store. Missing roots are
        # normal on first use; a non-root or writable prefix is not.
        relative=path.relative_to(base)
        prefixes=[base/p for p in reversed(relative.parents) if p!=Path('.')]
        for p in (base,*prefixes,path):
            try: s=p.lstat()
            except FileNotFoundError: return
            if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
                raise RuntimeError('Répertoire système non sûr : '+str(p))

    def filesystem(self,fd,row):
        st=os.fstat(fd)
        key=f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'
        row['device']=key
        try:
            v=os.fstatvfs(fd)
            unit=v.f_frsize or v.f_bsize
            if unit<=0 or v.f_blocks<=0 or not 0<=v.f_bavail<=v.f_blocks:
                raise ValueError('Réserve du système de fichiers non déterminable.')
            total=v.f_blocks*unit; available=v.f_bavail*unit
            item=self.filesystems.get(key)
            if item is None:
                item={'device':key,'total_bytes':total,'available_bytes':available,'scopes':[]}
                self.filesystems[key]=item
            else:
                # Conservative minimum of multiple observations of a device.
                item['total_bytes']=max(item['total_bytes'],total)
                item['available_bytes']=min(item['available_bytes'],available)
            item['scopes'].append(row['scope'])
        except (OSError,ValueError) as exc:
            self.issue(row,exc)

    def walk(self,fd,path,row,dev,mount,depth):
        self.budget()
        st=os.fstat(fd)
        key=(st.st_dev,st.st_ino)
        if key in self.seen_dirs:
            row['duplicate_directories']+=1
            return
        self.seen_dirs.add(key)
        row['directories']+=1
        with os.scandir(fd) as entries:
            for entry in entries:
                self.budget(entry=True)
                child=path/entry.name
                if child in self.mount_paths:
                    row['excluded_mounts']+=1
                    # Explicitly excluded from archive scope, even on a bind
                    # mount of the same block device.
                    continue
                try:
                    s=entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(s.st_mode):
                        row['excluded_links']+=1
                        continue
                    if s.st_dev!=dev:
                        row['excluded_mounts']+=1
                        continue
                    if stat.S_ISDIR(s.st_mode):
                        if depth>=self.depth_limit:
                            self.issue(row,'Profondeur de parcours maximale atteinte.')
                            continue
                        if row['protected'] and (s.st_uid!=0 or s.st_mode&0o022):
                            self.issue(row,'Sous-répertoire système non sûr.')
                            continue
                        sub=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                        try:
                            current=os.fstat(sub)
                            if (current.st_dev,current.st_ino)!=(s.st_dev,s.st_ino) or self.guard.mount_id(sub)!=mount:
                                self.issue(row,'Répertoire ou montage modifié pendant le parcours.')
                                continue
                            self.walk(sub,child,row,dev,mount,depth+1)
                        finally: os.close(sub)
                    elif stat.S_ISREG(s.st_mode):
                        key=(s.st_dev,s.st_ino)
                        if key in self.seen_files:
                            row['duplicate_files']+=1
                            continue
                        self.seen_files.add(key)
                        row['files']+=1
                        row['logical_bytes']+=s.st_size
                        # Linux st_blocks is expressed in 512-byte units.
                        row['allocated_bytes']+=s.st_blocks*512
                    else:
                        row['excluded_special']+=1
                except (OSError,ValueError,RuntimeError) as exc:
                    if isinstance(exc,Limit): raise
                    self.issue(row,exc)

    def scope(self,row,path,base):
        self.budget()
        if base is not None:
            self.protected(path,base)
        actual=self.guard.directory(path)
        if actual is None:
            row['status']='absent'
            # Still measure the filesystem available for the missing archive.
            for parent in path.parents:
                self.budget()
                if self.guard.directory(parent) is not None:
                    fd=self.guard.open_directory(parent)
                    try: self.filesystem(fd,row)
                    finally: os.close(fd)
                    return
            self.issue(row,'Aucun répertoire parent disponible.')
            return
        if base is not None and actual!=path:
            raise RuntimeError('Alias du répertoire système refusé.')
        fd=self.guard.open_directory(actual,no_follow=True)
        try:
            st=os.fstat(fd)
            if base is not None and (st.st_uid!=0 or st.st_mode&0o022):
                raise RuntimeError('Répertoire système modifié.')
            self.filesystem(fd,row)
            return fd,actual,st.st_dev,self.guard.mount_id(fd)
        except BaseException:
            os.close(fd); raise


def scan(scopes,guard,*,entries=MAX_ENTRIES,depth=MAX_DEPTH,seconds=MAX_SECONDS,clock=time.monotonic):
    """The caller supplies fixed scopes. Hard links and alias roots count once.

    Do not open regular files; do not cross nested mount points. The clock
    budget is cooperative (a stalled kernel syscall can still delay a scan).
    """
    inv=Inventory(guard,entries,depth,seconds,clock)
    rows=[]; opened=[]
    try:
        # Reserve observations for all fixed roots before spending the entry
        # budget on the first large folder. At most seven fds in production.
        for label,path,base in scopes:
            row=dict(scope=label,path=str(path),protected=base is not None,status='not-scanned',
                     partial=False,device=None,files=0,directories=0,logical_bytes=0,allocated_bytes=0,
                     duplicate_files=0,duplicate_directories=0,excluded_mounts=0,excluded_links=0,excluded_special=0)
            rows.append(row)
            if inv.limited:
                row['partial']=True
                continue
            try:
                prepared=inv.scope(row,Path(path),Path(base) if base is not None else None)
                if prepared is not None: opened.append((row,*prepared))
            except Limit as exc:
                inv.limited=True; inv.issue(row,exc)
            except (OSError,ValueError,RuntimeError) as exc:
                row['status']='unavailable'; inv.issue(row,exc)
        for row,fd,path,dev,mount in opened:
            if inv.limited:
                row['partial']=True
                continue
            try:
                row['status']='scanned'
                inv.walk(fd,path,row,dev,mount,0)
            except Limit as exc:
                inv.limited=True; inv.issue(row,exc)
            except (OSError,ValueError,RuntimeError) as exc:
                inv.issue(row,exc)
    finally:
        for item in opened: os.close(item[1])
    filesystems=list(inv.filesystems.values())
    for f in filesystems:
        f['level']=filesystem_level(f['total_bytes'],f['available_bytes'])
    logical=sum(r['logical_bytes'] for r in rows)
    allocated=sum(r['allocated_bytes'] for r in rows)
    partial=any(r['partial'] for r in rows)
    warnings=[]
    if allocated>=ARCHIVE_WARNING:
        warnings.append('Volume alloué mesuré des dossiers Mahal : seuil indicatif de 2 Gio atteint.')
    for f in filesystems:
        if f['level']!='normal':
            warnings.append(('Réserve critique' if f['level']=='critical' else 'Réserve faible' if f['level']=='warning' else 'Réserve inconnue')+
                            f" ({f['device']}) : {size_text(f['available_bytes'])} disponibles.")
    if any(r['excluded_mounts'] and not r['protected'] for r in rows):
        warnings.append('Montages imbriqués exclus dans les dossiers utilisateur.')
    if partial: warnings.append('Inventaire partiel : les volumes mesurés sont des minima observés.')
    if not filesystems: warnings.append('Aucune réserve de stockage confirmée.')
    return dict(schema=1,measured_at=time.time(),elapsed_seconds=max(0,clock()-inv.started),
                partial=partial,limited=inv.limited,entries_examined=inv.entries,
                logical_bytes=logical,allocated_bytes=allocated,scopes=rows,filesystems=filesystems,
                errors=inv.errors,error_count=inv.error_count,warnings=warnings,
                limits=dict(entries=entries,depth=depth,seconds=seconds),
                policy=dict(archive_warning_bytes=ARCHIVE_WARNING,free_warning_bytes=FREE_WARNING,
                            free_warning_percent=5,free_critical_bytes=FREE_CRITICAL,free_critical_percent=1,
                            auto_delete=False,hard_quota=False,blocks_operations=False))


def short_text(result):
    total=size_text(result['allocated_bytes'])
    label='Stockage Mahal : '+('au moins ' if result['partial'] else '')+total+' alloués (estimation)'
    if result['filesystems']:
        minimum=min(f['available_bytes'] for f in result['filesystems'])
        label+=' ; réserve minimale observée : '+size_text(minimum)
    if result['warnings']:
        label+=' — '+ ' ; '.join(result['warnings'])
    return label


def detail_text(result):
    lines=[short_text(result),'Taille logique : '+size_text(result['logical_bytes']),
           f"Entrées examinées : {result['entries_examined']} ; durée : {result['elapsed_seconds']:.2f} s.",
           '', 'Dossiers (liens et montages imbriqués exclus) :']
    for r in result['scopes']:
        lines.append(f"{r['scope']} : {size_text(r['allocated_bytes'])} alloués / {size_text(r['logical_bytes'])} logiques ; "
                     f"{r['files']} fichiers ; {r['status']}"+(' / partiel' if r['partial'] else '')+
                     f" ; {r['excluded_mounts']} montages et {r['excluded_links']} liens exclus ; {r['duplicate_files']} fichiers déjà comptés.")
    lines+=['','Réserves par périphérique (non additionnées) :']
    for f in result['filesystems']:
        lines.append(f"{f['device']} : {size_text(f['available_bytes'])} / {size_text(f['total_bytes'])} ; {f['level']}.")
    if result['errors']:
        lines+=['','Limites / erreurs :']+[e['scope']+' : '+e['reason'] for e in result['errors']]
    lines+=['','Estimation non atomique ; métadonnées des répertoires, blocs partagés et quotas individuels non mesurés.',
            'Aucune suppression automatique. Conserver les preuves, les journaux et les points de reprise ; '
            'aucun déplacement du registre système. Toute politique de transfert ou de retrait doit être décidée séparément.']
    return '\n'.join(lines)


def self_test():
    import tempfile
    import unittest
    from unittest.mock import patch, Mock
    import importlib.util
    spec=importlib.util.spec_from_file_location('usage_test_storage_guard',Path(__file__).with_name('storage_guard.py'))
    storage=importlib.util.module_from_spec(spec); spec.loader.exec_module(storage)
    class Tests(unittest.TestCase):
        def setUp(self):
            tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
            self.root=Path(tmp.name).resolve()
            self.guard=storage.Guard()
            p=patch.object(self.guard,'mount');p.start();self.addCleanup(p.stop)
        def scan(self,**kwargs):
            return scan([('test',self.root,None)],self.guard,**kwargs)
        def test_file_bytes_and_no_changes(self):
            p=self.root/'file';p.write_bytes(b'abc');before=p.stat()
            result=self.scan();self.assertEqual(result['logical_bytes'],3)
            self.assertEqual(result['allocated_bytes'],before.st_blocks*512)
            self.assertEqual(result['scopes'][0]['files'],1);self.assertFalse(result['partial'])
            self.assertEqual(p.stat().st_atime_ns,before.st_atime_ns)
            self.assertEqual(list(self.root.iterdir()),[p])
        def test_sparse_file(self):
            p=self.root/'sparse'
            with p.open('wb') as f: f.seek(16*2**20); f.write(b'x')
            result=self.scan();self.assertEqual(result['logical_bytes'],16*2**20+1)
            self.assertEqual(result['allocated_bytes'],p.stat().st_blocks*512)
        def test_hardlink_and_overlapping_scope(self):
            p=self.root/'a';p.write_bytes(b'abc');os.link(p,self.root/'b')
            r=scan([('a',self.root,None),('alias',self.root,None)],self.guard)
            self.assertEqual(r['logical_bytes'],3);self.assertEqual(r['scopes'][0]['duplicate_files'],1)
            self.assertEqual(r['scopes'][1]['duplicate_directories'],1);self.assertEqual(len(r['filesystems']),1)
        def test_links_and_fifo_never_read(self):
            (self.root/'foreign').symlink_to('/');os.mkfifo(self.root/'pipe')
            (self.root/'dangling').symlink_to(self.root/'missing')
            result=self.scan();self.assertEqual(result['logical_bytes'],0)
            self.assertEqual(result['scopes'][0]['excluded_links'],2)
            self.assertEqual(result['scopes'][0]['excluded_special'],1)
        def test_nested_bind_mount_same_device_excluded(self):
            d=self.root/'mounted';d.mkdir();(d/'not_archive').write_bytes(b'abc')
            dev=f'{os.major(d.stat().st_dev)}:{os.minor(d.stat().st_dev)}'
            self.guard.mounts['999999999']=(dev,d,'ext4')
            r=self.scan();self.assertEqual(r['logical_bytes'],0);self.assertEqual(r['scopes'][0]['excluded_mounts'],1)
        def test_mount_id_change_never_descends(self):
            d=self.root/'changed';d.mkdir();(d/'file').write_bytes(b'abc')
            original=self.guard.mount_id
            def mount_id(fd):
                if os.fstat(fd).st_ino==d.stat().st_ino: return 'different'
                return original(fd)
            self.guard.mount_id=mount_id
            r=self.scan();self.assertTrue(r['partial']);self.assertEqual(r['logical_bytes'],0)
        def test_missing_scope_reports_parent_reserve_without_creation(self):
            p=self.root/'absent'/'mahal';r=scan([('missing',p,None)],self.guard)
            self.assertFalse(r['partial']);self.assertEqual(r['scopes'][0]['status'],'absent')
            self.assertEqual(len(r['filesystems']),1);self.assertFalse(p.parent.exists())
        def test_entry_budget(self):
            for i in range(10): (self.root/str(i)).touch()
            r=self.scan(entries=3);self.assertTrue(r['partial']);self.assertTrue(r['limited'])
            self.assertEqual(r['entries_examined'],3);self.assertEqual(r['scopes'][0]['files'],3)
        def test_reserve_before_entry_budget(self):
            a=self.root/'a';b=self.root/'b';a.mkdir();b.mkdir()
            for i in range(5): (a/str(i)).touch()
            r=scan([('a',a,None),('b',b,None)],self.guard,entries=1)
            self.assertTrue(r['partial']);self.assertEqual(r['scopes'][1]['status'],'not-scanned')
            self.assertEqual(r['filesystems'][0]['scopes'],['a','b'])
        def test_depth_budget(self):
            p=self.root/'a'/'b';p.mkdir(parents=True);(p/'x').touch()
            r=self.scan(depth=1);self.assertTrue(r['partial']);self.assertEqual(r['scopes'][0]['files'],0)
        def test_time_budget(self):
            clock=Mock(side_effect=[0,5,5]);r=self.scan(clock=clock,seconds=4)
            self.assertTrue(r['limited']);self.assertEqual(r['entries_examined'],0)
        def test_protected_symlink_refused(self):
            base=self.root/'base';base.mkdir();(base/'uid').symlink_to(self.root)
            r=scan([('protected',base/'uid',base)],self.guard)
            self.assertTrue(r['partial']);self.assertEqual(r['logical_bytes'],0)
        def test_protected_prefix_checks_simulated_root(self):
            base=self.root/'system';path=base/'tool-outputs'/'1000'
            checked=[]
            def fake(p):
                checked.append(p)
                return Mock(st_uid=0,st_mode=stat.S_IFLNK|0o777 if p==path else stat.S_IFDIR|0o750)
            with patch.object(Path,'lstat',fake):
                with self.assertRaisesRegex(RuntimeError,'non sûr'): Inventory.protected(path,base)
            self.assertEqual(checked,[base,base/'tool-outputs',path])
        def test_protected_writable_directory_refused(self):
            base=self.root/'base';base.mkdir(mode=0o777);base.chmod(0o777)
            r=scan([('protected',base/'uid',base)],self.guard)
            self.assertTrue(r['partial']);self.assertEqual(r['scopes'][0]['status'],'unavailable')
        def test_unavailable_not_zero_claim(self):
            with patch.object(self.guard,'directory',side_effect=PermissionError('not readable')):
                r=self.scan()
            self.assertTrue(r['partial']);self.assertIn('au moins',short_text(r));self.assertFalse(r['filesystems'])
        def test_reserve_thresholds(self):
            for total,free,level in [(100*GIB,10*GIB,'normal'),(100*GIB,5*GIB,'warning'),(1000*GIB,20*GIB,'warning'),
                                     (1000*GIB,10*GIB,'critical'),(100*GIB,GIB,'critical'),(0,0,'unknown')]:
                self.assertEqual(filesystem_level(total,free),level)
        def test_no_block_no_delete_policy(self):
            r=self.scan();self.assertFalse(r['policy']['auto_delete']);self.assertFalse(r['policy']['hard_quota'])
            self.assertFalse(r['policy']['blocks_operations']);self.assertIn('Aucune suppression',detail_text(r))
        def test_scope_current_uid_only(self):
            engine=Mock();engine.BASE=self.root/'protected';rep=engine.load_reports.return_value
            rep.state_root.return_value=self.root/'state'/'mahal'/'reports';rep.documents_root.return_value=self.root/'docs'
            with patch.object(os,'getuid',return_value=12345),patch.object(os,'geteuid',return_value=12345):
                paths=scope_paths(engine)
            self.assertEqual([p for _,p,b in paths if b is not None],[engine.BASE/'12345',engine.BASE/'tool-outputs'/'12345',engine.BASE/'test-volume-preparation'/'12345'])
        def test_root_refused(self):
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(RuntimeError): scope_paths(Mock())
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

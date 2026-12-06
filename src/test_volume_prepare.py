"""Explicit preparation of a disposable USB test volume (GPL-3.0-only).

Root executes fixed disk utilities under the common Mahal lock. Boundary
checks and retained block descriptors are not a kernel-exclusive claim across
external tools; never unplug/replug or mount the target during preparation.
This operation is not a qualification, a data recovery or a secure erase.
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

MIB = 2**20
LABEL = 'MAHALTEST'
DATA_GUID = 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7'
TOOL_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
MAX_OUTPUT = 2*MIB
AUDIT_DIR = 'test-volume-preparation'
FORMATS = {'fat32': ('mkfs.fat', 'fsck.fat', 'vfat'),
           'exfat': ('mkfs.exfat', 'fsck.exfat', 'exfat')}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def confirmation(expected, filesystem):
    return 'FORMATER ' + expected['path'] + ' ' + filesystem.upper()


def layout(engine, disk):
    return dict(pttype=disk.get('pttype'), volumes=sorted(
        (engine.volume_identity(n) for n in engine.walk(disk)), key=lambda n:n['path']))


def power(engine):
    reading = engine.require_safe_power()
    require(reading.get('source')=='ac' and reading.get('source_quality')=='confirmed',
            'Préparation destructive : alimentation externe cohérente confirmée requise. Vérifie le secteur et les batteries.')
    return reading


def resolve(engine, expected, user):
    require(isinstance(expected,dict) and re.fullmatch(r'/dev/sd[a-z]+',str(expected.get('path','')))
            and re.fullmatch(r'[0-9]+',str(expected.get('diskseq') or '')),
            'Disque USB entier et instance noyau requis.')
    disk = engine.destructive_boundary(expected,user)
    engine.usb_single_storage(disk)
    require(all(n.get('type') in ('disk','part') and not n.get('ro')
                for n in engine.walk(disk)), 'Disque complexe ou en lecture seule.')
    h=engine.load_qualification_history()
    support=h.identity_fields(engine.support_metadata(disk))
    require(h.identity_key(support) is not None, 'Identité matérielle complète requise pour un test F3.')
    return disk,support


def build_request(engine, expected, user, filesystem, ident, typed):
    require(filesystem in FORMATS, 'Format de test non autorisé.')
    require(typed == confirmation(expected,filesystem), 'Confirmation destructive incorrecte.')
    disk,support=resolve(engine,expected,user)
    return dict(schema=1,boot_id=engine.boot_id(),disk=expected,layout=layout(engine,disk),
                support=support,filesystem=filesystem,operation_id=ident,confirmation=typed)


def validate(engine, request, user):
    require(isinstance(request,dict) and set(request)=={'schema','boot_id','disk','layout','support','filesystem','operation_id','confirmation'}
            and type(request['schema']) is int and request['schema']==1,
            'Requête de préparation invalide.')
    require(request['boot_id']==engine.boot_id(), 'Démarrage différent ; sélectionner de nouveau.')
    require(isinstance(request['operation_id'],str) and re.fullmatch(r'[0-9a-f]{32}',request['operation_id']),
            'Identifiant de préparation invalide.')
    fs=request['filesystem']
    require(isinstance(fs,str) and fs in FORMATS, 'Format de test non autorisé.')
    d=request['disk']
    require(isinstance(d,dict) and isinstance(d.get('path'),str) and
            request['confirmation']==confirmation(d,fs),'Confirmation destructive incorrecte.')
    disk,support=resolve(engine,d,user)
    require(request['support']==support and request['layout']==layout(engine,disk),
            'Identité ou table de partitions modifiée depuis la sélection.')
    return disk


def prerequisites(fs):
    require(fs in FORMATS, 'Format de test non autorisé.')
    names=('parted','partprobe','udevadm','blkid',*FORMATS[fs][:2])
    tools={name:shutil.which(name,path=TOOL_PATH) for name in names}
    missing=[name for name,path in tools.items() if not path]
    require(not missing,'Utilitaires manquants : '+', '.join(missing)+'. Installer dosfstools ou exfatprogs si nécessaire.')
    return tools


def run_tool(argv, fds, *, capture=None, check=lambda:None):
    """Fixed arguments, no shell. Children retain the common lock until exit.

    Do not kill mkfs/parted to meet an artificial deadline. A blocked kernel
    call may delay a stop. Report bounded output and never treat a nonzero
    exit code as success. All tools are selected from the fixed system PATH.
    """
    if capture is not None:
        code,text,size=capture.collect_fsck(argv,fds,{'PATH':TOOL_PATH,'LC_ALL':'C'},check=check,limit=MAX_OUTPUT)
        return dict(code=code,output=text,output_bytes=size,output_truncated=size>16384)
    with tempfile.TemporaryFile() as output:
        result=None; error=None
        try:
            result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT,
                                  pass_fds=tuple(fds),env={'PATH':TOOL_PATH,'LC_ALL':'C'},check=False)
            size=os.fstat(output.fileno()).st_size
            if size>MAX_OUTPUT:
                output.seek(size-16384)
            else:
                output.seek(0)
            text=output.read(min(size,MAX_OUTPUT)).decode('utf-8','replace')
            return dict(code=result.returncode,output=text[:16384] if size<=16384 else text[-16384:],
                        output_bytes=size,output_truncated=size>16384)
        except BaseException as exc:
            error=str(exc) or type(exc).__name__; raise
        finally:
            if capture is not None:
                capture.from_file(output,code=result.returncode if result is not None else None,
                                  complete=result is not None,error=error)


@contextlib.contextmanager
def pinned(engine, expected, *, exclusive=False):
    # Keep the original instance for repeated ioctl checks. During mkfs the
    # descriptor is non-exclusive because the formatter claims it itself.
    # The final read-only checks take an exclusive claim.
    fd=os.open(expected['path'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|(os.O_EXCL if exclusive else 0))
    try:
        engine.load_raw_integrity().geometry(fd,expected)
        yield fd
    finally:
        os.close(fd)


def geometry(engine,fd,expected):
    return engine.load_raw_integrity().geometry(fd,expected)


def partition_geometry(disk,node):
    disk_sys=(Path('/sys/class/block')/disk['kname']).resolve(strict=True)
    sys=(Path('/sys/class/block')/node['kname']).resolve(strict=True)
    require(sys.parent==disk_sys and (sys/'partition').read_text().strip()=='1',
            'La partition ne dépend pas du disque USB sélectionné.')
    start=int((sys/'start').read_text().strip())*512
    size=int((sys/'size').read_text().strip())*512
    require(size==node['size'] and size>0 and start>=MIB and start%MIB==0 and
            start<=16*MIB and 0<disk['size']-start-size<=16*MIB,
            'Géométrie GPT inattendue ; aucun formatage.')
    return dict(start_bytes=start,size_bytes=size,end_gap_bytes=disk['size']-start-size)


def new_partition(engine,disk,old):
    nodes=list(engine.walk(disk))
    require(disk.get('pttype')=='gpt' and len(nodes)==2 and nodes[0] is disk,
            'Une seule nouvelle partition GPT est requise.')
    p=nodes[1]
    require(p.get('type')=='part' and p['path']==disk['path']+'1' and not p.get('ro')
            and (p.get('parttype') or '').lower()==DATA_GUID
            and re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',p.get('partuuid') or ''),
            'Identité ou type de la nouvelle partition inattendu.')
    require(p['partuuid'].lower() not in {(x.get('partuuid') or '').lower() for x in old['volumes']},
            'PARTUUID ancien réutilisé ; préparation refusée.')
    return p,partition_geometry(disk,p)


def partition_pin(expected,node):
    return dict(path=node['path'],major_minor=node['maj:min'],size=node['size'],diskseq=expected['diskseq'])


def partition_key(engine,node):
    return {k:engine.volume_identity(node)[k] for k in ('path','maj:min','type','size','partuuid','parttype')}


def sync_fd(fd):
    os.fsync(fd)
    fcntl.ioctl(fd,0x1261)  # BLKFLSBUF, targeted block buffer flush


def check_boot_sector(fd,fs,sector,size):
    b=os.pread(fd,sector,0)
    require(len(b)==sector and len(b)>=512 and b[510:512]==b'\x55\xaa',
            'Secteur de démarrage incomplet ou signature absente.')
    if fs=='fat32':
        u=lambda a,n:int.from_bytes(b[a:a+n],'little')
        bps=u(11,2); spc=b[13]; reserved=u(14,2); fats=b[16]; total=u(32,4); fatsz=u(36,4)
        require(bps==sector and spc in (1,2,4,8,16,32,64,128) and reserved>0 and fats in (1,2)
                and u(17,2)==0 and u(19,2)==0 and u(22,2)==0 and fatsz>0
                and 0<total*sector<=size and (total-reserved-fats*fatsz)//spc>=65525,
                'BPB FAT32 non conforme ; aucune préparation validée.')
    else:
        require(b[3:11]==b'EXFAT   ' and b[108] in (9,12) and 1<<b[108]==sector
                and 0<int.from_bytes(b[72:80],'little')*sector<=size,
                'Secteur de démarrage exFAT non conforme.')


def blkid_result(text,fs):
    values={}
    for line in text.splitlines():
        key,sep,value=line.partition('=')
        if sep and key in ('TYPE','UUID','LABEL'):
            require(key not in values,'Identification blkid contradictoire.')
            values[key]=value
    require(values.get('TYPE')==FORMATS[fs][2] and values.get('LABEL')==LABEL and
            re.fullmatch(r'[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}',values.get('UUID','')),
            'Format, étiquette ou UUID non confirmé par blkid.')
    return values


def run(engine,request,user,lock_fd,save,*,stop=lambda:False,archive_factory=None,storage_check=lambda:None):
    """Return a report, never a global capacity or integrity verdict."""
    r=dict(schema=1,protocol='test-volume-preparation-v1',status='running',ready=False,
           operation_id=request['operation_id'],requested_filesystem=request['filesystem'],
           boot_id=request['boot_id'],disk=request['disk'],support=request['support'],
           before_layout=request['layout'],started=time.time(),phase='preflight',
           destructive_started=False,partition_created=False,format_started=False,
           format_confirmed=False,sync_confirmed=False,fsck_clean=False,events=[],
           integrity=None,capacity_verified=None,boot_verified=None,
           limitations=['Formatage rapide et GPT : toutes les anciennes données doivent être considérées perdues ; pas un effacement sécurisé.',
                        'Aucune mesure F3, aucune certification matérielle ou de capacité, aucun effacement des incidents précédents.',
                        'Ne pas débrancher, remonter ou utiliser le disque pendant la préparation ; les utilitaires externes rouvrent le périphérique.',
                        'Pas de restauration automatique après une interruption ; pas de montage ni lancement F3 automatique.'])
    fs=request['filesystem']; expected=request['disk']; old=request['layout']
    def mark(phase,message,**change):
        r.update(phase=phase,message=message,updated=time.time(),**change)
        r['events'].append(dict(at=r['updated'],phase=phase,message=message))
        save(r)
    def check_stop():
        require(not stop(),'Arrêt demandé ; aucune nouvelle étape destructive.')
    def safe_start():
        check_stop(); storage_check(); check_stop(); return power(engine)
    def tool(name,*args,extra_fds=(),validate_call=None):
        event=dict(at=time.time(),phase=r['phase'],tool=name,result='planned')
        r['events'].append(event); save(r)
        # Revalidate AFTER the durable pre-call trace, not just before it.
        try:
            if validate_call is not None: validate_call()
        except Exception as exc:
            event.update(result='refused',error=str(exc)); save(r); raise
        capture=archive_factory(name) if archive_factory is not None and name in ('fsck.fat','fsck.exfat') else None
        try:
            if capture is None:
                result=run_tool([tools[name],*map(str,args)],(lock_fd,*extra_fds))
            else:
                result=run_tool([tools[name],*map(str,args)],(lock_fd,*extra_fds),capture=capture,check=validate_call or (lambda:None))
        finally:
            if capture is not None:
                event['tool_archive']=capture.finish()
                save(r)
        event.update(result='finished',**result); save(r)
        require(result['code']==0 and result['output_bytes']<=MAX_OUTPUT,
                name+' : échec ou sortie excessive (code '+str(result['code'])+').')
        return result
    try:
        validate(engine,request,user)
        tools=prerequisites(fs)  # both formatter and fsck present before GPT
        mark('preflight','Précontrôles et outils confirmés.',power=safe_start())
        with pinned(engine,expected) as dfd:
            size,sector=geometry(engine,dfd,expected)
            require(size>=max(128*MIB,65525*sector+32*MIB) if fs=='fat32' else size>=128*MIB,
                    'Support trop petit pour ce parcours de préparation.')
            require(fs!='fat32' or size//sector<=2**32-1,'Capacité hors limite prudente FAT32 ; choisir exFAT.')
            def disk_boundary():
                geometry(engine,dfd,expected)
                disk,support=resolve(engine,expected,user)
                require(support==request['support'],'Identité matérielle modifiée.')
                geometry(engine,dfd,expected)
                return disk
            def original():
                d=disk_boundary()
                require(layout(engine,d)==old,'Table de partitions modifiée avant GPT.')
                return d
            original(); safe_start()
            mark('partition','Création GPT et partition de données ; destruction engagée.',destructive_started=True)
            safe_start(); original()
            # Same fixed partitioning tool family as the creation engine, but no ESP.
            tool('parted','--script','--align','optimal',expected['path'],'mklabel','gpt',
                 'mkpart','MAHALTEST','fat32','1MiB','100%','set','1','msftdata','on',extra_fds=(dfd,),
                 validate_call=lambda:(safe_start(),original()))
            disk_boundary()
            # Flush GPT even if the user requests stop before a subsequent phase.
            sync_fd(dfd); disk_boundary()
            mark('partition-refresh','Relecture de la table GPT par le noyau.')
            disk_boundary(); tool('partprobe',expected['path'],extra_fds=(dfd,),validate_call=disk_boundary)
            tool('udevadm','settle','--timeout=30')
            d=disk_boundary(); node,g=new_partition(engine,d,old)
            prepared=engine.volume_identity(node); key=partition_key(engine,node)
            mark('partition-ready','Nouvelle partition identifiée.',partition_created=True,partition=prepared,geometry=g)
            p_expected=partition_pin(expected,node)
            with pinned(engine,p_expected) as pfd:
                def part_boundary(*,before_format=False):
                    d=disk_boundary(); p,pg=new_partition(engine,d,old)
                    require(partition_key(engine,p)==key and pg==g,'Partition modifiée depuis sa création.')
                    if before_format:
                        require(engine.volume_identity(p)==prepared,'Volume modifié avant formatage.')
                    ps,ss=geometry(engine,pfd,p_expected)
                    require(ps==g['size_bytes'] and ss==sector,'Géométrie bloc de partition différente.')
                    return p
                safe_start(); part_boundary(before_format=True)
                mark('format','Formatage rapide '+fs.upper()+' ; ne pas retirer le support.',format_started=True)
                safe_start(); part_boundary(before_format=True)
                # /dev path is obtained from the reidentified kernel partition only.
                if fs=='fat32':
                    tool('mkfs.fat','-F','32','-n',LABEL,node['path'],extra_fds=(dfd,pfd),
                         validate_call=lambda:(safe_start(),part_boundary(before_format=True)))
                else:
                    tool('mkfs.exfat','-L',LABEL,node['path'],extra_fds=(dfd,pfd),
                         validate_call=lambda:(safe_start(),part_boundary(before_format=True)))
                part_boundary()
                mark('sync','Formatage terminé selon le programme ; synchronisation ciblée.',format_confirmed=True)
                # Complete the synchronization even if the battery/stop changed.
                part_boundary(); sync_fd(pfd); part_boundary(); sync_fd(dfd); part_boundary()
                mark('synced','Synchronisation du disque et de la partition confirmée.',sync_confirmed=True)
                check_stop(); power(engine)
                tool('udevadm','settle','--timeout=30')
                p=part_boundary()
                mark('fsck','Contrôle sans réparation du système de fichiers.')
                check_stop(); part_boundary()
                # Reuse the pinned descriptor path for the read-only tool.
                with pinned(engine,p_expected,exclusive=True) as rofd:
                    geometry(engine,rofd,p_expected); part_boundary()
                    tool(FORMATS[fs][1],'-n',f'/proc/self/fd/{rofd}',extra_fds=(dfd,rofd),
                         validate_call=lambda:(check_stop(),geometry(engine,rofd,p_expected),part_boundary()))
                    geometry(engine,rofd,p_expected); part_boundary()
                    mark('identify','Vérification du secteur de démarrage et des identifiants.',fsck_clean=True)
                    check_boot_sector(rofd,fs,sector,g['size_bytes'])
                    part_boundary()
                    probe=tool('blkid','-p','-o','export',f'/proc/self/fd/{rofd}',extra_fds=(dfd,rofd),
                               validate_call=lambda:(check_stop(),geometry(engine,rofd,p_expected),part_boundary()))
                    values=blkid_result(probe['output'],fs)
                    p=part_boundary()
                    require(p.get('fstype')==values['TYPE'] and (p.get('uuid') or '').upper()==values['UUID'].upper()
                            and p.get('label')==LABEL,'Inventaire noyau/udev non concordant après formatage.')
                    check_stop(); geometry(engine,rofd,p_expected); part_boundary()
                    mark('complete','Volume préparé et structure contrôlée. Monter manuellement puis lancer F3 séparément.',
                         status='success',ready=True,final_volume=engine.volume_identity(p),finished=time.time())
        return r
    except (Exception,KeyboardInterrupt) as exc:
        message=str(exc) or type(exc).__name__
        r.update(status='error',ready=False,error=message,finished=time.time())
        try: mark('error',message+' — aucune restauration automatique.')
        except Exception as audit_error: r['audit_error']=str(audit_error)
        return r


def audit_path(engine,uid,ident):
    return engine.BASE/AUDIT_DIR/str(uid)/(ident+'.json')


def supervise(engine,payload):
    uid=engine.auth_uid(); require(engine.installed_location(),'Action réservée au paquet Debian installé.')
    os.environ['PATH']=TOOL_PATH
    entry=engine.pwd.getpwuid(uid); user=entry.pw_name; gid=entry.pw_gid
    engine.require_system_storage(uid)
    engine.protected_dir(engine.BASE)
    fd=os.open(engine.BASE/'launch.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o022 and st.st_nlink==1,
                'Verrou système non sûr.')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Une opération ou une mise à jour Mahal est active.')
        engine.ensure_idle()
        require(len(payload)<=65536,'Requête trop longue.')
        request=json.loads(payload)
        validate(engine,request,user)
        engine.require_report_storage(uid)
        engine.local_block_path(engine.documents_for_uid(uid)); engine.local_block_path(entry.pw_dir)
        engine.local_block_path(engine.BASE)
        power(engine)
        base=engine.protected_dir(engine.BASE/AUDIT_DIR,0o755)
        engine.protected_dir(base/str(uid),0o750,gid)
        path=audit_path(engine,uid,request['operation_id'])
        require(not os.path.lexists(path),'Identifiant de préparation déjà utilisé ; aucun rejeu.')
        def save(report):
            engine.atomic_json(path,report,0o640,gid)
        stopped=False
        def on_stop(*_):
            nonlocal stopped
            stopped=True
        previous={sig:signal.signal(sig,on_stop) for sig in (signal.SIGTERM,signal.SIGINT)}
        try:
            archive_factory=engine.load_tool_output().protected_factory(engine,uid,gid,request['operation_id'])
            def storage_check():
                engine.require_system_storage(uid);engine.require_report_storage(uid)
            result=run(engine,request,user,fd,save,stop=lambda:stopped,archive_factory=archive_factory,storage_check=storage_check)
            print(json.dumps(result,ensure_ascii=True,allow_nan=False),flush=True)
            return 0 if result['ready'] else 1
        finally:
            for sig,handler in previous.items(): signal.signal(sig,handler)
    finally:
        os.close(fd)


def choose_format(parent,engine,choice,user):
    """Return the request for the exact layout displayed before confirmation."""
    from gi.repository import Gtk
    expected=choice['disk']; disk,support=resolve(engine,expected,user)
    shown=layout(engine,disk)
    dialog=Gtk.Dialog(title='Préparer un volume de test — EFFACEMENT DU DISQUE',transient_for=parent,modal=True)
    dialog.set_default_size(700,300)
    dialog.add_button('Annuler',Gtk.ResponseType.CANCEL)
    accept=dialog.add_button('Effacer et préparer',Gtk.ResponseType.OK)
    accept.set_sensitive(False); dialog.set_default_response(Gtk.ResponseType.CANCEL)
    area=dialog.get_content_area(); area.set_border_width(12)
    lines=[expected['path']+' — '+str(expected.get('model') or 'USB')+' — '+engine.gib(expected['size']),
           'Série : '+str(expected.get('serial') or support.get('usb_serial') or 'inconnue'),
           'Table actuelle : '+str(shown['pttype'] or 'absente'),
           'TOUTES les partitions et données de ce disque seront perdues.',
           'Sauvegardez le disque. Ne le débranchez pas. Aucune opération F3 automatique.',
           'GPT, une partition de données MAHALTEST, formatage rapide et FSCK sans réparation.']
    for v in shown['volumes']:
        lines.append('• '+str(v['path'])+' — '+engine.gib(v['size'])+' — '+str(v['fstype'] or 'sans FS')+' — '+str(v['label'] or ''))
    label=Gtk.Label(label='\n'.join(lines),xalign=0,wrap=True,selectable=True)
    scroll=Gtk.ScrolledWindow(); scroll.set_min_content_height(180); scroll.add(label); area.pack_start(scroll,True,True,5)
    combo=Gtk.ComboBoxText(); combo.append('fat32','FAT32'); combo.append('exfat','exFAT (exfatprogs requis)'); combo.set_active(-1)
    area.pack_start(combo,False,False,6)
    prompt=Gtk.Label(xalign=0,wrap=True); area.pack_start(prompt,False,False,4)
    field=Gtk.Entry(); area.pack_start(field,False,False,4)
    def changed(*_):
        fs=combo.get_active_id()
        typed=confirmation(expected,fs) if fs else None
        prompt.set_text('Saisir exactement : '+typed if typed else 'Choisir le format du volume de test.')
        accept.set_sensitive(bool(typed and field.get_text()==typed))
    combo.connect('changed',changed); field.connect('changed',changed); changed()
    try:
        dialog.show_all()
        if dialog.run()!=Gtk.ResponseType.OK: return None
        fs=combo.get_active_id(); typed=field.get_text()
    finally: dialog.destroy()
    # Re-resolve the exact displayed layout; never silently refresh confirmation.
    import uuid
    q=build_request(engine,expected,user,fs,uuid.uuid4().hex,typed)
    require(q['layout']==shown and q['support']==support,'Disque modifié depuis la confirmation.')
    prerequisites(fs); power(engine)
    return q


def self_test():
    import copy
    import sys
    import unittest
    from unittest.mock import Mock,patch
    module=sys.modules[__name__]
    boot_check=check_boot_sector
    class Tests(unittest.TestCase):
        def setUp(self):
            self.e=Mock(); self.e.boot_id.return_value='boot'; self.e.require_safe_power.return_value={'source':'ac','source_quality':'confirmed'}
            self.expected=dict(path='/dev/sdz',major_minor='65:144',diskseq='18',size=1024*MIB,model='Test',serial='ABCD',sysfs='/sys/test')
            self.disk=dict(path='/dev/sdz',kname='sdz',type='disk',size=self.expected['size'],pttype='dos',ro=False,children=[],**{'maj:min':'65:144'})
            self.support=dict(model='Test',capacity_bytes=self.expected['size'],serial='ABCD',usb_serial='ABCD',vid='1234',pid='5678')
            self.e.destructive_boundary.side_effect=lambda *a:self.disk
            self.e.walk.side_effect=lambda d:iter([d]+d['children'])
            self.e.volume_identity.side_effect=lambda n:{k:n.get(k) for k in ('path','maj:min','type','size','uuid','partuuid','fstype','parttype','label')}
            self.e.load_qualification_history().identity_fields.return_value=self.support
            self.e.load_qualification_history().identity_key.return_value='key'
            self.old=layout(self.e,self.disk)
            self.q=build_request(self.e,self.expected,'test','fat32','a'*32,'FORMATER /dev/sdz FAT32')
            self.new=dict(path='/dev/sdz1',kname='sdz1',type='part',size=1022*MIB,ro=False,partuuid='01234567-89ab-cdef-0123-456789abcdef',parttype=DATA_GUID,**{'maj:min':'65:145'})
            self.calls=[]; self.reports=[]; self.fail_tool=None; self.after_gpt=None; self.after_format=None
            self.tools={n:n for n in ('parted','partprobe','udevadm','blkid','mkfs.fat','fsck.fat','mkfs.exfat','fsck.exfat')}
            self.e.load_raw_integrity().geometry.side_effect=lambda fd,d:(d['size'],512)
            @contextlib.contextmanager
            def fake_pin(engine,expected,*,exclusive=False):
                yield 22 if exclusive else 20 if expected['path']=='/dev/sdz' else 21
            def fake_tool(argv,fds):
                self.calls.append((argv,fds)); name=argv[0]; code=1 if name==self.fail_tool else 0
                output=''
                if not code and name=='parted':
                    self.disk.update(pttype='gpt',children=[self.new])
                    if self.after_gpt: self.after_gpt()
                if not code and name in ('mkfs.fat','mkfs.exfat'):
                    self.new.update(fstype='vfat' if name=='mkfs.fat' else 'exfat',uuid='1234-ABCD',label=LABEL)
                    if self.after_format:self.after_format()
                if name=='blkid': output='TYPE='+str(self.new.get('fstype'))+'\nUUID=1234-ABCD\nLABEL=MAHALTEST\n'
                return dict(code=code,output=output,output_bytes=len(output),output_truncated=False)
            patches=dict(prerequisites=Mock(return_value=self.tools),pinned=fake_pin,
                         partition_geometry=Mock(return_value=dict(start_bytes=MIB,size_bytes=1022*MIB,end_gap_bytes=MIB)),
                         run_tool=fake_tool,sync_fd=Mock(),check_boot_sector=Mock())
            self.p=patch.multiple(module,**patches);self.p.start();self.addCleanup(self.p.stop)
        def run_case(self,stop=lambda:False):
            return run(self.e,self.q,'test',99,lambda r:self.reports.append(copy.deepcopy(r)),stop=stop)
        def names(self): return [x[0][0] for x in self.calls]
        def test_fat32_success_order_and_report(self):
            r=self.run_case(); self.assertTrue(r['ready'],r); self.assertTrue(r['sync_confirmed']); self.assertTrue(r['fsck_clean'])
            self.assertEqual(self.names(),['parted','partprobe','udevadm','mkfs.fat','udevadm','fsck.fat','blkid'])
            self.assertIsNone(r['integrity']); self.assertIsNone(r['capacity_verified']); self.assertEqual(r['final_volume']['fstype'],'vfat')
            self.assertTrue(all(99 in fds for _,fds in self.calls)); self.assertEqual(sync_fd.call_count,3)
            fsck=next(argv for argv,_ in self.calls if argv[0]=='fsck.fat')
            self.assertEqual(fsck,['fsck.fat','-n','/proc/self/fd/22'])
            self.assertTrue(any(x['destructive_started'] and not x['format_started'] for x in self.reports))
        def test_exfat_success(self):
            self.q.update(filesystem='exfat',confirmation='FORMATER /dev/sdz EXFAT')
            r=self.run_case(); self.assertTrue(r['ready'],r); self.assertIn('mkfs.exfat',self.names()); self.assertNotIn('mkfs.fat',self.names())
        def test_wrong_confirmation(self):
            self.q['confirmation']='FORMATER';self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_wrong_boot(self):
            self.q['boot_id']='another';self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_extra_request_key(self):
            self.q['command']='anything';self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_wrong_fs(self):
            self.q['filesystem']='ext4';self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_missing_tool_before_gpt(self):
            prerequisites.side_effect=RuntimeError('exfatprogs missing'); self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_incomplete_identity(self):
            self.e.load_qualification_history().identity_key.return_value=None
            self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_layout_changed(self):
            self.disk['label']='another';self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_mounted_before_write(self):
            self.e.destructive_boundary.side_effect=RuntimeError('monté');self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_wrong_instance_after_gpt(self):
            self.after_gpt=lambda:setattr(self.e.destructive_boundary,'side_effect',RuntimeError('instance modifiée'))
            r=self.run_case();self.assertFalse(r['ready']);self.assertEqual(self.names(),['parted']);self.assertTrue(r['destructive_started'])
        def test_wrong_partition_type(self):
            self.after_gpt=lambda:self.new.update(parttype='other')
            self.assertFalse(self.run_case()['ready']);self.assertNotIn('mkfs.fat',self.names())
        def test_wrong_partition_geometry(self):
            partition_geometry.side_effect=RuntimeError('taille inattendue');self.assertFalse(self.run_case()['ready']);self.assertNotIn('mkfs.fat',self.names())
        def test_storage_before_gpt(self):
            def check(): raise RuntimeError('Stockage Mahal non sûr')
            r=run(self.e,self.q,'test',99,lambda r:self.reports.append(copy.deepcopy(r)),storage_check=check)
            self.assertFalse(r['ready']);self.assertFalse(r['destructive_started']);self.assertEqual(self.calls,[])
        def test_storage_after_gpt_before_mkfs(self):
            def check():
                if 'parted' in self.names(): raise RuntimeError('Stockage Mahal non sûr')
            r=run(self.e,self.q,'test',99,lambda r:self.reports.append(copy.deepcopy(r)),storage_check=check)
            self.assertFalse(r['ready']);self.assertTrue(r['partition_created']);self.assertNotIn('mkfs.fat',self.names());self.assertEqual(sync_fd.call_count,1)
        def test_battery_before_gpt(self):
            self.e.require_safe_power.return_value={'source':'battery'};self.assertFalse(self.run_case()['ready']);self.assertEqual(self.calls,[])
        def test_power_uncertain_before_gpt(self):
            for reading in (dict(source='ac',source_quality='contradictory'),dict(source='ac',source_quality='uncertain'),dict(source='ac'),dict(source='no-battery',source_quality='uncertain'),dict(source='unknown')):
                self.e.require_safe_power.return_value=reading
                self.assertFalse(self.run_case()['ready']); self.assertEqual(self.calls,[])
        def test_power_contradiction_after_gpt(self):
            self.after_gpt=lambda:setattr(self.e.require_safe_power,'return_value',dict(source='ac',source_quality='contradictory'))
            r=self.run_case(); self.assertFalse(r['ready']); self.assertTrue(r['partition_created']); self.assertNotIn('mkfs.fat',self.names())
        def test_battery_after_gpt(self):
            self.after_gpt=lambda:setattr(self.e.require_safe_power,'return_value',{'source':'battery'})
            r=self.run_case();self.assertFalse(r['ready']);self.assertTrue(r['partition_created']);self.assertNotIn('mkfs.fat',self.names())
        def test_stop_after_gpt(self):
            r=self.run_case(stop=lambda:'parted' in self.names());self.assertFalse(r['ready']);self.assertNotIn('mkfs.fat',self.names())
        def test_failed_mkfs(self):
            self.fail_tool='mkfs.fat';r=self.run_case();self.assertFalse(r['ready']);self.assertTrue(r['format_started']);self.assertFalse(r['format_confirmed']);self.assertNotIn('fsck.fat',self.names())
        def test_sync_failure(self):
            sync_fd.side_effect=[None,OSError('EIO')];r=self.run_case();self.assertFalse(r['ready']);self.assertFalse(r['sync_confirmed']);self.assertNotIn('fsck.fat',self.names())
        def test_fsck_failure(self):
            self.fail_tool='fsck.fat';r=self.run_case();self.assertFalse(r['ready']);self.assertTrue(r['sync_confirmed']);self.assertFalse(r['fsck_clean'])
        def test_wrong_label_after_format(self):
            self.after_format=lambda:self.new.update(label='WRONG');r=self.run_case();self.assertFalse(r['ready']);self.assertTrue(r['sync_confirmed'])
        def test_changed_partition_after_format(self):
            self.after_format=lambda:self.new.update(partuuid='01234567-89ab-cdef-0123-456789abcdee')
            r=self.run_case();self.assertFalse(r['ready']);self.assertFalse(r['sync_confirmed']);self.assertNotIn('fsck.fat',self.names())
        def test_revalidation_after_durable_tool_start(self):
            def save(r):
                if any(e.get('tool')=='parted' and e.get('result')=='planned' for e in r['events']):
                    self.e.destructive_boundary.side_effect=RuntimeError('disque modifié après trace')
            r=run(self.e,self.q,'test',99,save);self.assertFalse(r['ready']);self.assertEqual(self.calls,[])
            self.assertTrue(any(e.get('result')=='refused' for e in r['events']))
        def test_audit_failure_before_write(self):
            r=run(self.e,self.q,'test',99,Mock(side_effect=OSError('audit failed')));self.assertFalse(r['ready']);self.assertEqual(self.calls,[])
        def test_real_boot_sector_fat32_not_fat16(self):
            b=bytearray(512);b[11:13]=(512).to_bytes(2,'little');b[13]=8;b[14:16]=(32).to_bytes(2,'little');b[16]=2
            b[32:36]=(1022*MIB//512).to_bytes(4,'little');b[36:40]=(2048).to_bytes(4,'little');b[510:512]=b'\x55\xaa'
            with patch.object(os,'pread',return_value=bytes(b)):boot_check(22,'fat32',512,1022*MIB)
            b[17:19]=(512).to_bytes(2,'little')
            with patch.object(os,'pread',return_value=bytes(b)),self.assertRaises(RuntimeError):boot_check(22,'fat32',512,1022*MIB)
        def test_real_boot_sector_exfat(self):
            b=bytearray(512);b[3:11]=b'EXFAT   ';b[108]=9;b[72:80]=(1022*MIB//512).to_bytes(8,'little');b[510:512]=b'\x55\xaa'
            with patch.object(os,'pread',return_value=bytes(b)):boot_check(22,'exfat',512,1022*MIB)
            b[108]=12
            with patch.object(os,'pread',return_value=bytes(b)),self.assertRaises(RuntimeError):boot_check(22,'exfat',512,1022*MIB)
        def test_power_loss_after_format_still_syncs(self):
            self.after_format=lambda:setattr(self.e.require_safe_power,'return_value',{'source':'battery'})
            r=self.run_case();self.assertFalse(r['ready']);self.assertTrue(r['sync_confirmed']);self.assertNotIn('fsck.fat',self.names())
        def test_blkid_malformed_and_duplicate(self):
            for x in ('TYPE=vfat\nLABEL=MAHALTEST\nUUID=BAD','TYPE=vfat\nTYPE=exfat\nLABEL=MAHALTEST\nUUID=1234-ABCD'):
                with self.assertRaises(RuntimeError):blkid_result(x,'fat32')
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    return 0 if result.wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

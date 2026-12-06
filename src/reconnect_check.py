"""Mahal read-only requalification after declared physical reconnection.
GPL-3.0-only. Archives are user data, never privileged write authorizations.
"""
import contextlib
import datetime as dt
import fcntl
import json
import mmap
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import time

CHUNK = 4 * 2**20
GIB = 2**30
MAX_FILES = 65536


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uint(v, minimum=0, maximum=2**63-1):
    require(type(v) is int and minimum <= v <= maximum, 'Compteur ou géométrie invalide.')
    return v


def hexvalue(v, n):
    return isinstance(v, str) and re.fullmatch('[0-9a-f]{%d}' % n, v) is not None


def identity(h, support):
    require(isinstance(support, dict), 'Identité matérielle absente.')
    i = h.identity_fields(support)
    require(h.identity_key(i) is not None and i == support, 'Identité matérielle incomplète ou ambiguë.')
    return i


def validate_ref(ref, h):
    require(isinstance(ref,dict) and type(ref.get('schema')) is int and ref['schema']==1, 'Référence inconnue.')
    common = {'schema','origin','kind','support','initial_diskseq','initial_boot','bytes'}
    kind=ref.get('kind')
    require(kind in ('raw-read','f3-read'), 'Profil de relecture invalide.')
    require(set(ref)==common | ({'seed','sector','chunk'} if kind=='raw-read' else {'directory','count','last_bytes','uuid','partuuid','filesystem','volume_bytes'}), 'Champs de référence non reconnus.')
    require(hexvalue(ref['origin'],32), 'Identifiant du rapport initial invalide.')
    i=identity(h,ref['support']); size=uint(ref['bytes'],1)
    require(isinstance(ref['initial_diskseq'],str) and re.fullmatch(r'[0-9]{1,20}',ref['initial_diskseq']), 'Instance initiale non enregistrée.')
    boot=ref['initial_boot']
    require(boot is None or isinstance(boot,str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',boot), 'Démarrage initial invalide.')
    if kind=='raw-read':
        require(size==i['capacity_bytes'] and ref['sector'] in (512,4096) and type(ref['sector']) is int and size%ref['sector']==0 and type(ref['chunk']) is int and ref['chunk']==CHUNK and hexvalue(ref['seed'],64), 'Motif brut ou géométrie non compatibles.')
    else:
        n=uint(ref['count'],1,MAX_FILES); last=uint(ref['last_bytes'],512,GIB)
        require(last%512==0 and size==(n-1)*GIB+last and size<=uint(ref['volume_bytes'],1)<=i['capacity_bytes'], 'Manifeste F3 incohérent.')
        require(isinstance(ref['directory'],str) and re.fullmatch(r'\.mahal-f3-[0-9a-f]{32}',ref['directory']), 'Dossier F3 non autorisé.')
        require(ref['filesystem'] in ('vfat','exfat'), 'Relecture F3 DEV12 limitée à FAT32/exFAT.')
        for k in ('uuid','partuuid'):
            v=ref[k]
            require(k=='partuuid' and v is None or isinstance(v,str) and re.fullmatch(r'[0-9a-fA-F-]{4,64}',v), 'UUID ou PARTUUID invalide.')
    return ref


def reference(record,h):
    """Accept only complete initial writes with confirmed sync, never F3probe."""
    require(isinstance(record,dict) and record.get('status') in ('success','error','cancelled','interrupted'), 'Test initial non terminé.')
    d=record.get('detail') or {}; disk=d.get('disk') or {}; vol=d.get('volume') or {}
    require(record.get('kind') in ('integrite-bloc','integrite-f3') and d.get('status')==record['status'], 'Rapport initial incompatible ou contradictoire.')
    i=h.identity_fields(d.get('support'),disk,d.get('usb')); size=uint(d.get('bytes'),1)
    require(d.get('written_bytes')==size and type(d.get('written_bytes')) is int, 'Écriture initiale incomplète.')
    r=dict(schema=1,origin=record.get('id'),support=i,initial_diskseq=disk.get('diskseq'),initial_boot=d.get('boot_id'),bytes=size)
    if record['kind']=='integrite-bloc':
        require(d.get('profile')=='raw-full' and d.get('sync_ok') is True and d.get('pattern_version')=='shake256-offset-v1', 'Motif ou synchronisation initiale non confirmés.')
        r.update(kind='raw-read',seed=d.get('pattern_seed'),sector=d.get('sector_bytes'),chunk=d.get('pattern_chunk_bytes'))
    else:
        m=d.get('reconnect_manifest') or {}
        require(d.get('profile')=='f3-free-space' and d.get('cleanup')=='retained' and m.get('sync_confirmed') is True and ('sync_confirmed' not in d or d['sync_confirmed'] is True) and type(d.get('f3write_exit')) is int and d.get('f3write_exit')==0, 'Fichiers F3 synchronisés non conservés.')
        require(d.get('temporary_file')==m.get('directory') and d.get('files')==m.get('count'), 'Inventaire F3 contradictoire.')
        free=uint(d.get('free_before_bytes'),1); tol=uint(d.get('coverage_tolerance_bytes')); remaining=uint(d.get('free_after_write_bytes'))
        require(size<=free and free-size<=tol and remaining<=tol and size*100>=free*99, 'Couverture initiale F3 insuffisante.')
        r.update(kind='f3-read',directory=m.get('directory'),count=m.get('count'),last_bytes=m.get('last_bytes'),uuid=vol.get('uuid'),partuuid=vol.get('partuuid'),filesystem=vol.get('filesystem'),volume_bytes=vol.get('capacity_bytes'))
    return validate_ref(r,h)


def match(engine, disk, ref):
    h=engine.load_qualification_history(); validate_ref(ref,h)
    require(h.identity_fields(engine.support_metadata(disk))==ref['support'], 'Identité déclarée différente du test initial.')
    return disk


def transition(ref, disk, boot):
    # Kernel diskseq identifies an enumeration within a boot, not electrical
    # power loss. A different boot also needs the user's explicit declaration.
    seq=disk.get('diskseq'); old=ref['initial_diskseq']; initial=ref['initial_boot']
    require(isinstance(seq,str) and re.fullmatch(r'[0-9]{1,20}',seq), 'Instance actuelle non vérifiable.')
    require((initial is not None and initial!=boot) or seq!=old, 'Même instance noyau : éjecter, débrancher puis rebrancher la clé.')
    return 'nouvelle instance noyau ; reconnexion physique déclarée' if initial==boot else 'reconnexion déclarée ; comparaison diskseq inter-démarrages non probante'


def request_check(engine, req, kind):
    require(isinstance(req,dict) and req.get('confirmation')=='RELIRE' and req.get('boot_id')==engine.boot_id(), 'Confirmation de relecture ou démarrage invalide.')
    ref=validate_ref(req['reference'],engine.load_qualification_history())
    require(ref['kind']==kind, 'Profil et référence incompatibles.')
    require(isinstance(req.get('disk'),dict), 'Cible absente.')
    return ref


def open_raw(engine, req, user):
    ref=request_check(engine,req,'raw-read'); raw=engine.load_raw_integrity(); expected=req['disk']
    require(hasattr(os,'O_DIRECT'), 'O_DIRECT indisponible.')
    disk=raw.check_target(engine,expected,user); match(engine,disk,ref); transition(ref,expected,engine.boot_id())
    fd=os.open(expected['path'],os.O_RDONLY|os.O_EXCL|os.O_DIRECT|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        require(raw.geometry(fd,expected)==(ref['bytes'],ref['sector']), 'Géométrie modifiée.')
        match(engine,raw.check_target(engine,expected,user),ref)
        require(raw.geometry(fd,expected)==(ref['bytes'],ref['sector']), 'Géométrie modifiée.')
        return fd
    except BaseException:
        os.close(fd); raise


def raw_scan(fd, ref, pattern, check, emit):
    total,sector,chunk=ref['bytes'],ref['sector'],ref['chunk']; seed=bytes.fromhex(ref['seed'])
    r=dict(verified_bytes=0,ok_bytes=0,lost_bytes=0,mismatched_sectors=0,first_mismatch_offset=None)
    start=time.monotonic()
    require(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY,'Descripteur non ouvert en lecture seule.')
    try:
        with mmap.mmap(-1,chunk) as buf, memoryview(buf) as view:
            for offset in range(0,total,chunk):
                check(); n=min(chunk,total-offset)
                if os.preadv(fd,[view[:n]],offset)!=n: raise OSError('Lecture bloc incomplète à '+str(offset))
                want=pattern(seed,offset,n); bad=0
                if view[:n]!=want:
                    for p in range(0,n,sector):
                        if view[p:p+sector]!=want[p:p+sector]:
                            bad+=1
                            if r['first_mismatch_offset'] is None: r['first_mismatch_offset']=offset+p
                r['verified_bytes']+=n; r['lost_bytes']+=bad*sector; r['ok_bytes']+=n-bad*sector; r['mismatched_sectors']+=bad
                emit('read',offset+n,total,(offset+n)/2**20/max(.001,time.monotonic()-start),'Relecture brute RO du motif initial')
        check(); r.update(status='error' if r['lost_bytes'] else 'success', integrity=not bool(r['lost_bytes']),verdict='corruption_detected' if r['lost_bytes'] else 'no_anomaly')
    except InterruptedError as exc:
        r.update(status='interrupted',integrity=None,verdict='inconclusive',error=str(exc))
    except Exception as exc:
        r.update(status='error',integrity=None,verdict='inconclusive',error=str(exc))
    r['read_seconds']=time.monotonic()-start
    return r


def f3_manifest(items, ref):
    require(len(items)==ref['count'] and sum(st.st_size for _,_,st in items)==ref['bytes'] and items[-1][2].st_size==ref['last_bytes'], 'Inventaire F3 différent du manifeste initial.')
    return items


def f3_scan(dfd, ref, f3, benchmark, check, emit, lock_fd, *, archive_factory=None):
    r=dict(verified_bytes=0,ok_bytes=None,lost_bytes=None,cleanup='retained')
    tfd=None; start=time.monotonic()
    try:
        check(); require(os.listdir(dfd)==[ref['directory']], 'Volume F3 : fichiers étrangers ou dossier absent.')
        tfd=os.open(ref['directory'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dfd)
        def guard():
            check(); st=os.stat(ref['directory'],dir_fd=dfd,follow_symlinks=False)
            require(stat.S_ISDIR(st.st_mode) and f3.same_inode(st,os.fstat(tfd)) and benchmark.fd_mount(tfd)==benchmark.fd_mount(dfd) and os.listdir(dfd)==[ref['directory']], 'Dossier F3 ou montage modifié.')
        guard(); items=f3_manifest(f3.inventory(tfd),ref); before=f3.signature(items)
        rc,output=f3.run_recorded(r,archive_factory,f3.F3_READ,tfd,ref['count'],guard,emit,'read',ref['bytes'],lock_fd)
        r.update(f3read_exit=rc,f3read_output_tail=output)
        guard(); require(f3.signature(f3_manifest(f3.inventory(tfd),ref))==before,'Inventaire modifié pendant F3read.')
        counts=f3.parse_summary(output,ref['bytes']); r.update(counts,verified_bytes=counts['ok_bytes']+counts['lost_bytes'])
        if counts['lost_bytes']:
            r.update(status='error',integrity=False,verdict='corruption_detected')
        else:
            require(rc==0,'F3read a échoué malgré ses compteurs.')
            r.update(status='success',integrity=True,verdict='no_anomaly')
        emit('read',ref['bytes'],ref['bytes'],None,'Passe F3read terminée ; fichiers conservés.')
    except InterruptedError as exc:
        r.update(status='interrupted',integrity=None,verdict='inconclusive',error=str(exc))
    except Exception as exc:
        r.update(status='error',integrity=None,verdict='inconclusive',error=str(exc))
    finally:
        if tfd is not None: os.close(tfd)
        r['read_seconds']=time.monotonic()-start
    return r


def f3_target(engine,req,user):
    ref=request_check(engine,req,'f3-read'); expected=req['disk']; path=req.get('path')
    require(isinstance(path,str) and os.path.isabs(path) and str(Path(path).resolve(strict=True))==path and engine.user_mount(path,user),'Montage de session RO requis.')
    disk,node,mount=engine.selected_disk(path,user)
    require(engine.identity(disk)==expected and mount==path,'Cible modifiée.')
    match(engine,disk,ref); transition(ref,expected,engine.boot_id()); engine.no_active_swap(disk); engine.usb_single_storage(disk)
    nodes=list(engine.walk(disk))
    require(len(nodes)<=2 and [(n['maj:min'],p) for n in nodes for p in engine.mounts(n)]==[(node['maj:min'],path)],'Un seul volume monté autorisé.')
    require(node.get('uuid')==ref['uuid'] and node.get('partuuid')==ref['partuuid'] and node.get('fstype')==ref['filesystem'] and node.get('size')==ref['volume_bytes'],'Identité du volume F3 différente.')
    return disk,node,path


def worker(engine,req,lock_fd,*,raw_fd=None):
    b=engine.load_benchmark(); b.require_user(); kind='raw-read' if raw_fd is not None else 'f3-read'; ref=request_check(engine,req,kind)
    expected=req['disk']; user=engine.pwd.getpwuid(os.getuid()).pw_name; raw=engine.load_raw_integrity()
    fd=None; stop=False; power=engine.BatteryMonitor(on_event=lambda e: b.emit_json(dict(event='power',power=e))); battery=None; last=0.; record=None
    def on_signal(*_):
        nonlocal stop
        stop=True
    signal.signal(signal.SIGTERM,on_signal); signal.signal(signal.SIGINT,on_signal)
    def check():
        nonlocal battery,last,stop
        battery=power.poll()
        if battery is not None: raise InterruptedError('Batterie critique : relecture arrêtée.')
        if not stop and not os.isatty(0) and select.select([0],[],[],0)[0]:
            os.read(0,128); stop=True
        if stop: raise InterruptedError('Annulation demandée.')
        if raw_fd is not None:
            require(raw.geometry(raw_fd,expected)==(ref['bytes'],ref['sector']),'Géométrie modifiée.')
        else:
            require(b.fd_mount(fd)==record and os.fstatvfs(fd).f_flag&os.ST_RDONLY,'Montage RO modifié.')
            require(b.same_inode(os.fstat(fd),os.stat(req['path'],follow_symlinks=False)),'Racine du montage remplacée.')
        now=time.monotonic()
        if now-last>=1:
            if raw_fd is not None: match(engine,raw.check_target(engine,expected,user),ref)
            else:
                fresh,n,p=f3_target(engine,req,user)
                numbers={x['maj:min'] for x in engine.walk(fresh)}
                records=b.mount_records(Path('/proc/self/mountinfo').read_text())
                require([x for x in records if x['major_minor'] in numbers]==[record],'Montage concurrent détecté.')
            last=now
    last_emit=-1.0
    def emit(phase,n,total,speed,message):
        nonlocal last_emit
        now=time.monotonic()
        if n!=total and now-last_emit<.5: return
        last_emit=now
        b.emit_json(dict(event='progress',phase=phase,bytes=n,total=total,mib_s=speed,message=message))
    try:
        if raw_fd is not None:
            require(fcntl.fcntl(raw_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and fcntl.fcntl(raw_fd,fcntl.F_GETFL)&os.O_DIRECT,'Descripteur bloc RO O_DIRECT obligatoire.')
            disk=match(engine,raw.check_target(engine,expected,user),ref)
            require(raw.geometry(raw_fd,expected)==(ref['bytes'],ref['sector']),'Géométrie modifiée.')
        else:
            disk,node,path=f3_target(engine,req,user)
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC); record=b.fd_mount(fd)
            st=os.fstat(fd)
            require(record['path']==path and record['root']=='/' and record['major_minor']==node['maj:min'] and f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'==node['maj:min'] and record['filesystem']==ref['filesystem'] and 'ro' in record['options'].split(',') and 'ro' in record['super_options'].split(',') and os.fstatvfs(fd).f_flag&os.ST_RDONLY,'Montage bloc réellement RO requis (superbloc et montage).')
        proof=transition(ref,expected,engine.boot_id())
        support=engine.support_metadata(disk)
        check()
        if raw_fd is not None:
            r=raw_scan(raw_fd,ref,raw.pattern,check,emit)
        else:
            archives=engine.load_tool_output().user_factory(engine,req.get('operation_id'),fd)
            r=f3_scan(fd,ref,b.load_f3(),b,check,emit,lock_fd,archive_factory=archives)
        r.update(profile=kind,schema=2,bytes=ref['bytes'],reference=ref,origin_report=ref['origin'],written_bytes=0,read_only=True,boot_id=engine.boot_id(),reconnection=proof,disk=expected,support=support,environment=dict(kernel=os.uname().release,machine=engine.history_machine()),mahal_version=engine.VERSION,timestamp=dt.datetime.now(dt.timezone.utc).isoformat())
        if kind=='f3-read': r['volume']=dict(filesystem=ref['filesystem'],uuid=ref['uuid'],partuuid=ref['partuuid'],capacity_bytes=ref['volume_bytes'])
        r.update(power.audit())
        if battery: r['battery_stop']=battery
        b.emit_json(dict(event='result',report=r)); return 0 if r['status']=='success' else 1
    finally:
        if fd is not None: os.close(fd)


def summary(r):
    return ('Relecture après reconnexion — '+str(r.get('profile'))+'\nTest initial : '+str(r.get('origin_report'))+'\n'+str(r.get('reconnection'))+'\nÉtat : '+str(r.get('status'))+' — '+str(r.get('verdict'))+'\nOctets attendus : '+str(r.get('bytes'))+'\nOctets contrôlés : '+str(r.get('verified_bytes'))+'\nOctets divergents : '+str(r.get('lost_bytes'))+'\nDurée de lecture : '+str(r.get('read_seconds'))+' s\n'+str(r.get('error') or '')+'\nAucune nouvelle écriture de données de test ; aucun verdict global ni levée d’alerte historique.')


def references(root,h):
    result=[]; errors=[]; total=0
    for count,p in enumerate(sorted((Path(root)/'Rapports').glob('*.json'))):
        if count>=h.MAX_REPORTS or total>=h.MAX_TOTAL_BYTES: errors.append('Limite d’archives atteinte.'); break
        try:
            record,size=h.read_archive(p); total+=size
            if not isinstance(record,dict) or record.get('kind') not in ('integrite-bloc','integrite-f3'): continue
            ref=reference(record,h); result.append((ref,p.name))
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError) as exc:
            errors.append(p.name+': '+str(exc))
    return result,errors


def targets(engine,ref,user):
    out=[]
    for disk in engine.disks():
        try:
            expected=engine.identity(disk); match(engine,disk,ref); transition(ref,expected,engine.boot_id())
            req=dict(reference=ref,disk=expected,boot_id=engine.boot_id(),confirmation='RELIRE')
            if ref['kind']=='raw-read':
                engine.load_raw_integrity().check_target(engine,expected,user); out.append(req)
            else:
                for node in engine.walk(disk):
                    for path in engine.mounts(node):
                        req=dict(req,path=path)
                        try: f3_target(engine,req,user)
                        except (OSError,RuntimeError,ValueError,KeyError): continue
                        # UI preview only: the worker validates actual RO mount.
                        if os.statvfs(path).f_flag&os.ST_RDONLY: out.append(req)
        except (OSError,RuntimeError,ValueError,KeyError,TypeError): continue
    return out


def parse_f3_counters(output,total):
    require(isinstance(output,str) and len(output)<=128*1024,'Sortie F3 absente ou trop longue.')
    values={}
    for key in ('Data OK','Data LOST','Corrupted','Slightly changed','Overwritten'):
        m=re.findall(r'^\s*'+re.escape(key)+r':[^\r\n]*?\(([0-9]{1,20})\s+sectors?\)\s*$',output,re.M)
        require(len(m)==1,'Compteur F3 absent ou ambigu : '+key)
        values[key]=int(m[0])*512
    require(values['Data LOST']==sum(values[k] for k in ('Corrupted','Slightly changed','Overwritten')) and values['Data OK']+values['Data LOST']==total,'Compteurs F3 incohérents.')
    return dict(ok_bytes=values['Data OK'],lost_bytes=values['Data LOST'],corrupted_bytes=values['Corrupted'],changed_bytes=values['Slightly changed'],overwritten_bytes=values['Overwritten'])


def history_result(row, data, h):
    row['scope']='relecture des données initiales — aucune réécriture'; row['method']='O_DIRECT / SHAKE-256' if row['kind']=='relecture-brute' else 'F3read sur montage RO'
    row['expected_bytes']=h.integer(data.get('bytes')); row['tested_bytes']=h.integer(data.get('verified_bytes')); row['written_bytes']=h.integer(data.get('written_bytes')); row['lost_bytes']=h.integer(data.get('lost_bytes')); row['origin_job']=h.txt(data.get('origin_report')); row['read_seconds']=h.number(data.get('read_seconds'))
    row['reconnection']=h.txt(data.get('reconnection'))
    if row['status'] in h.ACTIVE: return
    try:
        ref=validate_ref(data['reference'],h)
        require(ref['kind']==('raw-read' if row['kind']=='relecture-brute' else 'f3-read') and data.get('profile')==ref['kind'] and ref['support']==row['identity'] and ref['origin']==row['origin_job'] and ref['bytes']==row['expected_bytes'] and data.get('read_only') is True and type(data.get('written_bytes')) is int and data['written_bytes']==0 and row['status']==data.get('status') and row['reconnection'], 'Référence ou périmètre RO non démontré.')
        n=uint(row['tested_bytes']); lost=uint(row['lost_bytes']); ok=uint(data.get('ok_bytes')); total=ref['bytes']; require(n==lost+ok<=total,'Compteurs de relecture contradictoires.')
        sector=ref.get('sector',512); require(n%sector==0 and lost%sector==0,'Compteurs de secteurs incohérents.')
        if ref['kind']=='raw-read':
            require(data.get('mismatched_sectors')==lost//sector,'Nombre de secteurs divergents incohérent.')
        else:
            require(n==total and all(type(data.get(k)) is int and data[k]>=0 for k in ('corrupted_bytes','changed_bytes','overwritten_bytes')) and sum(data[k] for k in ('corrupted_bytes','changed_bytes','overwritten_bytes'))==lost and data.get('cleanup')=='retained','Compteurs F3 incohérents.')
            values=parse_f3_counters(data.get('f3read_output_tail'),total)
            require(all(data.get(k)==v for k,v in values.items()),'Sortie F3 et compteurs archivés contradictoires.')
        if lost:
            h.observation(row,'qualification','negative','Pertes mesurées pendant la relecture RO après reconnexion ; aucun diagnostic de composant.'+(' Contrôle incomplet.' if n<total else ''))
        elif n==total and data.get('integrity') is True and data.get('verdict')=='no_anomaly' and row['status']=='success' and (ref['kind']=='raw-read' or data.get('f3read_exit')==0):
            h.observation(row,'qualification','positive','Relecture conforme sur le périmètre initial, sans réécriture ; reconnexion déclarée, aucune réhabilitation automatique.')
        else:
            h.observation(row,'qualification','warning','Relecture interrompue, incomplète ou non concluante.')
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as exc:
        h.observation(row,'qualification','warning','Relecture non concluante : '+str(exc))


def show_dialog(parent,engine,reports,user):
    import threading
    from gi.repository import Gtk,GLib
    reports.require_user(); h=engine.load_qualification_history(); root=reports.documents_root()
    d=Gtk.Dialog(title='Mahal — Relire après reconnexion',transient_for=parent,modal=True)
    d.set_default_size(850,450); d.add_button('Fermer',Gtk.ResponseType.CLOSE)
    refresh=d.add_button('Actualiser les clés',1); accept=d.add_button('Relire en RO',Gtk.ResponseType.OK)
    d.set_default_response(Gtk.ResponseType.CLOSE); accept.set_sensitive(False); refresh.set_sensitive(False)
    area=d.get_content_area(); area.set_spacing(8); area.set_border_width(12)
    note=Gtk.Label(label='Après le test initial, éjectez proprement la clé, débranchez-la physiquement puis rebranchez-la. Pour le brut, laissez tous les volumes démontés. Pour F3, montez le volume en lecture seule (FAT32/exFAT). Les données de test doivent être intactes. Aucune réécriture, aucun nettoyage.',xalign=0); note.set_line_wrap(True); area.pack_start(note,False,False,4)
    combo=Gtk.ComboBoxText(); area.pack_start(combo,False,False,4)
    choices=Gtk.ComboBoxText(); area.pack_start(choices,False,False,4)
    info=Gtk.Label(label='Lecture des rapports initiaux…',xalign=0,wrap=True,selectable=True); area.pack_start(info,True,True,4)
    data=dict(refs=[],targets=[],alive=True)
    def populate(*_):
        choices.remove_all(); data['targets']=[]; accept.set_sensitive(False)
        idx=combo.get_active()
        if not 0<=idx<len(data['refs']): return
        ref,name=data['refs'][idx]
        data['targets']=targets(engine,ref,user)
        for r in data['targets']:
            disk=r['disk']; choices.append_text(str(disk['path'])+' | '+str(disk.get('model'))+' | '+str(disk.get('serial'))+' | '+str(r.get('path') or 'disque démonté'))
        if len(data['targets'])==1: choices.set_active(0)
        info.set_text('Rapport initial : '+name+'\n'+str(ref['bytes'])+' octets à relire. '+('Sélectionnez le support concordant.' if data['targets'] else 'Aucune nouvelle instance compatible détectée. Vérifiez le retrait physique et le montage.'))
    def done(refs,errors):
        if not data['alive']: return False
        data['refs']=refs
        for ref,name in refs:
            combo.append_text(('Brut' if ref['kind']=='raw-read' else 'F3')+' | '+h.support_label(ref['support'])+' | '+name[:100])
        refresh.set_sensitive(bool(refs))
        if refs: combo.set_active(0)
        else: info.set_text('Aucun rapport initial exploitable. Les anciens fichiers F3 supprimés ne peuvent pas être relus.')
        if errors: info.set_text(info.get_text()+'\n'+str(len(errors))+' archive(s) non exploitables ou incomplètes ; '+errors[0][:300])
        return False
    def load():
        try: a,b=references(root,h)
        except Exception as exc: a,b=[],[str(exc)]
        GLib.idle_add(done,a,b)
    combo.connect('changed',populate); choices.connect('changed',lambda *_:accept.set_sensitive(0<=choices.get_active()<len(data['targets'])))
    d.show_all(); threading.Thread(target=load,daemon=True).start()
    req=None
    try:
        while True:
            response=d.run()
            if response==1: populate(); continue
            if response==Gtk.ResponseType.OK and 0<=choices.get_active()<len(data['targets']):
                candidate=data['targets'][choices.get_active()]
                confirm=Gtk.MessageDialog(transient_for=d,modal=True,message_type=Gtk.MessageType.WARNING,buttons=Gtk.ButtonsType.OK_CANCEL,text='Confirmer la relecture sans réécriture ?')
                confirm.format_secondary_text('Je confirme avoir effectué le retrait sécurisé puis débranché et rebranché physiquement le support sélectionné. Les données de test initiales sont encore présentes. '+str(candidate['disk']['path'])+' ; '+str(candidate['reference']['bytes'])+' octets. Mahal ne qualifie pas la fiabilité future du support.')
                confirm.set_default_response(Gtk.ResponseType.CANCEL); confirmed=confirm.run()==Gtk.ResponseType.OK; confirm.destroy()
                if confirmed: req=candidate; break
                continue
            break
    finally: data['alive']=False; d.destroy()
    if req is None: return
    # Keep existing historical warnings visible even in a read-only operation.
    if not h.show_selection_warning(parent,reports,req['reference']['support'],'verify',engine.user_dir(os.getuid())): return
    if not engine.confirm_power(parent): return
    kind=req['reference']['kind']; op=reports.Operation('relecture-brute' if kind=='raw-read' else 'relecture-f3',req['reference']['support']['model'])
    if kind=='f3-read': req['operation_id']=op.ident
    detail=dict(profile=kind,reference=req['reference'],origin_report=req['reference']['origin'],disk=req['disk'],support=req['reference']['support'],bytes=req['reference']['bytes'],written_bytes=0,read_only=True,environment=dict(kernel=os.uname().release,machine=engine.history_machine()),mahal_version=engine.VERSION)
    op.event('Relecture RO demandée après reconnexion déclarée.',detail=detail)
    p=Gtk.Dialog(title='Mahal — Relecture en cours',transient_for=parent,modal=True); p.set_default_size(780,450)
    cancel=p.add_button('Arrêter',1); close=p.add_button('Fermer',Gtk.ResponseType.CLOSE); close.set_sensitive(False)
    bar=Gtk.ProgressBar(show_text=True); p.get_content_area().pack_start(bar,False,False,8)
    power_info=Gtk.Label(label='',xalign=0,wrap=True,selectable=True); p.get_content_area().pack_start(power_info,False,False,4)
    scroll=Gtk.ScrolledWindow(); view=Gtk.TextView(editable=False,cursor_visible=False,wrap_mode=Gtk.WrapMode.WORD_CHAR); scroll.add(view); p.get_content_area().pack_start(scroll,True,True,4)
    state=dict(proc=None,stop=False,busy=True); lock=threading.Lock()
    def stop():
        with lock:
            state['stop']=True; proc=state['proc']
            if proc and proc.stdin:
                with contextlib.suppress(OSError,ValueError): proc.stdin.write(b'cancel\n'); proc.stdin.flush(); proc.stdin.close()
        cancel.set_sensitive(False)
    def progress(event):
        if not state['busy']: return False
        if event.get('bytes',0)==0 and kind=='f3-read': bar.pulse(); bar.set_text('F3read en cours — progression globale inconnue')
        else:
            fraction=min(1.,event.get('bytes',0)/max(1,event.get('total',1))); bar.set_fraction(fraction); bar.set_text(f'{fraction*100:.0f} %')
        view.get_buffer().set_text(str(event.get('message'))); return False
    def finished(message):
        state['busy']=False; cancel.set_sensitive(False); close.set_sensitive(True); view.get_buffer().set_text(message); return False
    def thread():
        result=None; tail=[]; failure=None; last=0.; journal_error=None
        try:
            argv=['/usr/bin/pkexec','/usr/bin/python3','-I','-B',str(Path(engine.__file__).resolve()),'--benchmark',json.dumps(req,ensure_ascii=False),kind]
            with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as proc:
                with lock:
                    state['proc']=proc
                    if state['stop']:
                        with contextlib.suppress(OSError,ValueError): proc.stdin.write(b'cancel\n'); proc.stdin.flush(); proc.stdin.close()
                for line in proc.stdout:
                    try:
                        e=json.loads(line)
                        if e.get('event')=='progress':
                            GLib.idle_add(progress,e)
                            now=time.monotonic()
                            if now-last>=3:
                                try: op.event(str(e.get('message')),detail=dict(detail,progress=e))
                                except Exception as exc: journal_error=str(exc)
                                last=now
                        elif e.get('event')=='power':
                            notice=e['power']; GLib.idle_add(power_info.set_text,str(notice['message']))
                            detail['power_events']=(detail.get('power_events',[])+[notice])[-64:]
                            detail['power_last']=notice['reading']; detail['power_event_count']=detail.get('power_event_count',0)+1
                            try: op.event(notice['message'],detail=detail)
                            except Exception as exc: journal_error=str(exc)
                        elif e.get('event')=='result': result=e['report']
                    except (ValueError,TypeError,AttributeError,KeyError): tail=(tail+[line.decode('utf-8','replace')[:1000]])[-10:]
                rc=proc.wait()
            if result is None:
                failure=''.join(tail) or 'Service arrêté avant résultat (code '+str(rc)+').'
            elif (rc==0)!=(result.get('status')=='success'):
                result.update(status='error',integrity=None,verdict='inconclusive',error='Code de retour et état du worker contradictoires.')
        except Exception as exc: failure=str(exc)
        try:
            if failure is not None:
                op.event(failure,'interrupted' if state['stop'] else 'error',detail); message=failure
            else:
                message=summary(result); path=op.event(message,result['status'],result); message+='\nRapport : '+str(path)
            if journal_error: message+='\nJournal partiel : '+journal_error
        except Exception as exc: message=(summary(result) if result else failure or '')+'\nArchivage impossible : '+str(exc)
        finally:
            with lock: state['proc']=None
            GLib.idle_add(finished,message)
    p.connect('delete-event',lambda *_:state['busy']); p.show_all(); threading.Thread(target=thread,daemon=True).start()
    try:
        while True:
            response=p.run()
            if response==1 and state['busy']: stop(); continue
            if not state['busy']: break
    finally: p.destroy()


def self_test(h, raw, f3, benchmark):
    import hashlib
    import tempfile
    import unittest
    from unittest.mock import Mock, patch

    class Tests(unittest.TestCase):
        def setUp(self):
            t=tempfile.TemporaryDirectory(prefix='mahal-reread-test-'); self.addCleanup(t.cleanup); self.root=Path(t.name)
            self.boot='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; self.new_boot='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
            self.support=dict(model='Test USB',capacity_bytes=CHUNK+512,serial='SERIAL-A',usb_serial='USB-A',vid='1234',pid='abcd')
            self.r=dict(schema=1,origin='a'*32,kind='raw-read',support=self.support,initial_diskseq='100',initial_boot=self.boot,bytes=CHUNK+512,sector=512,chunk=CHUNK,seed='12'*32)
            self.f=dict(schema=1,origin='b'*32,kind='f3-read',support=dict(self.support,capacity_bytes=GIB*2),initial_diskseq='100',initial_boot=self.boot,bytes=512,volume_bytes=GIB*2,filesystem='vfat',uuid='ABCD-1234',partuuid=None,count=1,last_bytes=512,directory='.mahal-f3-'+'a'*32)
            self.disk=dict(path='/dev/sdz',size=self.r['bytes'],diskseq='101',major_minor='65:144',serial='SERIAL-A',model='Test USB')
            self.emit=lambda *args:None
        def raw_record(self,**change):
            data=dict(profile='raw-full',status='success',disk=dict(self.disk,diskseq='100'),support=self.support,bytes=self.r['bytes'],written_bytes=self.r['bytes'],sync_ok=True,pattern_version='shake256-offset-v1',pattern_seed=self.r['seed'],pattern_chunk_bytes=CHUNK,sector_bytes=512,boot_id=self.boot)
            data.update(change)
            return dict(id=self.r['origin'],kind='integrite-bloc',status='success',detail=data)
        def f3_record(self,**change):
            f=self.f; data=dict(profile='f3-free-space',status='success',disk=dict(self.disk,size=f['support']['capacity_bytes'],diskseq='100'),support=f['support'],bytes=512,written_bytes=512,files=1,f3write_exit=0,cleanup='retained',temporary_file=f['directory'],free_before_bytes=512,coverage_tolerance_bytes=512,free_after_write_bytes=0,boot_id=self.boot,volume=dict(uuid=f['uuid'],partuuid=f['partuuid'],filesystem=f['filesystem'],capacity_bytes=f['volume_bytes']),reconnect_manifest=dict(directory=f['directory'],count=1,last_bytes=512,sync_confirmed=True)); data.update(change)
            return dict(id=f['origin'],kind='integrite-f3',status='success',detail=data)
        def image(self):
            p=self.root/'disk.img'; p.write_bytes(raw.pattern(bytes.fromhex(self.r['seed']),0,CHUNK)+raw.pattern(bytes.fromhex(self.r['seed']),CHUNK,512)); return p
        def scan(self,p,check=lambda:None):
            with p.open('rb') as file: return raw_scan(file.fileno(),self.r,raw.pattern,check,self.emit)
        def f3dir(self):
            p=self.root/self.f['directory']; p.mkdir(); (p/'1.h2w').write_bytes(b'x'*512); fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY); self.addCleanup(os.close,fd); return p,fd
        def output(self,lost=0):
            return '\n'.join(f'{key}: displayed ({value} sectors)' for key,value in zip(('Data OK','Data LOST','Corrupted','Slightly changed','Overwritten'),(1-lost,lost,lost,0,0)))+'\n'
        def fscan(self,fd,lost=0,rc=0,check=lambda:None):
            with patch.object(f3,'run_tool',return_value=(rc,self.output(lost))) as tool, patch.object(benchmark,'fd_mount',return_value={'id':'1'}):
                result=f3_scan(fd,self.f,f3,benchmark,check,self.emit,123)
            return result,tool
        def engine(self):
            e=Mock(); e.load_qualification_history.return_value=h; e.boot_id.return_value=self.boot; e.support_metadata.return_value=self.support; e.load_raw_integrity.return_value=Mock(); e.load_raw_integrity.return_value.check_target.return_value={'kname':'sdz'}; e.load_raw_integrity.return_value.geometry.return_value=(self.r['bytes'],512); return e
        def request(self):
            return dict(reference=self.r,disk=self.disk,boot_id=self.boot,confirmation='RELIRE')
        def archived_result(self,ref,**change):
            data=dict(profile=ref['kind'],status='success',reference=ref,origin_report=ref['origin'],support=ref['support'],disk=dict(self.disk,size=ref['support']['capacity_bytes']),bytes=ref['bytes'],verified_bytes=ref['bytes'],ok_bytes=ref['bytes'],lost_bytes=0,written_bytes=0,read_only=True,reconnection='nouvelle instance ; déclarée',integrity=True,verdict='no_anomaly',mismatched_sectors=0,read_seconds=1.)
            if ref['kind']=='f3-read': data.update(cleanup='retained',f3read_exit=0,f3read_output_tail=self.output(),corrupted_bytes=0,changed_bytes=0,overwritten_bytes=0)
            data.update(change)
            return dict(id='c'*32,kind='relecture-brute' if ref['kind']=='raw-read' else 'relecture-f3',status=data['status'],detail=data,started=100)
        def test_raw_reference_complete(self): self.assertEqual(reference(self.raw_record(),h),self.r)
        def test_legacy_raw_reference(self): self.assertIsNone(reference(self.raw_record(boot_id=None),h)['initial_boot'])
        def test_raw_incomplete_write(self):
            with self.assertRaises(ValueError): reference(self.raw_record(written_bytes=512),h)
        def test_raw_sync_failure(self):
            with self.assertRaises(ValueError): reference(self.raw_record(sync_ok=False),h)
        def test_bad_pattern(self):
            for change in (dict(pattern_seed='ff'),dict(pattern_chunk_bytes=512),dict(sector_bytes=1024),dict(pattern_version='unknown')):
                with self.assertRaises(ValueError): reference(self.raw_record(**change),h)
        def test_probe_not_a_reference(self):
            with self.assertRaises(ValueError): reference(dict(self.raw_record(),kind='capacite-f3probe'),h)
        def test_f3_reference_complete(self): self.assertEqual(reference(self.f3_record(),h),self.f)
        def test_f3_deleted_not_reusable(self):
            with self.assertRaises(ValueError): reference(self.f3_record(cleanup='deleted'),h)
        def test_f3_no_sync_or_coverage(self):
            for change in (dict(reconnect_manifest={}),dict(free_before_bytes=1024**3),dict(f3write_exit=1),dict(sync_confirmed=False)):
                with self.assertRaises(ValueError): reference(self.f3_record(**change),h)
        def test_reference_path_and_counts(self):
            for change in (dict(directory='../x'),dict(count=0),dict(last_bytes=513),dict(volume_bytes=1),dict(filesystem='ext4')):
                with self.assertRaises(ValueError): validate_ref(dict(self.f,**change),h)
        def test_identity_insufficient(self):
            with self.assertRaises(ValueError): validate_ref(dict(self.r,support=dict(self.support,serial=None,usb_serial=None)),h)
        def test_same_instance_refused(self):
            with self.assertRaises(ValueError): transition(self.r,dict(self.disk,diskseq='100'),self.boot)
        def test_new_instance(self): self.assertIn('nouvelle instance',transition(self.r,self.disk,self.boot))
        def test_reboot_declarative(self): self.assertIn('non probante',transition(self.r,dict(self.disk,diskseq='100'),self.new_boot))
        def test_raw_complete_read_no_write(self):
            p=self.image(); before=hashlib.sha256(p.read_bytes()).digest(); r=self.scan(p); self.assertEqual(r['status'],'success'); self.assertEqual(r['verified_bytes'],self.r['bytes']); self.assertEqual(hashlib.sha256(p.read_bytes()).digest(),before)
        def test_raw_sector_mismatch(self):
            p=self.image()
            with p.open('r+b') as f: f.seek(CHUNK); f.write(b'\0'*512)
            r=self.scan(p); self.assertEqual(r['status'],'error'); self.assertEqual(r['lost_bytes'],512); self.assertEqual(r['first_mismatch_offset'],CHUNK)
        def test_raw_short_read(self):
            p=self.image(); os.truncate(p,CHUNK); r=self.scan(p); self.assertIsNone(r['integrity']); self.assertEqual(r['verified_bytes'],CHUNK)
        def test_raw_interrupt(self):
            p=self.image(); r=self.scan(p,lambda:(_ for _ in ()).throw(InterruptedError('stop'))); self.assertEqual(r['status'],'interrupted'); self.assertEqual(r['verified_bytes'],0)
        def test_raw_rw_descriptor_refused(self):
            p=self.image()
            with p.open('r+b') as file, self.assertRaises(ValueError): raw_scan(file.fileno(),self.r,raw.pattern,lambda:None,self.emit)
        def test_open_raw_never_rw(self):
            e=self.engine(); p=self.image(); real=os.open(p,os.O_RDONLY)
            try:
                with patch.object(os,'open',return_value=real) as opened:
                    self.assertEqual(open_raw(e,self.request(),'user'),real)
                flags=opened.call_args.args[1]; self.assertEqual(flags&os.O_ACCMODE,os.O_RDONLY); self.assertTrue(flags&os.O_EXCL); self.assertTrue(flags&os.O_DIRECT)
            finally: os.close(real)
        def test_open_wrong_identity_no_open(self):
            e=self.engine(); e.support_metadata.return_value=dict(self.support,serial='OTHER')
            with patch.object(os,'open') as opened, self.assertRaises(ValueError): open_raw(e,self.request(),'user')
            opened.assert_not_called()
        def test_open_wrong_confirmation_no_open(self):
            e=self.engine()
            with patch.object(os,'open') as opened, self.assertRaises(ValueError): open_raw(e,dict(self.request(),confirmation='EFFACER'),'user')
            opened.assert_not_called()
        def test_f3_only_read_and_retains_files(self):
            p,fd=self.f3dir(); r,tool=self.fscan(fd); self.assertEqual(r['status'],'success',r); self.assertEqual(tool.call_args.args[0],f3.F3_READ); self.assertEqual((p/'1.h2w').read_bytes(),b'x'*512); self.assertEqual(tool.call_args.args[-1],123)
        def test_f3_detects_loss_despite_zero_exit(self):
            p,fd=self.f3dir(); r,_=self.fscan(fd,lost=1); self.assertFalse(r['integrity']); self.assertEqual(r['lost_bytes'],512)
        def test_f3_nonzero_no_success(self):
            p,fd=self.f3dir(); r,_=self.fscan(fd,rc=1); self.assertIsNone(r['integrity']); self.assertEqual(r['status'],'error')
        def test_f3_foreign_entry_no_tool(self):
            p,fd=self.f3dir(); (self.root/'foreign.txt').touch(); r,tool=self.fscan(fd); self.assertEqual(r['status'],'error'); tool.assert_not_called()
        def test_f3_symlink_no_tool(self):
            p,fd=self.f3dir(); (p/'1.h2w').unlink(); (p/'1.h2w').symlink_to('/dev/null'); r,tool=self.fscan(fd); self.assertEqual(r['status'],'error'); tool.assert_not_called()
        def test_f3_manifest_size_no_tool(self):
            p,fd=self.f3dir(); (p/'1.h2w').write_bytes(b'x'*1024); r,tool=self.fscan(fd); self.assertEqual(r['status'],'error'); tool.assert_not_called()
        def test_f3_interrupted(self):
            p,fd=self.f3dir(); r,tool=self.fscan(fd,check=lambda:(_ for _ in ()).throw(InterruptedError('stop'))); self.assertEqual(r['status'],'interrupted'); tool.assert_not_called()
        def test_history_raw_positive(self):
            row=h.normalize(self.archived_result(self.r),'test.json'); self.assertEqual(row['observations'][0]['outcome'],'positive'); self.assertEqual(row['origin_job'],self.r['origin'])
        def test_history_raw_incomplete_negative(self):
            row=h.normalize(self.archived_result(self.r,status='interrupted',verified_bytes=512,ok_bytes=0,lost_bytes=512,mismatched_sectors=1,integrity=None,verdict='inconclusive'),'test.json'); self.assertEqual(row['observations'][0]['outcome'],'negative')
        def test_history_incomplete_no_positive(self):
            row=h.normalize(self.archived_result(self.r,verified_bytes=512,ok_bytes=512),'test.json'); self.assertEqual(row['observations'][0]['outcome'],'warning')
        def test_history_f3_reparse(self):
            row=h.normalize(self.archived_result(self.f),'test.json'); self.assertEqual(row['observations'][0]['outcome'],'positive')
            row=h.normalize(self.archived_result(self.f,f3read_output_tail=self.output(1)),'test.json'); self.assertEqual(row['observations'][0]['outcome'],'warning')
        def test_history_no_rehabilitation(self):
            positive=h.normalize(self.archived_result(self.r),'test.json'); negative=h.normalize(dict(self.archived_result(self.r,status='error',lost_bytes=512,ok_bytes=self.r['bytes']-512,mismatched_sectors=1,integrity=False,verdict='corruption_detected'),id='d'*32),'bad.json'); groups,unassigned=h.group_rows([positive,negative]); a=h.selection_assessment(dict(groups=groups,unassigned=unassigned,errors=[]),self.support,'create'); self.assertTrue(a['blocked'])
        def test_history_wrong_reference_no_success(self):
            row=h.normalize(self.archived_result(self.r,origin_report='b'*32),'test.json'); self.assertEqual(row['observations'][0]['outcome'],'warning')
        def test_archive_selection(self):
            folder=self.root/'Rapports'; folder.mkdir(); (folder/'raw.json').write_text(json.dumps(self.raw_record())); (folder/'f3-deleted.json').write_text(json.dumps(self.f3_record(cleanup='deleted'))); (folder/'link.json').symlink_to(folder/'raw.json'); refs,errors=references(self.root,h); self.assertEqual(len(refs),1); self.assertEqual(refs[0][0],self.r); self.assertEqual(len(errors),2)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


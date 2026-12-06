"""Mahal F3 cold verification and explicit targeted cleanup (GPL-3.0-only).
Only the existing privileged reservation supervisor performs a pinned RO
filesystem check and BLKFLSBUF. All F3 file I/O and cleanup are unprivileged.
"""
import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time

PROTOCOL = 'f3-cold-v1'
MAX_REPLY = 16384
FSCK_MAX = 2 * 1024 * 1024
FSCK_TIMEOUT = 1800
BLKFLSBUF = 0x1261


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def selected(engine, request, user, *, mounted=None):
    """Resolve only the original disk instance and exact selected volume."""
    expected = request['disk']; disk = engine.current_disk(expected, user)
    engine.no_active_swap(disk); engine.usb_single_storage(disk)
    nodes = list(engine.walk(disk))
    require(len(nodes) in (1, 2), 'Un disque USB à volume unique est requis.')
    node = nodes[-1]
    require(node.get('uuid') and node.get('fstype') in ('vfat', 'exfat') and not node.get('ro'),
            'Volume FAT/exFAT identifié et accessible requis.')
    require(node['maj:min'] == request['major_minor'] and node.get('uuid') == request['uuid'] and
            node.get('partuuid') == request['partuuid'], 'Identité du volume modifiée.')
    if 'selected_volume' in request:
        require(engine.volume_identity(node) == request['selected_volume'], 'Géométrie ou identité du volume modifiée.')
    h = engine.load_qualification_history(); support = h.identity_fields(engine.support_metadata(disk))
    require(h.identity_key(support) is not None, 'Identité matérielle complète obligatoire.')
    if 'support' in request:
        require(support == request['support'], 'Identité matérielle différente.')
    if mounted is False:
        engine.require_unmounted_target(disk)
    if mounted is True:
        path = request['path']
        require([(n['maj:min'], p) for n in nodes for p in engine.mounts(n)] == [(node['maj:min'], path)],
                'Un seul montage du volume est autorisé.')
        require(engine.user_mount(path, user) and str(Path(path).resolve(strict=True)) == path,
                'Racine de montage de session non vérifiable.')
        b = engine.load_benchmark()
        entries = [r for r in b.mount_records(Path('/proc/self/mountinfo').read_text())
                   if r['major_minor'] in {n['maj:min'] for n in nodes}]
        require(len(entries) == 1 and entries[0]['path'] == path and entries[0]['root'] == '/',
                'Montage concurrent, bind mount ou table de montages incohérente.')
    return disk, node, support


def fsck_tool(filesystem):
    name = {'vfat':'fsck.fat', 'exfat':'fsck.exfat'}.get(filesystem)
    tool = shutil.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin') if name else None
    require(tool is not None, 'Contrôle structurel sans réparation indisponible : installer dosfstools ou exfatprogs selon le volume.')
    return tool


def prepare(engine, request, user):
    require(isinstance(request, dict) and request.get('confirmation') == 'F3FROID' and
            request.get('boot_id') == engine.boot_id(), 'Confirmation F3 à froid ou démarrage invalide.')
    origin = request.get('operation_id')
    require(isinstance(origin, str) and re.fullmatch(r'[0-9a-f]{32}', origin), 'Identifiant de rapport invalide.')
    # Strictly reconstruct the request; user cannot supply commands or mount paths for root.
    q = {k: request[k] for k in ('disk','path','major_minor','uuid','partuuid','boot_id','operation_id','confirmation')}
    disk, node, support = selected(engine,q,user,mounted=True)
    require(engine.volume_mount(node,user) == q['path'], 'Volume RW non vérifiable.')
    require(re.fullmatch(r'/dev/sd[a-z]+[0-9]*',node['path']), 'Volume bloc USB sdX/sdXN requis pour la transition.')
    fsck_tool(node['fstype'])
    require(engine.load_benchmark().load_f3().tool_available(), 'Paquet f3 requis.')
    require(os.path.isfile('/usr/bin/udisksctl') and os.access('/usr/bin/udisksctl',os.X_OK), 'udisksctl indisponible.')
    q.update(selected_volume=engine.volume_identity(node),support=support)
    return q


def partition_geometry(engine, fd, request):
    v = request['selected_volume']; d = request['disk']; raw = engine.load_raw_integrity()
    st = os.fstat(fd)
    require(stat.S_ISBLK(st.st_mode) and f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}' == v['maj:min'],
            'Descripteur de partition non concordant.')
    require(raw.ioctl_number(fd,raw.BLKGETDISKSEQ,'=Q') == int(d['diskseq']) and
            raw.ioctl_number(fd,raw.BLKGETSIZE64,'=Q') == v['size'], 'Instance ou capacité du volume modifiée.')


def flush_partition(engine, request, user, lock_fd, check, *, capture=None):
    """Fixed root action. No user archive, filesystem path or shell command."""
    check(); _, node, _ = selected(engine, request,user,mounted=False)
    v = request['selected_volume']; tool = fsck_tool(node['fstype'])
    fd = os.open(v['path'], os.O_RDONLY|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        def boundary():
            check(); partition_geometry(engine,fd,request); selected(engine,request,user,mounted=False)
        boundary()
        if capture is not None:
            rc,tail,_=capture.collect_fsck([tool,'-n',f'/proc/self/fd/{fd}'],(fd,lock_fd),
                {'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'},check=boundary,
                limit=FSCK_MAX,timeout=FSCK_TIMEOUT)
            output=tail[-1500:]
        else:
            with tempfile.TemporaryFile() as log:
                proc=None; rc=None; completed=False; error=None
                try:
                    proc = subprocess.Popen([tool,'-n',f'/proc/self/fd/{fd}'], pass_fds=(fd,lock_fd),
                                            stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                                            env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
                    started=time.monotonic()
                    while proc.poll() is None:
                        boundary()
                        require(time.monotonic()-started < FSCK_TIMEOUT and os.fstat(log.fileno()).st_size <= FSCK_MAX,
                                'Contrôle structurel trop long ou sortie excessive.')
                        time.sleep(.25)
                    rc=proc.returncode; completed=True
                    boundary()
                    require(os.fstat(log.fileno()).st_size <= FSCK_MAX,'Sortie FSCK excessive.')
                    # The exact bytes are in the protected archive, not on the
                    # control socket. Bound even JSON-escaped non-ASCII excerpts.
                    log.seek(max(0,os.fstat(log.fileno()).st_size-1500)); output=log.read(1500).decode('utf-8','replace')
                except BaseException as exc:
                    error=str(exc) or type(exc).__name__
                    raise
                finally:
                    try:
                        if proc is not None and proc.poll() is None:
                            proc.terminate()
                            try: proc.wait(timeout=5)
                            except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                    finally:
                        if capture is not None:
                            capture.from_file(log,code=proc.returncode if proc is not None else None,
                                              complete=completed,error=error)
        reply=dict(ok=False,fsck_exit=rc,fsck_output_tail=output,flush_confirmed=False)
        if rc != 0:
            reply['error']='FSCK sans réparation non concluant ou anomalie détectée ; aucune lecture F3 autorisée.'
            return reply
        boundary(); fcntl.ioctl(fd,BLKFLSBUF); boundary()
        reply.update(ok=True,flush_confirmed=True)
        return reply
    finally:
        os.close(fd)


def supervise(engine, uid, gid, request, lock_fd):
    """The root process accepts exactly one fixed flush request from its child.
    The reservation remains held by both processes and any running fsck.
    """
    user=engine.pwd.getpwuid(uid).pw_name
    engine.local_block_path(engine.documents_for_uid(uid)); engine.local_block_path(engine.pwd.getpwuid(uid).pw_dir)
    q=prepare(engine,request,user)
    with contextlib.ExitStack() as stack:
        v=q['selected_volume']
        volume=dict(uuid=v.get('uuid'),partuuid=v.get('partuuid'),capacity_bytes=v['size'],filesystem=v['fstype'])
        session=stack.enter_context(engine.load_incidents().Session(engine,uid,gid,'f3-free-space',q['disk'],volume=volume,cold=True))
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        stack.enter_context(parent); stack.enter_context(child)
        argv=['/usr/bin/setpriv','--reuid='+str(uid),'--regid='+str(gid),'--init-groups','--no-new-privs',
              '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all','--reset-env','/usr/bin/python3','-I','-B',
              str(Path(engine.__file__).resolve()),'--f3-cold-worker',json.dumps(q),str(lock_fd),str(child.fileno())]
        engine.require_safe_power()
        argv,fds=session.args(argv,(lock_fd,child.fileno()))
        proc=subprocess.Popen(argv,pass_fds=fds)
        session.child_closed();child.close(); handled=False
        try:
            while proc.poll() is None:
                if not select.select([parent],[],[],.25)[0]: continue
                command=parent.recv(16)
                if not command: break
                if command!=b'F' or handled:
                    raise RuntimeError('Protocole de transition non autorisé.')
                handled=True
                def check():
                    engine.require_safe_power()
                    require(proc.poll() is None and not select.select([parent],[],[],0)[0],
                            'Worker arrêté ou transition annulée.')
                tool_name={'vfat':'fsck.fat','exfat':'fsck.exfat'}[q['selected_volume']['fstype']]
                capture=engine.load_tool_output().protected_factory(engine,uid,gid,q['operation_id'])(tool_name)
                reply=None
                try: reply=flush_partition(engine,q,user,lock_fd,check,capture=capture)
                except Exception as exc: reply=dict(ok=False,flush_confirmed=False,error=str(exc)[:1000])
                finally: archive=capture.finish(error=reply.get('error') if reply is not None else 'Transition interrompue.')
                reply['fsck_archive']=archive
                encoded=json.dumps(reply,ensure_ascii=False).encode('utf-8')
                require(len(encoded)<MAX_REPLY,'Réponse de contrôle excessive ; archive protégée conservée.')
                parent.sendall(encoded)
            return proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                # Closing the channel also stops the worker at its next safe check.
                parent.close()
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            session.finish(proc.returncode)


def stop_monitor(engine, channel=None):
    monitor=engine.BatteryMonitor(on_event=lambda e: engine.load_benchmark().emit_json(dict(event='power',power=e))); state=dict(stop=False,battery=None,monitor=monitor)
    def stop(*_): state['stop']=True
    signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop)
    def check(*, waiting=False):
        state['battery']=monitor.poll()
        if state['battery'] is not None: raise InterruptedError('Batterie critique : arrêt du test.')
        if not state['stop'] and not os.isatty(0) and select.select([0],[],[],0)[0]:
            os.read(0,128); state['stop']=True
        if state['stop']: raise InterruptedError('Annulation demandée.')
        if channel is not None and not waiting and select.select([channel],[],[],0)[0]:
            raise InterruptedError('Superviseur arrêté ou canal inattendu.')
    return check,state


def udisks(action, path, lock_fd, check):
    require(action in ('unmount','mount') and re.fullmatch(r'/dev/sd[a-z]+[0-9]*',path), 'Action de montage non autorisée.')
    argv=['/usr/bin/udisksctl',action,'--block-device',path,'--no-user-interaction']
    if action=='mount': argv += ['--options','ro,nosuid,nodev,noexec']
    check(); proc=subprocess.Popen(argv,pass_fds=(lock_fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    deadline=time.monotonic()+120
    try:
        while True:
            check(); require(time.monotonic()<deadline,'Transition UDisks trop longue ; vérifier le montage actuel.')
            try: output,_=proc.communicate(timeout=.25); break
            except subprocess.TimeoutExpired: continue
        check(); require(proc.returncode==0,'UDisks : '+output.decode('utf-8','replace')[-2000:])
    finally:
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()


def request_flush(channel, check):
    check(); channel.sendall(b'F')
    deadline=time.monotonic()+FSCK_TIMEOUT+120
    while True:
        check(waiting=True)
        require(time.monotonic()<deadline,'Délai de contrôle structurel dépassé.')
        if select.select([channel],[],[],.25)[0]:
            msg=channel.recv(MAX_REPLY)
            require(msg and len(msg)<MAX_REPLY,'Réponse de purge absente ou excessive.')
            r=json.loads(msg); require(isinstance(r,dict),'Réponse de purge invalide.')
            return r


def mount_guard(engine, q, user, fd, *, ro):
    b=engine.load_benchmark(); disk,node,_=selected(engine,q,user,mounted=True)
    st=os.fstat(fd); rec=b.fd_mount(fd)
    require(stat.S_ISDIR(st.st_mode) and rec['path']==q['path'] and rec['root']=='/' and
            rec['major_minor']==node['maj:min'] and f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'==node['maj:min'] and
            rec['filesystem']==node['fstype'] and b.same_inode(st,os.stat(q['path'],follow_symlinks=False)), 'Montage bloc non concordant.')
    mode='ro' if ro else 'rw'
    require(mode in rec['options'].split(',') and mode in rec['super_options'].split(',') and
            bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)==ro,'Montage réellement '+mode+' requis.')
    return rec


def worker(engine,q,lock_fd,channel):
    b=engine.load_benchmark(); b.require_user(); f3=b.load_f3(); recheck=engine.load_reconnect_check()
    user=engine.pwd.getpwuid(os.getuid()).pw_name; check,state=stop_monitor(engine,channel)
    started=time.monotonic(); report=dict(profile='f3-free-space',protocol=PROTOCOL,status='error',integrity=None,
        verdict='inconclusive',bytes=0,cleanup='not-created',disk=q['disk'],support=q['support'],boot_id=engine.boot_id(),
        mahal_version=engine.VERSION,environment=dict(kernel=os.uname().release,machine=engine.history_machine()),
        timestamp=dt.datetime.now(dt.timezone.utc).isoformat())
    trans=dict(unmounted=False,flush_confirmed=False,mounted_ro=False,fsck_exit=None)
    report['cold_transition']=trans
    dfd=None; last=-1.
    def emit(phase,n,total,speed,message):
        nonlocal last
        now=time.monotonic()
        if now-last>=.5 or n==total or phase=='sync':
            b.emit_json(dict(event='progress',phase=phase,bytes=n,total=total,mib_s=speed,message=message)); last=now
    try:
        check(); disk,node,_=selected(engine,q,user,mounted=True); f3.eligible(engine,disk,node,q['path'])
        report['support']=engine.support_metadata(disk)
        report['volume']=dict(path=q['path'],uuid=node['uuid'],partuuid=node.get('partuuid'),capacity_bytes=node['size'],filesystem=node['fstype'])
        dfd=os.open(q['path'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        initial=mount_guard(engine,q,user,dfd,ro=False); trans['initial_mount']=initial['id']
        guard=b.MountGuard(q['path'],dfd,node['maj:min'],q['disk'])
        def cancelled():
            try: check(); return False
            except InterruptedError: return True
        archives=engine.load_tool_output().user_factory(engine,q['operation_id'],dfd)
        result=f3.run(dfd,guard,cancelled,emit,fd_mount=b.fd_mount,lock_fd=lock_fd,retain=True,write_only=True,archive_factory=archives)
        report.update(result); report['protocol']=PROTOCOL; report['cold_transition']=trans
        os.close(dfd); dfd=None
        if result.get('write_ready') is not True: return finish(b,report,state,started)
        report.update(status='interrupted',integrity=None,verdict='inconclusive',error='Écriture synchronisée ; lecture RO non encore réalisée.')
        ref=recheck.reference(dict(kind='integrite-f3',id=q['operation_id'],status=report['status'],detail=report),engine.load_qualification_history())
        if state.get('monitor') is not None: report.update(state['monitor'].audit())
        b.emit_json(dict(event='checkpoint',report=report))
        transition_start=time.monotonic(); check(); selected(engine,q,user,mounted=True)
        emit('sync',report['bytes'],report['bytes'],None,'F3 : démontage normal du volume avant contrôle RO.')
        udisks('unmount',node['path'],lock_fd,check)
        selected(engine,q,user,mounted=False); trans['unmounted']=True
        emit('sync',report['bytes'],report['bytes'],None,'F3 : FSCK sans réparation et purge ciblée des buffers bloc.')
        reply=request_flush(channel,check); trans.update(reply)
        if isinstance(reply.get('fsck_archive'),dict):
            trans['fsck_archive']=engine.load_tool_output().export_protected(engine,reply['fsck_archive'],q['operation_id'])
        require(reply.get('ok') is True and reply.get('flush_confirmed') is True and reply.get('fsck_exit')==0,
                reply.get('error') or 'Purge ciblée non confirmée.')
        check(); selected(engine,q,user,mounted=False)
        udisks('mount',node['path'],lock_fd,check)
        disk,node,_=selected(engine,q,user); paths=engine.mounts(node)
        require(len(paths)==1,'Montage RO absent ou ambigu.')
        readq=dict(q,path=paths[0]); dfd=os.open(readq['path'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        final=mount_guard(engine,readq,user,dfd,ro=True)
        require(final['id']!=initial['id'],'Nouvel identifiant de montage non démontré.')
        trans.update(mounted_ro=True,final_mount=final['id'],seconds=time.monotonic()-transition_start)
        report['volume'].update(path=readq['path'],mount_options=final['options'],super_options=final['super_options'])
        last_guard=0.
        def read_check():
            nonlocal last_guard
            check()
            require(b.fd_mount(dfd)==final and os.fstatvfs(dfd).f_flag&os.ST_RDONLY,'Montage RO modifié.')
            if time.monotonic()-last_guard>=.5:
                require(mount_guard(engine,readq,user,dfd,ro=True)==final,'Montage modifié pendant F3read.'); last_guard=time.monotonic()
        read_check(); report['error']=None
        archives=engine.load_tool_output().user_factory(engine,q['operation_id'],dfd)
        result=recheck.f3_scan(dfd,ref,f3,b,read_check,emit,lock_fd,archive_factory=archives)
        original_outputs=dict(report.get('tool_outputs') or {})
        report.update(result)
        original_outputs.update(result.get('tool_outputs') or {})
        if original_outputs: report['tool_outputs']=original_outputs
        if report['verdict']=='no_anomaly': report['verdict']='no_anomaly_in_tested_space'
        report['method']='F3write + fsync + démontage + FSCK -n + BLKFLSBUF + remontage RO + F3read'
        report['limitations']=['Périmètre : espace libre initial, pas tous les secteurs du disque.','Pas de reconnexion physique ; cache interne non garanti invalidé.','Fichiers conservés ; aucune certification de fiabilité ni réhabilitation automatique.']
    except InterruptedError as exc:
        report.update(status='interrupted',integrity=None,verdict='inconclusive',error=str(exc))
    except Exception as exc:
        report.update(status='error',integrity=None,verdict='inconclusive',error=str(exc))
    finally:
        if dfd is not None: os.close(dfd)
    return finish(b,report,state,started)


def finish(b,report,state,started):
    if state.get('monitor') is not None: report.update(state['monitor'].audit())
    if state.get('battery'):
        report['battery_stop']=state['battery']
        if report.get('status')=='cancelled': report['status']='interrupted'
    report['elapsed_seconds']=time.monotonic()-started
    b.emit_json(dict(event='result',report=report))
    return 0 if report.get('status')=='success' else 1


def cleanup_request(engine,q,user):
    require(isinstance(q,dict) and q.get('confirmation')=='NETTOYER-F3' and q.get('boot_id')==engine.boot_id(),'Confirmation de nettoyage invalide.')
    r=engine.load_reconnect_check().validate_ref(q['reference'],engine.load_qualification_history())
    require(r['kind']=='f3-read','Référence F3 nécessaire.')
    disk,node,support=selected(engine,q,user,mounted=True)
    require(support==r['support'] and node['uuid']==r['uuid'] and node.get('partuuid')==r['partuuid'] and
            node['size']==r['volume_bytes'] and node['fstype']==r['filesystem'],'Identité du volume F3 différente.')
    require(engine.volume_mount(node,user)==q['path'],'Montage RW requis pour le nettoyage.')
    return r


def cleanup_files(dfd,ref,f3,b,check,report,emit=lambda *args:None):
    """No recursive deletion. Validate the entire manifest before removing a file."""
    name=ref['directory']; check(); require(os.listdir(dfd)==[name],'Dossier F3 absent ou fichiers étrangers : nettoyage refusé.')
    tfd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dfd)
    try:
        def guard():
            check(); st=os.stat(name,dir_fd=dfd,follow_symlinks=False)
            require(stat.S_ISDIR(st.st_mode) and f3.same_inode(st,os.fstat(tfd)) and b.fd_mount(tfd)==b.fd_mount(dfd) and os.listdir(dfd)==[name], 'Dossier F3 déplacé ou modifié.')
        guard(); items=f3.inventory(tfd)
        require(len(items)==ref['count'] and sum(st.st_size for _,_,st in items)==ref['bytes'] and items[-1][2].st_size==ref['last_bytes'],'Inventaire différent du manifeste.')
        # No pathname from the report except the validated dedicated directory.
        for _,filename,st in items:
            guard(); fd=f3.open_known(tfd,filename,st)
            try:
                require(f3.same_inode(os.stat(filename,dir_fd=tfd,follow_symlinks=False),os.fstat(fd)), 'Fichier remplacé.')
                os.unlink(filename,dir_fd=tfd); report['removed_files']+=1; report['removed_bytes']+=st.st_size
                emit('write',report['removed_bytes'],ref['bytes'],None,'Suppression du fichier F3 '+filename)
            finally: os.close(fd)
        guard(); require(not os.listdir(tfd),'Fichier étranger apparu ; dossier conservé.')
        os.fsync(tfd)
        # fsync may block: revalidate again before removing the directory.
        guard(); require(not os.listdir(tfd),'Fichier étranger apparu ; dossier conservé.')
        os.rmdir(name,dir_fd=dfd); os.fsync(dfd)
        report.update(cleanup='deleted',status='success')
    except BaseException:
        # Best effort only on the same verified mount; no extra deletion.
        with contextlib.suppress(Exception): os.fsync(tfd); os.fsync(dfd)
        raise
    finally: os.close(tfd)


def clean_worker(engine,q,lock_fd):
    b=engine.load_benchmark(); b.require_user(); user=engine.pwd.getpwuid(os.getuid()).pw_name
    check,state=stop_monitor(engine); started=time.monotonic(); ref=cleanup_request(engine,q,user)
    r=dict(profile='f3-clean',status='error',cleanup='retained',bytes=ref['bytes'],removed_files=0,removed_bytes=0,
           origin_report=ref['origin'],reference=ref,disk=q['disk'],support=ref['support'],mahal_version=engine.VERSION,
           environment=dict(kernel=os.uname().release,machine=engine.history_machine()),timestamp=dt.datetime.now(dt.timezone.utc).isoformat())
    fd=None
    try:
        check(); fd=os.open(q['path'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        record=mount_guard(engine,q,user,fd,ro=False)
        def guard():
            check(); require(mount_guard(engine,q,user,fd,ro=False)==record,'Montage modifié.')
        cleanup_files(fd,ref,b.load_f3(),b,guard,r,lambda phase,n,total,speed,message: b.emit_json(dict(event='progress',phase=phase,bytes=n,total=total,mib_s=speed,message=message)))
    except InterruptedError as exc: r.update(status='interrupted',error=str(exc),cleanup='partial' if r['removed_files'] else 'retained')
    except Exception as exc: r.update(status='error',error=str(exc),cleanup='partial' if r['removed_files'] else 'retained')
    finally:
        if fd is not None: os.close(fd)
    return finish(b,r,state,started)


def summary(r):
    return ('Nettoyage ciblé F3 — '+str(r.get('status'))+'\nRapport initial : '+str(r.get('origin_report'))+
            '\nFichiers supprimés : '+str(r.get('removed_files'))+' ; '+str(r.get('removed_bytes'))+' octets.\n'+str(r.get('error') or '')+
            '\nAucun formatage. Les incidents historiques ne sont pas supprimés. En cas de nettoyage partiel, inspecter les fichiers restants.')


def cleanup_dialog(parent,engine,reports,user):
    from gi.repository import Gtk
    h=engine.load_qualification_history(); refs,errors=engine.load_reconnect_check().references(reports.documents_root(),h)
    choices=[]
    for ref,name in refs:
        if ref['kind']!='f3-read': continue
        for disk in engine.disks():
            try:
                if h.identity_fields(engine.support_metadata(disk))!=ref['support']: continue
                for node in engine.walk(disk):
                    for path in engine.mounts(node):
                        q=dict(reference=ref,disk=engine.identity(disk),path=path,major_minor=node['maj:min'],uuid=node.get('uuid'),partuuid=node.get('partuuid'),confirmation='NETTOYER-F3',boot_id=engine.boot_id())
                        try: cleanup_request(engine,q,user)
                        except (OSError,ValueError,RuntimeError,KeyError,TypeError): continue
                        choices.append((q,name))
            except (OSError,ValueError,RuntimeError,KeyError,TypeError): continue
    if not choices: raise RuntimeError('Aucun volume F3 archivé concordant monté RW. Remonter manuellement le volume en écriture pour le nettoyer, sans le reformater.')
    d=Gtk.Dialog(title='Choisir les fichiers F3 à supprimer',transient_for=parent,modal=True)
    d.add_buttons('Annuler',Gtk.ResponseType.CANCEL,'Continuer',Gtk.ResponseType.OK); d.set_default_response(Gtk.ResponseType.CANCEL)
    d.set_default_size(850,200); box=d.get_content_area(); box.set_border_width(10)
    note=Gtk.Label(label='Suppression limitée aux fichiers de test du manifeste sélectionné. Ne pas utiliser pour des fichiers personnels. Un inventaire modifié sera refusé.',xalign=0,wrap=True); box.pack_start(note,False,False,6)
    combo=Gtk.ComboBoxText(); box.pack_start(combo,False,False,6)
    for q,name in choices: combo.append_text(q['path']+' | '+q['reference']['directory']+' | '+name[:100])
    combo.set_active(0); d.show_all()
    try: q=choices[combo.get_active()][0] if d.run()==Gtk.ResponseType.OK and combo.get_active()>=0 else None
    finally: d.destroy()
    if q is None: return
    if not h.show_selection_warning(parent,reports,q['reference']['support'],'benchmark',engine.user_dir(os.getuid())): return
    request=engine.load_benchmark().show_dialog(parent,q,str(Path(engine.__file__).resolve()),reports,cleanup=True,power_check=engine.confirm_power,history_context=dict(support=q['reference']['support'],environment=dict(kernel=os.uname().release,machine=engine.history_machine()),mahal_version=engine.VERSION))
    return q['disk'] if request else None


def cold_summary(group):
    """Independent evidence, not a certificate or a single green status."""
    rows=group.get('records',[])
    tests=[('Capacité rapide F3probe',lambda r:r['kind'] in ('capacite-f3probe','f3probe-externe'),'capacity'),
           ('Qualification F3 espace libre (classique)',lambda r:r['kind']=='integrite-f3' and r.get('protocol')!=PROTOCOL,'qualification'),
           ('Qualification F3 avec lecture à froid RO',lambda r:r['kind']=='integrite-f3' and r.get('protocol')==PROTOCOL,'qualification'),
           ('Qualification brute intégrale',lambda r:r['kind']=='integrite-bloc','qualification'),
           ('Relecture F3 après reconnexion',lambda r:r['kind']=='relecture-f3','qualification'),
           ('Relecture brute après reconnexion',lambda r:r['kind']=='relecture-brute','qualification')]
    out=[]
    for label,match,axis in tests:
        obs=[o['outcome'] for r in rows if match(r) for o in r.get('observations',[]) if o['axis']==axis]
        out.append(label+' : '+('anomalie historique' if 'negative' in obs else 'positif limité'+(' ; alertes antérieures' if 'warning' in obs else '') if 'positive' in obs else 'non concluant' if obs else 'non réalisé / non archivé'))
    if group.get('negative_records'): out.append('Anomalies historiques : déploiement non recommandé ; aucune réhabilitation automatique.')
    return '\n'.join(out)+'\nAucun de ces résultats ne certifie la fiabilité future ou le démarrage réel.'


def self_test(f3, benchmark, history):
    import sys
    import unittest
    from unittest.mock import Mock, patch
    module=sys.modules[__name__]
    class Tests(unittest.TestCase):
        def setUp(self):
            t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.root=Path(t.name)
            self.name='.mahal-f3-'+'a'*32; self.dir=self.root/self.name; self.dir.mkdir()
            self.fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY); self.addCleanup(os.close,self.fd)
            self.ref=dict(directory=self.name,count=1,bytes=512,last_bytes=512)
            self.r=dict(removed_files=0,removed_bytes=0,status='error')
            self.b=Mock(); self.b.fd_mount.return_value={'id':'1'}
            self.engine=Mock(); self.engine.boot_id.return_value='boot'; self.engine.volume_mount.return_value='/media/test/USB'
            self.engine.volume_identity.return_value={'path':'/dev/sdz1','maj:min':'8:17','size':1024**3}
            self.node=dict(path='/dev/sdz1',fstype='vfat',uuid='ABCD-1234',partuuid='1234-abcd',size=1024**3,**{'maj:min':'8:17'})
            self.req=dict(disk={'diskseq':'3'},path='/media/test/USB',major_minor='8:17',uuid='ABCD-1234',partuuid='1234-abcd',boot_id='boot',operation_id='a'*32,confirmation='F3FROID',selected_volume=self.engine.volume_identity.return_value)
        def file(self,name='1.h2w',size=512):
            with (self.dir/name).open('wb') as f: f.truncate(size)
        def clean(self,check=lambda:None): cleanup_files(self.fd,self.ref,f3,self.b,check,self.r)
        def test_cleanup_exact_manifest(self):
            self.file(); self.clean(); self.assertEqual(self.r['status'],'success'); self.assertEqual(self.r['removed_bytes'],512); self.assertFalse(self.dir.exists())
        def test_cleanup_extra_root_refused(self):
            self.file(); (self.root/'personal').write_text('keep')
            with self.assertRaises(RuntimeError): self.clean()
            self.assertTrue((self.dir/'1.h2w').exists()); self.assertEqual((self.root/'personal').read_text(),'keep')
        def test_cleanup_foreign_file_refused(self):
            self.file(); (self.dir/'personal').write_text('keep')
            with self.assertRaises(RuntimeError): self.clean()
            self.assertEqual(self.r['removed_files'],0); self.assertTrue((self.dir/'personal').exists())
        def test_cleanup_wrong_size_refused(self):
            self.file(size=1024)
            with self.assertRaisesRegex(RuntimeError,'manifeste'): self.clean()
            self.assertTrue((self.dir/'1.h2w').exists())
        def test_cleanup_symlink_refused(self):
            (self.dir/'1.h2w').symlink_to('/dev/null')
            with self.assertRaises(RuntimeError): self.clean()
            self.assertTrue((self.dir/'1.h2w').is_symlink())
        def test_cleanup_missing_directory(self):
            self.dir.rmdir()
            with self.assertRaises(RuntimeError): self.clean()
            self.assertEqual(self.r['removed_files'],0)
        def test_cleanup_cancel_before_write(self):
            self.file()
            def stop(): raise InterruptedError('stop')
            with self.assertRaises(InterruptedError): self.clean(stop)
            self.assertTrue((self.dir/'1.h2w').exists())
        def test_cleanup_partial_not_recursive(self):
            self.file(size=2**30); self.file('2.h2w'); self.ref.update(count=2,bytes=2**30+512)
            def stop():
                if self.r['removed_files']: raise InterruptedError('stop')
            with self.assertRaises(InterruptedError): self.clean(stop)
            self.assertEqual(self.r['removed_files'],1); self.assertTrue((self.dir/'2.h2w').exists())
        def test_cleanup_rechecks_directory_after_fsync(self):
            self.file(); original=os.fsync; changed=False
            def sync(fd):
                nonlocal changed
                original(fd)
                if fd!=self.fd and self.r['removed_files']==1 and not changed:
                    changed=True; self.dir.rename(self.root/'old'); self.dir.mkdir()
            with patch.object(os,'fsync',side_effect=sync):
                with self.assertRaises(RuntimeError): self.clean()
            self.assertTrue(changed); self.assertTrue(self.dir.exists()); self.assertTrue((self.root/'old').exists()); self.assertNotEqual(self.r['status'],'success')
        def test_cleanup_mount_changed(self):
            self.file(); self.b.fd_mount.side_effect=lambda fd: {'id':'1' if fd==self.fd else '2'}
            with self.assertRaises(RuntimeError): self.clean()
            self.assertTrue((self.dir/'1.h2w').exists())
        def test_geometry_pinned(self):
            self.engine.load_raw_integrity.return_value.ioctl_number.side_effect=[3,1024**3]
            with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,17))): partition_geometry(self.engine,19,self.req)
        def test_geometry_wrong_device(self):
            with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,18))):
                with self.assertRaises(RuntimeError): partition_geometry(self.engine,19,self.req)
        def test_geometry_wrong_instance(self):
            self.engine.load_raw_integrity.return_value.ioctl_number.return_value=4
            with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,17))):
                with self.assertRaises(RuntimeError): partition_geometry(self.engine,19,self.req)
        def test_geometry_wrong_capacity(self):
            self.engine.load_raw_integrity.return_value.ioctl_number.side_effect=[3,512]
            with patch.object(os,'fstat',return_value=Mock(st_mode=stat.S_IFBLK,st_rdev=os.makedev(8,17))):
                with self.assertRaises(RuntimeError): partition_geometry(self.engine,19,self.req)
        def flush(self,rc):
            with patch.object(module,'selected',return_value=({},self.node,{})),patch.object(module,'fsck_tool',return_value='/usr/sbin/fsck.fat'),patch.object(module,'partition_geometry') as geometry,patch.object(os,'open',wraps=os.open) as op,patch.object(subprocess,'Popen',return_value=Mock(poll=Mock(return_value=rc),returncode=rc)) as proc,patch.object(fcntl,'ioctl') as ioctl:
                # No block device: the substitute descriptor is an ordinary file.
                temp=self.root/'fake-block'; temp.touch(); q=dict(self.req,selected_volume=dict(self.req['selected_volume'],path=str(temp)))
                r=flush_partition(self.engine,q,'test',77,lambda:None)
                self.assertEqual(proc.call_args.args[0][:2],['/usr/sbin/fsck.fat','-n']); self.assertEqual(proc.call_args.kwargs['pass_fds'][1],77)
                flags=next(c.args[1] for c in op.call_args_list if c.args and c.args[0]==str(temp))
                self.assertTrue(flags&os.O_EXCL); self.assertEqual(flags&os.O_ACCMODE,os.O_RDONLY)
                self.assertGreaterEqual(geometry.call_count,2)
                self.assertEqual(ioctl.call_count,1 if rc==0 else 0)
                return r
        def test_flush_clean(self): self.assertTrue(self.flush(0)['flush_confirmed'])
        def test_flush_dirty_no_purge(self): self.assertFalse(self.flush(1)['ok'])
        def test_flush_unavailable_no_purge(self): self.assertFalse(self.flush(2)['ok'])
        def test_prepare_wrong_confirmation(self):
            with patch.object(module,'selected') as sel:
                with self.assertRaises(RuntimeError): prepare(self.engine,dict(self.req,confirmation='EFFACER'),'test')
                sel.assert_not_called()
        def test_prepare_wrong_boot(self):
            with patch.object(module,'selected') as sel:
                with self.assertRaises(RuntimeError): prepare(self.engine,dict(self.req,boot_id='old'),'test')
                sel.assert_not_called()
        def test_prepare_unknown_filesystem_tool(self):
            with patch.object(shutil,'which',return_value=None):
                with self.assertRaises(RuntimeError): fsck_tool('exfat')
        def test_prepare_fixed_request(self):
            with patch.object(module,'selected',return_value=({},self.node,{'serial':'test'})),patch.object(module,'fsck_tool',return_value='/usr/sbin/fsck.fat'),patch.object(os.path,'isfile',return_value=True),patch.object(os,'access',return_value=True):
                q=prepare(self.engine,dict(self.req,command='mkfs',support={'serial':'ignored'}),'test')
                self.assertNotIn('command',q); self.assertEqual(q['support'],{'serial':'test'})
        def test_udisks_ro_fixed_options(self):
            proc=Mock(poll=Mock(return_value=0),returncode=0,communicate=Mock(return_value=(b'ok',None)))
            with patch.object(subprocess,'Popen',return_value=proc) as call:
                udisks('mount','/dev/sdz1',77,lambda:None)
                args=call.call_args.args[0]; self.assertEqual(args[-2:],['--options','ro,nosuid,nodev,noexec']); self.assertIn('--no-user-interaction',args); self.assertEqual(call.call_args.kwargs['pass_fds'],(77,))
        def test_udisks_no_force_or_arbitrary_path(self):
            with patch.object(subprocess,'Popen') as call:
                for action,path in [('format','/dev/sdz'),('unmount','/tmp/evil'),('mount','/dev/sda;echo')]:
                    with self.assertRaises(RuntimeError): udisks(action,path,77,lambda:None)
                call.assert_not_called()
        def test_flush_channel_fixed_request(self):
            with contextlib.ExitStack() as stack:
                a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET); stack.enter_context(a); stack.enter_context(b)
                b.sendall(b'{"ok":true}'); result=request_flush(a,lambda **kw:None)
                self.assertTrue(result['ok']); self.assertEqual(b.recv(16),b'F')
        def test_flush_channel_bad_reply(self):
            with contextlib.ExitStack() as stack:
                a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET); stack.enter_context(a); stack.enter_context(b)
                b.sendall(b'[]')
                with self.assertRaises(RuntimeError): request_flush(a,lambda **kw:None)
        def test_mount_guard_rejects_rw_for_read(self):
            dev=os.fstat(self.fd).st_dev; n={'maj:min':f'{os.major(dev)}:{os.minor(dev)}','fstype':'vfat'}; q=dict(path=str(self.root)); rec=dict(path=str(self.root),root='/',major_minor=n['maj:min'],filesystem='vfat',options='rw',super_options='rw')
            self.engine.load_benchmark.return_value.fd_mount.return_value=rec
            with patch.object(module,'selected',return_value=({},n,{})):
                with self.assertRaisesRegex(RuntimeError,'réellement ro'): mount_guard(self.engine,q,'test',self.fd,ro=True)
        def test_mount_guard_requires_readonly_superblock(self):
            dev=os.fstat(self.fd).st_dev; n={'maj:min':f'{os.major(dev)}:{os.minor(dev)}','fstype':'vfat'}; q=dict(path=str(self.root)); rec=dict(path=str(self.root),root='/',major_minor=n['maj:min'],filesystem='vfat',options='ro',super_options='rw')
            self.engine.load_benchmark.return_value.fd_mount.return_value=rec
            with patch.object(module,'selected',return_value=({},n,{})),patch.object(os,'fstatvfs',return_value=Mock(f_flag=os.ST_RDONLY)):
                with self.assertRaisesRegex(RuntimeError,'réellement ro'): mount_guard(self.engine,q,'test',self.fd,ro=True)
        def test_mount_guard_readonly_both(self):
            dev=os.fstat(self.fd).st_dev; n={'maj:min':f'{os.major(dev)}:{os.minor(dev)}','fstype':'vfat'}; q=dict(path=str(self.root)); rec=dict(path=str(self.root),root='/',major_minor=n['maj:min'],filesystem='vfat',options='ro',super_options='ro')
            self.engine.load_benchmark.return_value.fd_mount.return_value=rec
            with patch.object(module,'selected',return_value=({},n,{})),patch.object(os,'fstatvfs',return_value=Mock(f_flag=os.ST_RDONLY)):
                self.assertEqual(mount_guard(self.engine,q,'test',self.fd,ro=True),rec)
        def cold_flow(self, *, write_ready=True, flush_ok=True, same_mount=False, read_status='success'):
            # Run the actual state machine with only the kernel/tool boundaries mocked.
            q=dict(self.req,path=str(self.root),support={'serial':'test'})
            b=self.engine.load_benchmark.return_value; b.load_f3.return_value=Mock()
            self.engine.pwd.getpwuid.return_value=Mock(pw_name='test')
            self.engine.VERSION='test'; self.engine.history_machine.return_value=None
            self.engine.mounts.return_value=[str(self.root)]
            write=b.load_f3.return_value.run
            write.return_value=dict(status='interrupted' if write_ready else 'error',write_ready=write_ready,bytes=512,written_bytes=512,
                                    cleanup='retained',reconnect_manifest=dict(directory=self.name,count=1,last_bytes=512,sync_confirmed=True))
            rc=self.engine.load_reconnect_check.return_value; rc.reference.return_value=self.ref
            rc.f3_scan.return_value=dict(status=read_status,verdict='no_anomaly' if read_status=='success' else 'corruption_detected',integrity=read_status=='success',verified_bytes=512,lost_bytes=0 if read_status=='success' else 512)
            initial={'id':'10','options':'rw','super_options':'rw'}
            final={'id':'10' if same_mount else '11','options':'ro','super_options':'ro'}
            b.fd_mount.return_value=final
            calls=[]
            def flush(*a):
                calls.append('flush'); return dict(ok=flush_ok,flush_confirmed=flush_ok,fsck_exit=0 if flush_ok else 1)
            def mount(*a): calls.append(a[0])
            def scan(*a,**kw):
                calls.append('read'); return rc.f3_scan.return_value
            rc.f3_scan.side_effect=scan
            with patch.object(module,'stop_monitor',return_value=(lambda **kw:None,{})),patch.object(module,'selected',return_value=({},self.node,{})),patch.object(module,'mount_guard',side_effect=[initial,final,final]),patch.object(module,'udisks',side_effect=mount),patch.object(module,'request_flush',side_effect=flush),patch.object(os,'fstatvfs',return_value=Mock(f_flag=os.ST_RDONLY)):
                code=worker(self.engine,q,77,Mock())
            result=[c.args[0]['report'] for c in b.emit_json.call_args_list if c.args[0]['event']=='result'][-1]
            self.assertIsNotNone(write.call_args,result); self.assertTrue(write.call_args.kwargs['write_only']); self.assertTrue(write.call_args.kwargs['retain'])
            return code,result,calls
        def test_cold_flow_order_and_success(self):
            code,r,calls=self.cold_flow(); self.assertEqual(calls,['unmount','flush','mount','read']); self.assertEqual(code,0); self.assertTrue(r['cold_transition']['mounted_ro']); self.assertEqual(r['verdict'],'no_anomaly_in_tested_space')
        def test_cold_flow_failed_write_never_unmounts(self):
            code,r,calls=self.cold_flow(write_ready=False); self.assertEqual(calls,[]); self.assertEqual(code,1)
        def test_cold_flow_fsck_failure_no_mount_or_read(self):
            code,r,calls=self.cold_flow(flush_ok=False); self.assertEqual(calls,['unmount','flush']); self.assertEqual(code,1); self.assertFalse(r['cold_transition']['mounted_ro']); self.assertIn('reconnect_manifest',r)
        def test_cold_flow_same_mount_refused(self):
            code,r,calls=self.cold_flow(same_mount=True); self.assertEqual(calls,['unmount','flush','mount']); self.assertEqual(code,1)
        def test_cold_flow_corruption_preserved(self):
            code,r,calls=self.cold_flow(read_status='error'); self.assertEqual(code,1); self.assertEqual(r['lost_bytes'],512); self.assertFalse(r['integrity'])
        def test_summary_separates_modes_and_preserves_negative(self):
            g=dict(negative_records=1,records=[dict(kind='integrite-f3',protocol=PROTOCOL,observations=[dict(axis='qualification',outcome=o)]) for o in ('positive','negative')])
            text=cold_summary(g); self.assertIn('à froid RO : anomalie historique',text); self.assertIn('classique) : non réalisé',text)
        def test_summary_no_global_green(self): self.assertIn('non réalisé',cold_summary({'records':[]}))
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


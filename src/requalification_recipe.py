"""Mahal DEV39: one destructive recipe creation after a complete protected review.
GPL-3.0-only. Separate from DEV36/37; never clears the normal deployment gate.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import time

FOLDER = 'requalification-recipes'
TYPE = 'mahal-recipe-create-v1'
PHRASE = 'CREER-RECETTE-EFFACER-TOUT'
URGENT_FOLDER = 'urgent-recipes'
URGENT_TYPE = 'mahal-recipe-urgent-v1'
URGENT_PHRASE = 'CREER-URGENCE-EFFACER-TOUT-RISQUE-ACCEPTE'
MAX_AGE = 1800
READ_CODES = {'unstable_target', 'transient_match', 'usb_instance_lost',
              'usb_instance_changed', 'target_tree_io_error', 'target_raw_read_error'}
OTHER_CODES = {'stable_mismatch', 'unstable_source'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def scope(rows):
    covered = []
    for row in rows:
        negative = {o['axis'] for o in row['observations'] if o['outcome'] == 'negative'}
        if not negative:
            continue
        if not negative <= {'content', 'stability'}:
            return 'excluded_negative_axis', []
        codes = set(row.get('alert_codes') or [])
        if 'stability' in negative and (not codes & READ_CODES or not codes <= READ_CODES | OTHER_CODES):
            return 'excluded_or_unclassified_stability', []
        covered.append(row['id'])
    if not covered or len(covered) > 128:
        return 'no_reviewable_incidents_or_limit', []
    return 'reviewable_recipe_history', sorted(covered)


def policy(rq, h, history, selected, uid, now):
    gate = h.selection_assessment(history, selected['identity'], 'create')
    p = dict(schema=1, status='not_evaluated', candidate=False, selection=selected,
             protected_gate=gate, confirmation_token=None, confirmation_phrase=PHRASE,
             deployment_authorization=False, recipe_only=True,
             warning='Recette uniquement. Effacement intégral. Aucun déploiement client, aucune levée du blocage.')
    if gate['partial'] or gate['protected_partial']:
        p['status'] = 'history_partial'; return p
    if gate['ambiguous'] or gate['related_unassigned'] or not gate['group']:
        p['status'] = 'identity_ambiguous'; return p
    if not gate['blocked']:
        p['status'] = 'no_restriction_to_review'; return p
    if not rq.timestamp(now):
        p['status'] = 'clock_unconfirmed'; return p
    try:
        rows = rq.load_derogation().exact_records(h, history, selected['identity'])
        status, covered = scope(rows)
        if status != 'reviewable_recipe_history':
            p['status'] = status; return p
        dec = rq.load_decision()
        assessment = dec.assessment(rq,h,history,selected,uid,now=now)
        p['review_status'] = assessment['status']
        p['decision_status'] = assessment['decision_status']
        if not assessment['review_eligible'] or assessment['decision_status'] != 'recorded_current':
            p['status'] = 'current_review_required'; return p
        ident = assessment['latest_decision_id']
        matches = [r for r in rows if r['id']==ident and r.get('provenance')==dec.PROVENANCE]
        require(len(matches)==1, 'Examen protégé absent ou ambigu.')
        review = matches[0]['requalification_decision']
        dec.validate(rq,h,review,ident+'.json',uid,rows)
        chain = dec.chain_from_rows(rq,h,rows,assessment['chain_ids'],uid)
        require(review['chain_sha256']==dec.hash_value(rq,chain) and
                review['evidence_sha256']==dec.evidence_digest(rq,rows) and
                dec.same_instance(selected,review) and dec.same_instance(selected,chain[-1]) and
                chain[-1]['finished'] <= review['created'] <= now, 'Examen ou chaîne modifiés.')
        expiry=min(review['created']+MAX_AGE,chain[-1]['finished']+MAX_AGE)
        if now>=expiry:
            p['status']='review_expired'; return p
        p.update(candidate=True,status='review_ready',decision_id=ident,
                 decision_sha256=dec.hash_value(rq,review),chain_ids=assessment['chain_ids'],
                 covered_incident_ids=covered,expires_at=expiry)
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RuntimeError) as exc:
        p.update(status='evidence_invalid',reason=str(exc)[:300])
    return p


def urgent_policy(rq,h,history,selected,uid,now):
    """One explicitly accepted risk, without a prior full-device measurement."""
    gate=h.selection_assessment(history,selected['identity'],'create')
    p=dict(schema=1,status='not_evaluated',candidate=False,selection=selected,
           protected_gate=gate,confirmation_token=None,confirmation_phrase=URGENT_PHRASE,
           deployment_authorization=False,recipe_only=True,prior_qualification=False,
           warning='Support suspect non requalifié. Risque de corruption ou de perte. '
                   'Effacement intégral ; aucune réhabilitation. Vérifier les fichiers et tester hors production.')
    if gate['partial'] or gate['protected_partial']:
        p['status']='history_partial';return p
    if gate['ambiguous'] or gate['related_unassigned'] or not gate['group']:
        p['status']='identity_ambiguous';return p
    if not gate['blocked']:
        p['status']='no_restriction_to_review';return p
    if not rq.timestamp(now):
        p['status']='clock_unconfirmed';return p
    try:
        rows=rq.load_derogation().exact_records(h,history,selected['identity'])
        status,covered=scope(rows)
        if status!='reviewable_recipe_history':
            p['status']=status;return p
        dec=rq.load_decision()
        # One urgent receipt per protected negative incident set and identity,
        # independent of replugging, renaming the device or selecting another ISO.
        key=dec.hash_value(rq,dict(purpose=URGENT_TYPE,uid=uid,identity=selected['identity'],incidents=covered))[:32]
        p.update(candidate=True,status='urgent_risk_eligible',authorization_id=key,
                 history_sha256=dec.evidence_digest(rq,rows),covered_incident_ids=covered,
                 decision_id=None,decision_sha256=None,chain_ids=[],
                 expires_at=(int(now)//MAX_AGE+1)*MAX_AGE)
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,RuntimeError) as exc:
        p.update(status='evidence_invalid',reason=str(exc)[:300])
    return p


def receipt_key(plan):
    return plan['authorization_id'] if plan.get('prior_qualification') is False else plan['decision_id']


def receipt_path(root, decision, *, urgent=False):
    require(isinstance(decision,str) and len(decision)==32 and all(c in '0123456789abcdef' for c in decision),
            'Identifiant d examen invalide.')
    return root/(URGENT_FOLDER if urgent else FOLDER)/(decision+'.json')


def already_used(root, decision, *, urgent=False):
    path=receipt_path(root,decision,urgent=urgent)
    # Missing receipt is the only unused state. Any existing entry is consumed.
    for folder in (root,path.parent):
        try:
            st=folder.lstat()
        except FileNotFoundError:
            if folder==path.parent:
                return False
            raise
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022,
                'Registre de recette non protégé.')
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


# Legacy DEV42 worker pair: the RAW core executed fsync in finally after
# every attempted write. An fsync failure replaced Cancelled with an error.
# Only this exact protected snapshot may substitute for explicit exit_sync.
LEGACY_RAW_CANCEL = {
    'worker.py': '093607b42d8f1c57a39acf08a225c8922dd20c2a709a48b4a969c0d883c980c2',
    'raw_iso.py': '706930d62972a1aea432174efdba51ee95007ffb8f036af3d664785beff654dc',
}


def protected_bytes(root, folder, name, limit):
    # All ancestors below the root are immutable by the requesting user.
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    rfd=os.open(root,flags)
    try:
        dfd=os.open(folder,flags,dir_fd=rfd)
        try:
            for fd in (rfd,dfd):
                st=os.fstat(fd)
                require(st.st_uid==0 and not st.st_mode & 0o022,'Dossier de recette non protégé.')
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
            with os.fdopen(fd,'rb') as f:
                st=os.fstat(f.fileno())
                require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and
                        not st.st_mode & 0o022 and 0<st.st_size<=limit,'Preuve de recette non protégée.')
                raw=f.read(limit+1)
                after=os.fstat(f.fileno())
                require(len(raw)==st.st_size and (st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
                        (after.st_size,after.st_mtime_ns,after.st_ctime_ns),'Preuve de recette modifiée.')
                return raw
        finally:
            os.close(dfd)
    finally:
        os.close(rfd)


def protected_record(h,root,folder,name,limit):
    import json
    def invalid_constant(value):
        raise ValueError('Constante JSON non finie.')
    value=json.loads(protected_bytes(root,folder,name,limit),object_pairs_hook=h.unique_archive_fields,
                     parse_constant=invalid_constant)
    require(isinstance(value,dict),'Preuve de recette invalide.')
    return value


def retry_evidence(p,receipt,state,rows,uid):
    """Pure policy: one child receipt, same instance, no new adverse evidence."""
    key=receipt_key(p);sel=p['selection'];task=receipt.get('task_id')
    require(isinstance(task,str) and len(task)==32 and all(c in '0123456789abcdef' for c in task),'Tâche précédente invalide.')
    require(receipt.get('schema')==1 and receipt.get('type')==URGENT_TYPE and receipt.get('authorization_id')==key and
            receipt.get('uid')==uid and receipt.get('prior_qualification') is False and not receipt.get('retry_of') and
            receipt.get('covered_incident_ids')==p['covered_incident_ids'] and
            all(receipt.get(k)==sel[k] for k in ('disk','identity','machine','boot_id','port')),
            'Recette précédente non liée à cette instance ou historique modifié.')
    ref=state.get('recipe_reference') or {}; raw=state.get('raw_creation') or {}
    cancel=state.get('cancellation') or {}; cleanup=state.get('resource_cleanup') or {}
    require(state.get('unit')=='thorinux-cle-usb-v2-'+task+'.service' and state.get('mode')=='create' and
            state.get('status')=='cancelled' and state.get('recipe_only') is True and
            state.get('recipe_without_requalification') is True and state.get('cleanup_unmount_ok') is True and
            ref.get('task_id')==task and ref.get('authorization_id')==key and ref.get('type')==URGENT_TYPE and
            ref.get('covered_incident_ids')==p['covered_incident_ids'] and
            raw.get('status')=='incomplete' and raw.get('sha256')==receipt.get('iso_sha256') and
            raw.get('bytes')==receipt['iso_identity'][2] and cancel.get('clean') is True and
            not any(state.get(k) for k in ('usb_incident','prior_read_alert','read_alert','pending_hash_alert','hash_incidents','battery_stop')),
            'Annulation RAW propre non démontrée ; contrôle du support requis.')
    require(cleanup.get('mount_errors')==[] and cleanup.get('monitor_stopped') is True and
            (cleanup.get('temporary') or {}).get('errors')==[], 'Nettoyage précédent non confirmé.')
    legacy=(raw.get('exit_sync') is None and cancel.get('sync_status')=='not_needed' and
            cleanup.get('status')=='not_confirmed' and (cleanup.get('loop') or {}).get('status')=='not_tracked')
    require(legacy or (raw.get('exit_sync')=='confirmed' and cancel.get('sync_status')=='confirmed' and
                       cleanup.get('status')=='confirmed'), 'Synchronisation finale RAW non confirmée.')
    previous=[r for r in rows if r.get('id')==task]
    require(len(previous)==1 and previous[0].get('provenance')=='journal système protégé' and
            previous[0].get('status')=='cancelled' and previous[0].get('identity')==sel['identity'] and
            previous[0].get('updated')==state.get('updated') and not previous[0].get('alert_codes') and
            not any(o.get('outcome')=='negative' for o in previous[0]['observations']), 'Historique de l’annulation non confirmé.')
    finished=previous[0]['updated']
    require(type(finished) in (float,int) and finished>0,'Date de fin non confirmée.')
    # Do not let a new observation (including an incomplete qualification)
    # silently authorize another write on the same negative incident set.
    require(all(r.get('id')==task or (type(r.get('updated') or r.get('date')) in (int,float) and
                (r.get('updated') or r.get('date'))<=finished) for r in rows),
            'Nouvelle observation depuis l’annulation ; réévaluation requise.')
    return legacy


def retry_plan(engine,rq,h,root,p,history,uid):
    """Preview is unprivileged; root repeats everything and checks legacy code."""
    parent=receipt_key(p)
    child=rq.load_decision().hash_value(rq,dict(purpose='mahal-urgent-raw-cancel-retry-v1',parent=parent))[:32]
    if already_used(root,child,urgent=True):
        p.update(candidate=False,status='retry_already_used');return p
    receipt=protected_record(h,root,URGENT_FOLDER,parent+'.json',32768)
    task=receipt.get('task_id')
    require(isinstance(task,str) and len(task)==32 and all(c in '0123456789abcdef' for c in task),'Tâche précédente invalide.')
    require(engine.unit_state('thorinux-cle-usb-v2-'+task+'.service') in engine.INACTIVE_UNITS,'Service précédent encore actif ou indéterminé.')
    state=protected_record(h,root,task,'state.json',h.MAX_REPORT)
    rows=rq.load_derogation().exact_records(h,history,p['selection']['identity'])
    legacy=retry_evidence(p,receipt,state,rows,uid)
    if os.geteuid()==0:
        # The preview cannot read the root-only snapshots. Never authorize a
        # legacy retry unless both exact immutable snapshots are confirmed.
        require(protected_record(h,root,task,'config.json',h.MAX_REPORT).get('recipe_authorization')==receipt,
                'Configuration précédente différente du reçu.')
        protected_bytes(root,task,'recipe-write-started',1024)
        require(not any(engine.mount_entries(root/task/name) for name in ('iso','usb')),'Montages résiduels.')
        if legacy:
            for name,digest in LEGACY_RAW_CANCEL.items():
                require(hashlib.sha256(protected_bytes(root,task,name,2*1024*1024)).hexdigest()==digest,
                        'Ancien moteur RAW non attesté ; synchronisation non démontrée.')
    p.update(authorization_id=child,retry_of=parent,retry_task=task,
             retry_legacy=legacy,retry_source={k:receipt[k] for k in ('iso','iso_identity','iso_sha256')},
             warning=p['warning']+' Nouvelle tentative unique après annulation ; ancien reçu consommé.')
    return p


def boundary(engine,rq,h,selected,user,uid):
    rq.check_selection(engine,h,selected,user)
    power=engine.power_snapshot()
    require(power.get('source')=='ac' and power.get('source_quality')=='confirmed',
            'Secteur confirmé requis ; démonter la clé sans l éjecter.')
    engine.require_system_storage(uid)


def source(engine,disk,iso_name,expected_hash=None):
    iso=Path(iso_name).resolve(strict=True)
    require(iso.suffix.lower()=='.iso','Image ISO requise.')
    st=iso.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_size>0,'Fichier ISO ordinaire non vide requis.')
    engine.source_not_on_target(iso,disk)
    ident=engine.source_identity(iso)
    if expected_hash is None:
        digest=hashlib.sha256()
        fd=os.open(iso,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            def file_id():
                s=os.fstat(f.fileno())
                require(stat.S_ISREG(s.st_mode),'Source non ordinaire.')
                return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns]
            require(file_id()==ident,'Source ISO modifiée.')
            remaining=ident[2]
            while remaining:
                chunk=f.read(min(4*2**20,remaining))
                require(bool(chunk),'Source ISO tronquée.')
                digest.update(chunk);remaining-=len(chunk)
            require(not f.read(1) and file_id()==ident,'Source ISO modifiée pendant le SHA-256.')
        expected_hash=digest.hexdigest()
    require(isinstance(expected_hash,str) and len(expected_hash)==64 and
            all(c in '0123456789abcdef' for c in expected_hash),'SHA-256 ISO invalide.')
    require(engine.source_identity(iso)==ident,'Source ISO modifiée.')
    # The worker hashes the actual source before any USB mutation.
    return dict(iso=str(iso),iso_identity=ident,iso_sha256=expected_hash)


def confirmation(rq,uid,p,src):
    urgent=p.get('prior_qualification') is False
    keys=('selection','decision_id','decision_sha256','chain_ids','covered_incident_ids','expires_at')
    if urgent:
        keys+=('authorization_id','history_sha256','prior_qualification')
        if p.get('retry_of'):
            keys+=('retry_of','retry_task','retry_legacy','retry_source')
    binding={k:p[k] for k in keys}
    return hashlib.sha256(rq.canonical(dict(purpose=URGENT_TYPE if urgent else TYPE,uid=uid,binding=binding,source=src))).hexdigest()


def snapshot(engine,rq,device,uid,iso_name=None,expected_hash=None,*,urgent=False):
    h=engine.load_qualification_history(); user=engine.pwd.getpwuid(uid).pw_name
    selected=rq.selection(engine,h,device,user); root=engine.user_dir(uid)
    evaluate=urgent_policy if urgent else policy
    def current():
        history=h.protected_history(root)
        result=evaluate(rq,h,history,selected,uid,time.time())
        if result['candidate'] and already_used(root,receipt_key(result),urgent=urgent):
            if urgent:
                try:
                    return retry_plan(engine,rq,h,root,result,history,uid)
                except (OSError,ValueError,RuntimeError,KeyError,TypeError,AttributeError) as exc:
                    result.update(status='retry_review_required',candidate=False,reason=str(exc)[:300])
            else:
                result.update(status='review_already_used',candidate=False)
        return result
    p=dict(candidate=False,status='boundary_or_source_unconfirmed')
    try:
        p=current()
        if not p['candidate']:
            return p
        boundary(engine,rq,h,selected,user,uid)
        disk=engine.current_disk(selected['disk'],user)
        engine.creation_partition_args(disk)
        if iso_name is None:
            p['status']='ready_for_iso';return p
        src=source(engine,disk,iso_name,expected_hash)
        require(rq.selection(engine,h,device,user)==selected,'Sélection modifiée.')
        fresh=current()
        if fresh.get('retry_of'):
            require(src==fresh['retry_source'],'La nouvelle tentative doit utiliser exactement la même ISO.')
        require(fresh['candidate'] and receipt_key(fresh)==receipt_key(p) and
                fresh['decision_sha256']==p['decision_sha256'] and
                fresh.get('history_sha256')==p.get('history_sha256') and
                fresh['expires_at']==p['expires_at'] and
                not already_used(root,receipt_key(fresh),urgent=urgent),'Examen ou historique modifié, expiré ou déjà consommé.')
        boundary(engine,rq,h,selected,user,uid)
        fresh.update(status='recipe_ready',source=src,
                     confirmation_token=confirmation(rq,uid,fresh,src))
        return fresh
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
        p.update(candidate=False,status='boundary_or_source_unconfirmed',reason=str(exc)[:300])
        return p


def plan(engine,rq,device,iso=None,*,urgent=False):
    require(os.getuid()!=0 and os.geteuid()!=0,'Consulter sans sudo.')
    return snapshot(engine,rq,device,os.getuid(),iso,urgent=urgent)


def authorize(engine,rq,config,disk,task,request):
    # Exclusively called within launch_locked, with the global lock held.
    uid=config['uid'];root=engine.user_dir(uid);h=engine.load_qualification_history()
    require(config['mode']=='create' and config.get('recipe_authorization') is None,
            'Création neuve de recette uniquement.')
    urgent=request.get('urgent') is True
    p=snapshot(engine,rq,request['device'],uid,config['iso'],request['sha256'],urgent=urgent)
    require(p['status']=='recipe_ready' and p['confirmation_token']==request['token'],
            'Recette refusée : '+p['status']+' ; recalculer le plan.')
    sel=p['selection'];src=p['source']
    require(sel['disk']==config['disk']==engine.identity(disk) and
            src['iso']==config['iso'] and src['iso_identity']==config['iso_identity'] and
            src['iso_sha256']==config['expected_sha256'],'Source ou cible modifiée.')
    path=receipt_path(root,receipt_key(p),urgent=urgent);folder=path.parent
    engine.require_system_storage(uid)
    engine.load_storage_guard().Guard().directory(folder)
    engine.protected_dir(folder,0o750,config['gid']);engine.fsync_dir(root)
    require(not already_used(root,receipt_key(p),urgent=urgent),'Autorisation déjà consommée.')
    user=engine.pwd.getpwuid(uid).pw_name
    boundary(engine,rq,h,sel,user,uid)
    p2=snapshot(engine,rq,request['device'],uid,config['iso'],request['sha256'],urgent=urgent)
    require(p2['status']=='recipe_ready' and p2['confirmation_token']==request['token'] and
            not already_used(root,receipt_key(p),urgent=urgent),'Autorisation modifiée ou consommée.')
    now=time.time();ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME);expiry=p['expires_at']
    require(rq.timestamp(now) and now<expiry and expiry-now<=MAX_AGE and ns>=0,'Échéance invalide.')
    receipt=dict(schema=1,type=URGENT_TYPE if urgent else TYPE,task_id=task,uid=uid,disk=sel['disk'],identity=sel['identity'],
                 machine=sel['machine'],boot_id=sel['boot_id'],port=sel['port'],
                 decision_id=p['decision_id'],decision_sha256=p['decision_sha256'],
                 chain_ids=p['chain_ids'],covered_incident_ids=p['covered_incident_ids'],
                 issued_at=now,expires_at=expiry,issued_boot_ns=ns,
                 expires_boot_ns=ns+int((expiry-now)*10**9),**src)
    if urgent:
        receipt.update(authorization_id=p['authorization_id'],history_sha256=p['history_sha256'],prior_qualification=False)
        if p.get('retry_of'):
            receipt.update(retry_of=p['retry_of'],retry_task=p['retry_task'])
    require(len(rq.canonical(receipt))<=32768,'Reçu trop volumineux.')
    # A launch failure consumes the one-shot receipt conservatively.
    engine.atomic_json(path,receipt,0o640,config['gid'])
    config['recipe_authorization']=receipt
    config['historical_assessment']=p['protected_gate']


def supervise(engine,rq,device,iso_name,sha256,token,phrase,*,urgent=False):
    uid=engine.auth_uid()
    require(engine.installed_location() and os.geteuid()==0,'Superviseur installé et pkexec requis.')
    require(phrase==(URGENT_PHRASE if urgent else PHRASE) and rq.valid(rq.DISK,device) and rq.valid(rq.HEX,sha256) and rq.valid(rq.HEX,token),
            'Disque entier, SHA-256, jeton et confirmation destructive explicite requis.')
    gid=engine.prepare_launch(uid);h=engine.load_qualification_history()
    user=engine.pwd.getpwuid(uid).pw_name
    fd=os.open(engine.BASE/'launch.lock',os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022 and st.st_nlink==1,
                'Verrou système non protégé.')
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Une opération Mahal est active.')
        engine.ensure_idle()
        selected=rq.selection(engine,h,device,user)
        boundary(engine,rq,h,selected,user,uid)
        disk=engine.current_disk(selected['disk'],user)
        src=source(engine,disk,iso_name,sha256)
        nodes=[n for n in engine.walk(disk) if n.get('type')=='part'] or [disk]
        node=nodes[0]
        config=dict(uid=uid,gid=gid,mode='create',disk=selected['disk'],
                    iso=src['iso'],iso_identity=src['iso_identity'],expected_sha256=sha256,
                    selected_major=node['maj:min'],selected_uuid=node.get('uuid') or '',
                    selected_volume=engine.volume_identity(node),allow_unmounted=True)
        engine.launch_locked(config,recipe_request=dict(device=device,sha256=sha256,token=token,urgent=urgent))
        return 0
    finally:
        os.close(fd)


def self_test(rq,h,engine):
    import tempfile
    import unittest
    from unittest.mock import Mock

    class Tests(unittest.TestCase):
        def setUp(self):
            self.uid=1000
            self.dec=rq.load_decision()
            self.identity=h.identity_fields(dict(model='Test',capacity_bytes=4096,serial='SERIAL-A',
                                                  usb_serial='USB-A',vid='1234',pid='5678'))
            self.selected=dict(schema=1,disk=dict(path='/dev/sdz',size=4096,diskseq='9'),
                               identity=self.identity,machine='b'*64,
                               boot_id='12345678-1234-1234-1234-123456789abc',port='2-3')
            second=dict(self.selected,disk=dict(self.selected['disk'],diskseq='8'),port='2-2')
            self.a=dict(schema=1,type=rq.TYPE,id='a'*32,uid=self.uid,identity=self.identity,
                        machine=second['machine'],boot_id=second['boot_id'],port='2-1',diskseq='7',
                        kernel='test',version='test',capacity_bytes=4096,sector_bytes=512,
                        started=10.,finished=11.,status='complete',read_bytes=4096,sha256='c'*64,
                        code=None,message='test')
            self.b=dict(self.a,id='b'*32,port='2-2',diskseq='8',started=20.,finished=21.)
            self.w=rq.load_write().initial(Mock(VERSION='test'),rq,self.uid,second,4096,512,[self.b['id'],self.a['id']])
            self.w.update(started=30.,finished=40.,status='complete',written_bytes=4096,synced_bytes=4096,read_bytes=4096)
            self.p=rq.load_persistence().initial(Mock(VERSION='test'),rq,self.uid,self.selected,self.w,4096,512)
            self.p.update(started=50.,finished=60.,status='complete',read_bytes=4096)
            self.neg=dict(self.a,id='f'*32,started=1.,finished=2.,status='error',code='read_io',read_bytes=0,sha256=None)
        def rows(self,codes=None,axes=None):
            rows=[rq.row(h,r,r['id']+'.json',self.uid) for r in (self.a,self.b,self.neg)]
            rows[2]['alert_codes']=codes if codes is not None else ['unstable_target']
            rows[2]['observations']=[dict(axis=a,outcome='negative',text='incident') for a in (axes or ['content','stability'])]
            rows.extend([rq.load_write().row(rq,h,self.w,self.w['id']+'.json',self.uid),
                         rq.load_persistence().row(rq,h,self.p,self.p['id']+'.json',self.uid,self.w)])
            return rows
        def hist(self,rows,**kw):
            groups,unassigned=h.group_rows(rows)
            return dict(groups=groups,unassigned=unassigned,**kw)
        def reviewed(self,rows=None):
            rows=self.rows() if rows is None else rows
            p=self.dec.assessment(rq,h,self.hist(rows),self.selected,self.uid,now=70.)
            self.assertTrue(p['review_recordable'])
            r=self.dec.initial(Mock(VERSION='test'),rq,self.uid,p);r['created']=70.
            return rows+[self.dec.row(rq,h,r,r['id']+'.json',self.uid,rows)]
        def evaluate(self,rows=None,now=100.,**kw):
            return policy(rq,h,self.hist(self.reviewed() if rows is None else rows,**kw),self.selected,self.uid,now)
        def test_content_and_stability_recipe_only(self):
            p=self.evaluate()
            self.assertTrue(p['candidate']);self.assertTrue(p['protected_gate']['blocked'])
            self.assertFalse(p['deployment_authorization']);self.assertTrue(p['recipe_only'])
            self.assertEqual(p['covered_incident_ids'],['f'*32])
        def test_missing_review_and_partial_history(self):
            self.assertEqual(self.evaluate(self.rows())['status'],'current_review_required')
            self.assertEqual(self.evaluate(partial=True)['status'],'history_partial')
        def test_excluded_axes_and_codes(self):
            for axes,codes in [(['capacity','stability'],['unstable_target']),
                               (['qualification','stability'],['unstable_target']),
                               (['stability'],['target_raw_write_error']),
                               (['stability'],[]),(['stability'],['unknown'])]:
                self.assertFalse(self.evaluate(self.rows(codes,axes))['candidate'])
        def test_expiry_and_new_evidence(self):
            self.assertEqual(self.evaluate(now=1860.)['status'],'review_expired')
            rows=self.reviewed();rows.append(dict(rows[2],id='e'*32,date=80.,updated=81.))
            self.assertFalse(self.evaluate(rows)['candidate'])
        def test_confirmation_binds_iso(self):
            p=self.evaluate();src=dict(iso='/tmp/a.iso',iso_identity=[1,2,3,4],iso_sha256='a'*64)
            a=confirmation(rq,self.uid,p,src)
            for change in (dict(iso='/tmp/b.iso'),dict(iso_sha256='b'*64),dict(iso_identity=[1,2,3,5])):
                self.assertNotEqual(a,confirmation(rq,self.uid,p,dict(src,**change)))
            self.assertNotEqual(a,confirmation(rq,self.uid+1,p,src))
        def test_worker_binding_and_one_shot(self):
            cfg=dict(uid=1000,mode='create',disk=self.selected['disk'],iso='/tmp/test.iso',
                     iso_identity=[1,2,3,4],expected_sha256='a'*64)
            receipt=dict(type=TYPE,schema=1,task_id='a'*32,uid=1000,disk=cfg['disk'],
                         port=self.selected['port'],machine=self.selected['machine'],boot_id=self.selected['boot_id'],
                         iso=cfg['iso'],iso_identity=cfg['iso_identity'],iso_sha256=cfg['expected_sha256'],
                         issued_at=10.,expires_at=20.,issued_boot_ns=100,expires_boot_ns=200)
            def check(c=cfg,r=receipt,f='a'*64,t=15.,n=150):
                engine.validate_recipe_context(r,c,'a'*32,self.selected['disk'],self.selected['port'],
                    self.selected['machine'],self.selected['boot_id'],f,t,n)
            check()
            for r in (dict(receipt,task_id='b'*32),dict(receipt,boot_id='other'),dict(receipt,port='2-4')):
                with self.assertRaises(RuntimeError):check(r=r)
            with self.assertRaises(RuntimeError):check(c=dict(cfg,mode='resume'))
            with self.assertRaises(RuntimeError):check(f='b'*64)
            with self.assertRaises(RuntimeError):check(t=20.)
            with self.assertRaises(RuntimeError):check(n=200)
            with tempfile.TemporaryDirectory() as d:
                engine.consume_recipe_marker(Path(d))
                with self.assertRaises(FileExistsError):engine.consume_recipe_marker(Path(d))
            self.assertEqual(engine.safe_recovery_mode('resume',dict(recipe_only=True)),'verify')
        def test_urgent_without_measurements_or_review(self):
            rows=[self.rows()[2]]
            history=self.hist(rows)
            p=urgent_policy(rq,h,history,self.selected,self.uid,100.)
            self.assertTrue(p['candidate'])
            self.assertTrue(p['protected_gate']['blocked'])
            self.assertFalse(p['prior_qualification'])
            self.assertFalse(p['deployment_authorization'])
            self.assertEqual(p['chain_ids'],[])
            self.assertIsNone(p['decision_id'])
            self.assertEqual(receipt_key(p),p['authorization_id'])
            self.assertEqual(policy(rq,h,history,self.selected,self.uid,100.)['status'],'current_review_required')
        def test_urgent_refuses_excluded_and_partial(self):
            for axes,codes in [(['capacity','stability'],['unstable_target']),
                               (['qualification','stability'],['unstable_target']),
                               (['stability'],['target_raw_write_error']),
                               (['stability'],[])]:
                self.assertFalse(urgent_policy(rq,h,self.hist(self.rows(codes,axes)),self.selected,self.uid,100.)['candidate'])
            self.assertEqual(urgent_policy(rq,h,self.hist(self.rows(),partial=True),self.selected,self.uid,100.)['status'],'history_partial')
        def test_urgent_token_bound_to_history_iso_and_instance(self):
            rows=self.rows();p=urgent_policy(rq,h,self.hist(rows),self.selected,self.uid,100.)
            src=dict(iso='/tmp/a.iso',iso_identity=[1,2,3,4],iso_sha256='a'*64)
            a=confirmation(rq,self.uid,p,src)
            changed=dict(self.selected,disk=dict(self.selected['disk'],diskseq='10'))
            q=urgent_policy(rq,h,self.hist(rows),changed,self.uid,100.)
            self.assertEqual(receipt_key(p),receipt_key(q))
            self.assertNotEqual(a,confirmation(rq,self.uid,q,src))
            self.assertNotEqual(a,confirmation(rq,self.uid,p,dict(src,iso_sha256='b'*64)))
            q=urgent_policy(rq,h,self.hist(rows+[dict(rows[2],id='e'*32,date=80.,updated=81.)]),self.selected,self.uid,100.)
            self.assertNotEqual(a,confirmation(rq,self.uid,q,src))
            q=urgent_policy(rq,h,self.hist(rows),self.selected,self.uid,1800.)
            self.assertNotEqual(a,confirmation(rq,self.uid,q,src))
        def test_urgent_receipt_namespace(self):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);key='a'*32
                self.assertNotEqual(receipt_path(root,key),receipt_path(root,key,urgent=True))
                self.assertEqual(receipt_path(root,key,urgent=True).parent.name,URGENT_FOLDER)
        def test_source_hash_regular_file(self):
            with tempfile.TemporaryDirectory() as d:
                path=Path(d)/'test.iso';path.write_bytes(b'ISO')
                e=Mock(source_identity=engine.source_identity)
                r=source(e,{},path)
                self.assertEqual(r['iso_sha256'],hashlib.sha256(b'ISO').hexdigest())
                with self.assertRaises(ValueError):source(e,{},path,'bad')
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1

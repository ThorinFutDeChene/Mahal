"""Mahal USB diagnostic exchange, GPL-3.0-only. Python 3 standard library.

External observations are declarations, not authenticated hardware evidence.
The standalone reader never mounts, formats, repairs or opens a block device.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import uuid

VERSION = '2.0.0-rc4-dev10'
MAX_JSON = 256 * 1024
FAT_MAX = 2**32 - 1
REF_TYPE = 'mahal-file-reference'
RESULT_TYPE = 'mahal-external-file-result'
NOTE_TYPE = 'mahal-external-tool-note'
QUALIFICATION_TYPE = 'mahal-external-qualification'
PROTOCOL = 'manual-ro-remount-v1'
IMPORT_DIR = 'Imports USB'
LABELS = {'conforming': 'Deux lectures conformes au fichier de référence',
          'stable_mismatch': 'Divergence stable', 'missing': 'Fichier absent',
          'unstable_target': 'Lectures cibles incohérentes',
          'transient_match': 'Une seule lecture conforme',
          'read_error': 'Erreur de lecture', 'interrupted': 'Lecture interrompue',
          'inconclusive': 'Contrôle incomplet ou non concluant'}


def require_user():
    if os.getuid() == 0 or os.geteuid() == 0:
        raise ValueError('Exécuter sans sudo : aucune opération privilégiée dans cet utilitaire.')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
        separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def valid_hash(s):
    return isinstance(s,str) and re.fullmatch(r'[0-9a-f]{64}',s) is not None


def fields(value, expected):
    if not isinstance(value,dict) or set(value) != set(expected.split()):
        raise ValueError('Champs JSON inattendus ou manquants.')
    return value


def text(value, limit=256, optional=False):
    if optional and value is None:
        return None
    if not isinstance(value,str) or not value.strip() or len(value)>limit or any(ord(c)<32 or ord(c)==127 or 0xd800<=ord(c)<=0xdfff for c in value):
        raise ValueError('Valeur texte invalide ou trop longue.')
    return value


def integer(value, maximum=FAT_MAX, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('Entier hors limites.')
    return value


def number(value, maximum=253402300799):
    if type(value) not in (int,float) or not 0 <= value <= maximum or not math.isfinite(value):
        raise ValueError('Nombre hors limites.')
    return value


def serial(value):
    if not isinstance(value,str) or not value.strip():
        return None
    value=value.strip()
    if (len(value)>256 or value.casefold() in {'unknown','none','n/a','na','null','not specified','default','123456789','1234567890','0123456789','0000000000'} or not value.strip('0 -_')):
        return None
    return text(value)


def hardware(value):
    fields(value,'model capacity_bytes serial usb_serial vid pid')
    result=dict(model=text(value['model']).strip(),capacity_bytes=integer(value['capacity_bytes'],2**64-1,1),
                serial=serial(value['serial']),usb_serial=serial(value['usb_serial']),
                vid=text(value['vid'],4).lower(),pid=text(value['pid'],4).lower())
    if (not (result['serial'] or result['usb_serial']) or
            any(not re.fullmatch(r'[0-9a-f]{4}',result[k]) for k in ('vid','pid'))):
        raise ValueError('Identité matérielle insuffisante : modèle, capacité, VID/PID et série fiable requis.')
    return result


def relative(value):
    p=Path(text(value,4096))
    if p.is_absolute() or p==Path('.') or '..' in p.parts or p.as_posix()!=value or '\\' in value:
        raise ValueError('Chemin relatif non canonique ou dangereux.')
    return p


def validate_ref(ref):
    fields(ref,'source_job path expected_bytes expected_sha256 iso_sha256 reference_method support volume')
    if not isinstance(ref['source_job'],str) or not re.fullmatch(r'[0-9a-f]{32}',ref['source_job']):
        raise ValueError('Identifiant de tâche invalide.')
    relative(ref['path']); integer(ref['expected_bytes'])
    if not valid_hash(ref['expected_sha256']) or not valid_hash(ref['iso_sha256']):
        raise ValueError('Référence SHA-256 établie requise ; recalculer depuis l’ISO avec Mahal si nécessaire.')
    if ref['reference_method'] not in ('two_archived_source_reads','authenticated_iso_two_file_reads'):
        raise ValueError('Provenance de référence SHA-256 non établie.')
    if hardware(ref['support'])!=ref['support']:
        raise ValueError('Identité matérielle non normalisée.')
    v=fields(ref['volume'],'uuid partuuid')
    if not re.fullmatch(r'[0-9A-F]{4}-[0-9A-F]{4}',text(v['uuid'],9)) or not re.fullmatch(
            r'(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?!00000000-)[0-9a-f]{8}-01)',
            text(v['partuuid'],36)):
        raise ValueError('UUID FAT32 ou PARTUUID MBR/GPT invalide.')
    return ref


def from_archived_ref(ref):
    # Only from the DEV7 reader of protected archives, not an arbitrary report.
    v=ref['volume']; s=ref['support']
    return validate_ref(dict(source_job=ref['source_job'],path=ref['path'],expected_bytes=ref['expected_bytes'],
        expected_sha256=ref.get('expected_sha256'),iso_sha256=ref['iso_sha256'],reference_method=ref['reference_method'],
        support=hardware({k:s.get(k) for k in ('model','capacity_bytes','serial','usb_serial','vid','pid')}),
        volume=dict(uuid=text(v['uuid']).upper(),partuuid=text(v['partuuid']).lower())))


def seal(value):
    return dict(value, sha256=digest(value))


def unseal(value, kind, expected):
    fields(value,'schema type sha256 '+expected)
    if type(value['schema']) is not int or value['schema']!=1 or value['type']!=kind:
        raise ValueError('Format ou version d’échange non pris en charge.')
    payload={k:v for k,v in value.items() if k!='sha256'}
    if not valid_hash(value['sha256']) or digest(payload)!=value['sha256']:
        raise ValueError('Empreinte de transport incohérente. Ce contrôle n’est pas une signature.')
    return payload


def make_reference(ref):
    return seal(dict(schema=1,type=REF_TYPE,reference=validate_ref(ref)))


def read_reference(value):
    return validate_ref(unseal(value,REF_TYPE,'reference')['reference'])


def unique_pairs(items):
    out={}
    for key,value in items:
        if key in out:
            raise ValueError('Clé JSON dupliquée.')
        out[key]=value
    return out


def reject_constant(value):
    raise ValueError('Constante JSON non autorisée : '+value)


def read_json(path, *, with_size=False, reserve=None):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_JSON:
            raise ValueError('Fichier JSON non ordinaire ou supérieur à 256 Kio.')
        if reserve is not None: reserve(st.st_size+1)
        raw=f.read(st.st_size+1)
        after=os.fstat(f.fileno())
    if len(raw)!=st.st_size or (after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(st.st_size,st.st_mtime_ns,st.st_ctime_ns):
        raise ValueError('Fichier JSON modifié pendant la lecture.')
    value=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=reject_constant)
    return (value,len(raw)) if with_size else value


def json_bytes(value):
    data=(json.dumps(value,ensure_ascii=True,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('ascii')
    if len(data)>MAX_JSON:
        raise ValueError('Échange trop volumineux.')
    return data


def write_new(path, data, *, dfd=None):
    """Publish a durable complete file without following or replacing a name."""
    path=Path(path)
    own=dfd is None
    if own:
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    tmp='.mahal-exchange-'+uuid.uuid4().hex
    fd=None; created=False
    try:
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
        created=True
        with os.fdopen(fd,'wb') as f:
            fd=None
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path.name,src_dir_fd=dfd,dst_dir_fd=dfd,follow_symlinks=False)
        os.fsync(dfd)
    finally:
        if fd is not None: os.close(fd)
        if created:
            try: os.unlink(tmp,dir_fd=dfd)
            except FileNotFoundError: pass
        if own: os.close(dfd)


def validate_sample(s, n):
    fields(s,'number date status bytes_read actual_bytes sha256 seconds mount_id boot_id diskseq port link_mbps error preparation')
    if type(s['number']) is not int or s['number']!=n: raise ValueError('Ordre des lectures invalide.')
    number(s['date']); number(s['seconds'],7*86400); integer(s['bytes_read'])
    integer(s['mount_id'],2**63-1,1)
    if not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',text(s['boot_id'],36)) or not re.fullmatch(r'[0-9]+',text(s['diskseq'],32)):
        raise ValueError('Instance du montage non renseignée.')
    text(s['port'],128)
    if s['link_mbps'] is not None: number(s['link_mbps'],1000000)
    if s['preparation']!='declared-fsck-clean-and-target-flush-ro': raise ValueError('Préparation RO non déclarée.')
    if s['status']=='read':
        if integer(s['actual_bytes'])!=s['bytes_read'] or not valid_hash(s['sha256']) or s['error'] is not None:
            raise ValueError('Lecture complète incohérente.')
    elif s['status']=='missing':
        if s['actual_bytes'] is not None or s['bytes_read']!=0 or s['sha256'] is not None or s['error'] is not None:
            raise ValueError('Absence de fichier incohérente.')
    elif s['status'] in ('read_error','interrupted'):
        if s['actual_bytes'] is not None: integer(s['actual_bytes'])
        if s['sha256'] is not None: raise ValueError('Empreinte complète interdite en cas d’erreur.')
        text(s['error'],2048)
    else: raise ValueError('État de lecture inconnu.')
    return s


def classify(ref,samples):
    if any(s['status']=='read_error' for s in samples): return 'read_error'
    if any(s['status']=='interrupted' for s in samples): return 'interrupted'
    if len(samples)!=2: return 'inconclusive'
    a,b=[(s['status'],s['actual_bytes'],s['sha256']) for s in samples]
    expected=('read',ref['expected_bytes'],ref['expected_sha256'])
    if a!=b: return 'transient_match' if expected in (a,b) else 'unstable_target'
    if a[0]=='missing': return 'missing'
    return 'conforming' if a==expected else 'stable_mismatch'


def instance(s):
    return s['boot_id'],s['diskseq'],s['mount_id']


def validate_result(value):
    r=unseal(value,RESULT_TYPE,'reference reference_sha256 session machine kernel reader_version protocol samples')
    ref=validate_ref(r['reference'])
    if r['reference_sha256']!=digest(ref) or r['protocol']!=PROTOCOL:
        raise ValueError('Référence ou protocole incohérent.')
    if not valid_hash(r['machine']) or not isinstance(r['session'],str) or not re.fullmatch(r'[0-9a-f]{32}',r['session']):
        raise ValueError('Identifiant de session ou de machine invalide.')
    text(r['kernel'],256); text(r['reader_version'],128)
    samples=r['samples']
    if not isinstance(samples,list) or not 1<=len(samples)<=2: raise ValueError('Une ou deux lectures attendues.')
    for n,s in enumerate(samples,1): validate_sample(s,n)
    if len(samples)==2 and (samples[0]['status'] not in ('read','missing') or instance(samples[0])==instance(samples[1]) or samples[1]['date']<samples[0]['date']):
        raise ValueError('Seconde lecture sans nouvelle instance de montage, après erreur ou date incohérente.')
    return r, classify(ref,samples)


def validate_note(value):
    n=unseal(value,NOTE_TYPE,'tool support output observed_at machine')
    if n['tool']!='f3probe' or hardware(n['support'])!=n['support']:
        raise ValueError('Note externe ou identité non valide.')
    raw=n['output']
    if not isinstance(raw,str) or not raw.strip() or len(raw.encode('utf-8'))>65536 or any((ord(c)<32 and c not in '\r\n\t') or ord(c)==127 for c in raw):
        raise ValueError('Sortie F3probe vide, trop longue ou comportant des caractères de contrôle.')
    if n['observed_at'] is not None: number(n['observed_at'])
    if n['machine'] is not None and not valid_hash(n['machine']): raise ValueError('Pseudonyme de machine invalide.')
    return n


def make_note(support,output,observed_at=None,machine=None):
    value=seal(dict(schema=1,type=NOTE_TYPE,tool='f3probe',support=hardware(support),output=output,
                    observed_at=observed_at,machine=machine))
    validate_note(value)
    return value


def read_log(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>65536: raise ValueError('Sortie F3probe supérieure à 64 Kio ou non ordinaire.')
        data=f.read(65537)
    if len(data)>65536: raise ValueError('Sortie F3probe trop longue.')
    return data.decode('utf-8')


def load_qualification_exchange():
    # The standalone DEV10 reader still handles its own diagnostic formats.
    # Only the full Mahal installation needs this module for DEV21 transfers.
    import importlib.util
    import sys
    name='mahal_qualification_exchange'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name('qualification_exchange.py'))
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None); raise
    return sys.modules[name]


def preview(value):
    if isinstance(value,dict) and value.get('type')==QUALIFICATION_TYPE:
        return load_qualification_exchange().preview(value)
    if isinstance(value,dict) and value.get('type')==NOTE_TYPE:
        n=validate_note(value); s=n['support']
        return ('Relevé F3probe externe — association déclarée, sortie non interprétée\n'+
                f"{s['model']} | {s['serial'] or s['usb_serial']} | {s['capacity_bytes']} octets | {s['vid']}:{s['pid']}\n"+
                'Date du test et machine : '+('renseignées dans la note' if n['observed_at'] is not None and n['machine'] else 'non entièrement renseignées')+
                '\nAucun verdict de capacité authentifié ; le registre peut interpréter les compteurs d’un format F3 8/9 reconnu à titre déclaratif. Aucune qualification globale, aucune autorité privilégiée.\n\n'+n['output'])
    r,verdict=validate_result(value); ref=r['reference']; s=ref['support']
    lines=['Résultat externe déclaré — non authentifié',f"{s['model']} | {s['serial'] or s['usb_serial']} | {s['capacity_bytes']} octets | {s['vid']}:{s['pid']}",
           'Fichier : '+ref['path'],'SHA-256 de référence : '+ref['expected_sha256'],
           'Machine (pseudonyme) : '+r['machine'],'Verdict recalculé : '+LABELS[verdict]]
    for x in r['samples']:
        lines.append(f"Lecture {x['number']} : {x['status']} — {x['bytes_read']} octets — {x['seconds']:.2f} s — {x['sha256'] or 'sans empreinte'}")
        if x['error']: lines.append(x['error'])
    lines+=['Préparation FAT32 et purge ciblée déclarées par l’opérateur, non vérifiées à distance.','Aucun verdict global. L’import conserve les alertes et peut avertir/bloquer le déploiement dans l’interface ; aucune autorité privilégiée.']
    return '\n'.join(lines)


def import_result(root,value):
    require_user()
    if isinstance(value,dict) and value.get('type')==QUALIFICATION_TYPE:
        load_qualification_exchange().validate(value)
    elif isinstance(value,dict) and value.get('type')==NOTE_TYPE: validate_note(value)
    else: validate_result(value)
    folder=Path(root)/IMPORT_DIR; folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    path=folder/('externe-'+value['sha256']+'.json')
    try:
        write_new(path,json_bytes(value))
        return path,True
    except FileExistsError:
        if read_json(path)!=value: raise ValueError('Nom d’import déjà occupé par un contenu différent.')
        return path,False


INSTRUCTIONS='''MAHAL - Diagnostic ciblé sur un autre ordinateur Linux

Le dossier contient la référence JSON et l’utilitaire Python autonome GPL-3.0.
Copiez le dossier sur le disque INTERNE du second ordinateur, jamais sur la clé testée.
La référence contient le chemin, les empreintes, les identifiants USB et le numéro de tâche.
Ne partagez ces données qu’avec les personnes autorisées.

1. Identifiez physiquement la clé avec lsblk (modèle, série, capacité, VID/PID, UUID FAT et PARTUUID MBR ou GPT). Fermez les applications. Ne réutilisez jamais un ancien nom /dev/sdX.
2. Démontez normalement tous ses volumes ; vérifiez l’absence de SWAP et de montage. Sur la partition démontée et réidentifiée, faites effectuer par un administrateur un fsck.fat -n -v (sans réparation). Arrêtez si une anomalie est signalée ou si le contrôle est non concluant. Purgez uniquement les buffers de cette partition (blockdev --flushbufs), puis montez-la en ro,nosuid,nodev,noexec. Aucune commande automatique de montage ou d’écriture n’est exécutée par l’utilitaire.
3. Depuis ce dossier local, lancez sans sudo (remplacez /chemin/du/montage par le point de montage exact ; le résultat est enregistré sur le disque interne) :
   python3 -I -B diagnostic_exchange.py sample reference.json /chemin/du/montage lecture1.json --prepared-ro
4. Si lecture1.json signale une erreur E/S ou interruption, arrêtez. Sinon démontez normalement, réidentifiez, effectuez de nouveau le contrôle FAT32 et la purge ciblée, puis remontez RO. Une éjection correcte suivie d’une reconnexion est possible. Le programme exige une instance de montage différente ; les identifiants de montage peuvent être réutilisés par Linux, auquel cas reconnectez proprement le support.
5. Lancez sans sudo :
   python3 -I -B diagnostic_exchange.py sample reference.json /chemin/du/montage resultat.json --prepared-ro --previous lecture1.json
6. Importez resultat.json dans Mahal > Historique USB > Importer diagnostic USB. Le premier résultat seul peut être importé comme contrôle incomplet. Les fichiers ne sont pas des commandes ni des signatures numériques. Ne lancez jamais un script reçu d’une source inconnue.

Les caches internes de la clé ne sont pas garantis invalidés. La préparation est déclarée par l’opérateur, pas attestée par l’utilitaire. Aucune lecture ciblée ne qualifie le disque entier ou le démarrage. Aucun formatage, réparation ou retrait automatique. Les deux lectures sont réalisées sur le même second ordinateur. Un fichier de résultat existant n’est jamais remplacé.
'''


def export_bundle(root,archived_ref):
    require_user(); value=make_reference(from_archived_ref(archived_ref))
    folder=Path(root)/'Echanges USB'; folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    dest=Path(tempfile.mkdtemp(prefix='diagnostic-',dir=folder))
    write_new(dest/'reference.json',json_bytes(value))
    write_new(dest/'diagnostic_exchange.py',Path(__file__).read_bytes())
    write_new(dest/'LISEZ-MOI.txt',INSTRUCTIONS.encode('utf-8'))
    return dest


def machine_id():
    token=Path('/etc/machine-id').read_text().strip().lower()
    if not re.fullmatch(r'[0-9a-f]{32}',token) or not int(token,16):
        raise ValueError('Identité locale de machine indisponible.')
    return hashlib.sha256(('mahal-history-v1:'+token).encode('ascii')).hexdigest()


def unescape(s):
    return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),s)


def mount_table():
    rows=[]
    for line in Path('/proc/self/mountinfo').read_text(errors='surrogateescape').splitlines():
        p=line.split(); sep=p.index('-')
        if len(p)<10 or sep<6: raise ValueError('Table des montages invalide.')
        rows.append(dict(id=int(p[0]),device=p[2],root=unescape(p[3]),path=unescape(p[4]),
                         options=p[5].split(','),filesystem=p[sep+1],super_options=p[sep+3].split(',')))
    return rows


def mount_record(rows,root,number,numbers):
    owned=[r for r in rows if r['device'] in numbers or r['path']==str(root) or r['path'].startswith(str(root).rstrip('/')+'/')]
    if len(owned)!=1: raise ValueError('Montage multiple, imbriqué, concurrent ou absent.')
    r=owned[0]
    if r['device']!=number or r['path']!=str(root) or r['root']!='/' or r['filesystem']!='vfat' or 'ro' not in r['options'] or 'ro' not in r['super_options'] or any(k not in r['options'] for k in ('nosuid','nodev','noexec')):
        raise ValueError('Montage FAT32 RO exact (ro,nosuid,nodev,noexec) requis.')
    return r


def walk(node):
    yield node
    for n in node.get('children') or []: yield from walk(n)


def usb_details(disk):
    k=disk['kname']
    if not isinstance(k,str) or not re.fullmatch(r'[A-Za-z0-9._-]+',k): raise ValueError('Identité bloc invalide.')
    block=(Path('/sys/class/block')/k).resolve(strict=True)
    def read(p):
        try: return p.read_text().strip() or None
        except OSError: return None
    for parent in block.parents:
        if not re.fullmatch(r'\d+-\d+(?:\.\d+)*',parent.name): continue
        vid,pid=read(parent/'idVendor'),read(parent/'idProduct')
        if not vid or not pid: break
        raw_speed=read(parent/'speed')
        try: speed=float(raw_speed); number(speed,1000000)
        except (ValueError,TypeError): speed=None
        seq=read(block/'diskseq')
        if not seq or not seq.isdecimal(): raise ValueError('Identifiant d’instance du disque indisponible.')
        identity=hardware(dict(model=disk['model'],capacity_bytes=disk['size'],serial=disk.get('serial'),usb_serial=read(parent/'serial'),vid=vid,pid=pid))
        return identity,block,seq,parent.name,speed
    raise ValueError('Identité USB physique non vérifiable.')


def compatible_partition(disk,p):
    table=disk.get('pttype')
    kind=str(p.get('parttype') or '').lower()
    if table=='dos':
        return kind in ('0xc','0x0c') and bool(re.fullmatch(r'(?!00000000-)[0-9a-f]{8}-01',str(p.get('partuuid') or '').lower()))
    return table=='gpt' and kind=='c12a7328-f81f-11d2-ba4b-00a0c93ec93b'


def inspect_mount(root,ref):
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root or not root.is_dir() or root==Path('/'):
        raise ValueError('Point de montage absolu, exact et non symbolique requis.')
    st=root.stat(); number_id=f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}'
    raw=subprocess.run(['/usr/bin/lsblk','--json','--bytes','--output','NAME,KNAME,PATH,TYPE,TRAN,SIZE,MODEL,SERIAL,MAJ:MIN,UUID,PARTUUID,FSTYPE,PTTYPE,PARTTYPE'],check=True,capture_output=True,timeout=15).stdout
    disks=json.loads(raw)['blockdevices']; matches=[]
    for d in disks:
        for p in d.get('children') or []:
            if p.get('maj:min')==number_id: matches.append((d,p))
    if len(matches)!=1: raise ValueError('Partition bloc non identifiée de manière unique.')
    disk,p=matches[0]; nodes=list(walk(disk))
    if (disk.get('type')!='disk' or disk.get('tran')!='usb' or len(nodes)!=2 or p.get('type')!='part' or p.get('fstype')!='vfat' or
        not compatible_partition(disk,p) or str(p.get('uuid') or '').upper()!=ref['volume']['uuid'] or str(p.get('partuuid') or '').lower()!=ref['volume']['partuuid']):
        raise ValueError('La partition FAT32 MBR/LBA ou GPT/EFI historique d’origine ne correspond pas.')
    for node in nodes:
        holders=Path('/sys/class/block')/node['kname']/'holders'
        if not holders.is_dir() or any(holders.iterdir()): raise ValueError('Utilisation bloc complexe ou non vérifiable.')
    identity,block,seq,port,speed=usb_details(disk)
    if identity!=ref['support']: raise ValueError('Identifiants matériels différents ou incomplets.')
    numbers={n['maj:min'] for n in nodes}
    lines=Path('/proc/swaps').read_text(errors='surrogateescape').splitlines()
    if not lines or not lines[0].startswith('Filename'): raise ValueError('Inventaire SWAP indisponible.')
    for line in lines[1:]:
        name=unescape(line.split()[0]); swap=os.stat(name)
        dev=swap.st_rdev if stat.S_ISBLK(swap.st_mode) else swap.st_dev
        if f'{os.major(dev)}:{os.minor(dev)}' in numbers: raise ValueError('SWAP actif sur la cible.')
    record=mount_record(mount_table(),root,number_id,numbers)
    if not os.statvfs(root).f_flag & os.ST_RDONLY: raise ValueError('Montage RO non confirmé.')
    return dict(root=root,dev=st.st_dev,numbers=numbers,record=record,block=block,diskseq=seq,
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),port=port,link_mbps=speed)


def fd_mount(fd):
    for line in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines():
        if line.startswith('mnt_id:'): return int(line.split()[1])
    raise ValueError('Identifiant de montage du descripteur indisponible.')


def check_mount(ctx):
    if ((ctx['block']/'diskseq').read_text().strip()!=ctx['diskseq'] or
        ctx['root'].stat().st_dev!=ctx['dev'] or not os.statvfs(ctx['root']).f_flag&os.ST_RDONLY or
        mount_record(mount_table(),ctx['root'],ctx['record']['device'],ctx['numbers'])!=ctx['record']):
        raise ValueError('Instance USB ou montage modifié pendant la lecture.')


def read_sample(root,ref,ctx,n,*,check=check_mount):
    """Open every component under pinned RO mount, never follow symlinks."""
    started=time.monotonic(); done=0; size=None; fds=[]
    s=dict(number=n,date=time.time(),status='read_error',bytes_read=0,actual_bytes=None,sha256=None,seconds=0.0,
           mount_id=ctx['record']['id'],boot_id=ctx['boot_id'],diskseq=ctx['diskseq'],port=ctx['port'],link_mbps=ctx['link_mbps'],error=None,
           preparation='declared-fsck-clean-and-target-flush-ro')
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
    def pinned(fd):
        if os.fstat(fd).st_dev!=ctx['dev'] or fd_mount(fd)!=ctx['record']['id']: raise ValueError('Franchissement de montage refusé.')
    try:
        check(ctx)
        fds.append(os.open(root,flags|os.O_DIRECTORY)); pinned(fds[-1])
        parts=relative(ref['path']).parts
        for i,name in enumerate(parts):
            try: fd=os.open(name,flags|(os.O_DIRECTORY if i<len(parts)-1 else 0),dir_fd=fds[-1])
            except FileNotFoundError:
                check(ctx); s['status']='missing'; return s
            fds.append(fd); pinned(fd)
        fd=fds[-1]; before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode): raise ValueError('Fichier non ordinaire.')
        size=integer(before.st_size); h=hashlib.sha256(); last=0.0
        while True:
            if time.monotonic()-last>=1: check(ctx); last=time.monotonic()
            block=os.read(fd,4*1024*1024)
            if not block: break
            done+=len(block); integer(done)
            if done>size: raise ValueError('Taille modifiée pendant la lecture.')
            h.update(block)
        after=os.fstat(fd)
        if done!=size or (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino):
            raise ValueError('Lecture incomplète ou fichier modifié.')
        check(ctx); pinned(fd)
        s.update(status='read',sha256=h.hexdigest())
    except (OSError,ValueError,KeyboardInterrupt) as exc:
        s['status']='interrupted' if isinstance(exc,KeyboardInterrupt) else 'read_error'
        s['error']=''.join(c if ord(c)>=32 and ord(c)!=127 and not 0xd800<=ord(c)<=0xdfff else ' ' for c in str(exc))[:2048].strip() or 'Lecture interrompue.'
        s['sha256']=None
    finally:
        for fd in reversed(fds): os.close(fd)
        s.update(seconds=time.monotonic()-started,bytes_read=done,actual_bytes=size)
    return s


def output_fd(path,ctx):
    if Path(path).name in ('','.','..'): raise ValueError('Nom de résultat invalide.')
    parent=Path(path).absolute().parent
    if parent.resolve(strict=True)!=parent or parent==ctx['root'] or ctx['root'] in parent.parents:
        raise ValueError('Le résultat doit être enregistré hors du support testé, dans un dossier local non symbolique.')
    fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    dev=os.fstat(fd).st_dev
    if f'{os.major(dev)}:{os.minor(dev)}' in ctx['numbers']:
        os.close(fd); raise ValueError('Destination sur le support testé.')
    return fd


def collect(ref_file,root,out,previous=None):
    require_user(); ref=read_reference(read_json(ref_file)); machine=machine_id()
    ctx=inspect_mount(Path(root),ref)
    prior=[]; session=uuid.uuid4().hex
    if previous:
        old,_=validate_result(read_json(previous)); prior=old['samples']; session=old['session']
        if old['reference']!=ref or old['machine']!=machine or len(prior)!=1 or prior[0]['status'] not in ('read','missing') or instance(prior[0])==(ctx['boot_id'],ctx['diskseq'],ctx['record']['id']):
            raise ValueError('Première passe incompatible, déjà terminée, erronée ou montage inchangé.')
    fd=output_fd(out,ctx)
    try:
        try: os.stat(Path(out).name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError: pass
        else: raise FileExistsError('Le fichier de résultat existe déjà.')
        sample=read_sample(Path(root),ref,ctx,len(prior)+1)
        value=seal(dict(schema=1,type=RESULT_TYPE,reference=ref,reference_sha256=digest(ref),session=session,machine=machine,
                        kernel=os.uname().release,reader_version=VERSION,protocol=PROTOCOL,samples=prior+[sample]))
        validate_result(value); write_new(out,json_bytes(value),dfd=fd)
    finally: os.close(fd)
    print(preview(value)); print('Résultat enregistré : '+str(out))
    return 1 if sample['status'] in ('read_error','interrupted') else 0


def import_dialog(parent,root,*,note_support=None):
    require_user()
    from gi.repository import Gtk
    title='Importer une sortie F3probe (texte)' if note_support is not None else 'Importer un diagnostic / une qualification USB externe (JSON)'
    d=Gtk.FileChooserDialog(title=title,transient_for=parent,action=Gtk.FileChooserAction.OPEN)
    d.add_buttons('Annuler',Gtk.ResponseType.CANCEL,'Consulter',Gtk.ResponseType.OK)
    d.set_local_only(True)
    f=Gtk.FileFilter(); f.set_name('Sorties texte' if note_support is not None else 'Résultats JSON'); f.add_pattern('*.txt' if note_support is not None else '*.json'); f.add_pattern('*.log' if note_support is not None else '*.JSON'); d.add_filter(f)
    all_files=Gtk.FileFilter(); all_files.set_name('Tous les fichiers'); all_files.add_pattern('*'); d.add_filter(all_files)
    try: filename=d.get_filename() if d.run()==Gtk.ResponseType.OK else None
    finally: d.destroy()
    if not filename: return False
    try:
        value=make_note(note_support,read_log(filename)) if note_support is not None else read_json(filename)
        details=preview(value)
        d=Gtk.Dialog(title='Confirmer l’import externe',transient_for=parent,modal=True)
        d.set_default_size(850,520); d.add_buttons('Annuler',Gtk.ResponseType.CANCEL,'Importer',Gtk.ResponseType.OK); d.set_default_response(Gtk.ResponseType.CANCEL)
        box=d.get_content_area(); box.set_border_width(10)
        msg=Gtk.Label(label='Vérifiez la provenance et l’identité déclarée. L’import ne constitue pas une preuve système.',xalign=0); msg.set_line_wrap(True); box.pack_start(msg,False,False,6)
        scroll=Gtk.ScrolledWindow(); view=Gtk.TextView(editable=False,cursor_visible=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR); view.get_buffer().set_text(details); scroll.add(view); box.pack_start(scroll,True,True,0)
        d.show_all()
        try: accepted=d.run()==Gtk.ResponseType.OK
        finally: d.destroy()
        if not accepted: return False
        path,created=import_result(root,value)
        msg=Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.INFO,buttons=Gtk.ButtonsType.OK,text='Résultat externe importé' if created else 'Résultat externe déjà importé')
        msg.format_secondary_text(str(path)); msg.run(); msg.destroy(); return True
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,RecursionError,OverflowError) as exc:
        msg=Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.ERROR,buttons=Gtk.ButtonsType.OK,text='Import refusé'); msg.format_secondary_text(str(exc)); msg.run(); msg.destroy(); return False


def main():
    parser=argparse.ArgumentParser(description='Mahal : lecture ciblée externe sans écriture sur USB.')
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('sample'); p.add_argument('reference'); p.add_argument('mount'); p.add_argument('output'); p.add_argument('--previous'); p.add_argument('--prepared-ro',action='store_true',required=True,help='Confirme fsck.fat -n propre, purge ciblée et montage RO préparés manuellement.')
    p=sub.add_parser('inspect'); p.add_argument('result')
    args=parser.parse_args()
    if args.command=='inspect': require_user(); print(preview(read_json(args.result))); return 0
    return collect(args.reference,args.mount,args.output,args.previous)



def self_test(history=None):
    import unittest
    from unittest.mock import patch
    import copy
    import errno
    import sys
    module=sys.modules[__name__]

    class Tests(unittest.TestCase):
        def setUp(self):
            t=tempfile.TemporaryDirectory(prefix='mahal-exchange-test-'); self.addCleanup(t.cleanup)
            self.root=Path(t.name)
            self.support=dict(model='Test USB',capacity_bytes=1024**3,serial='SERIAL-A',usb_serial='USB-A',vid='1234',pid='abcd')
            self.h=hashlib.sha256(b'abc').hexdigest()
            self.ref=dict(source_job='a'*32,path='SMS/data.bin',expected_bytes=3,expected_sha256=self.h,iso_sha256='b'*64,
                          reference_method='two_archived_source_reads',support=self.support,volume=dict(uuid='ABCD-1234',partuuid='12345678-1234-1234-1234-123456789abc'))
            self.s1=self.sample(1,self.h); self.s2=self.sample(2,self.h)
        def sample(self,n,h=None,status='read',**kw):
            s=dict(number=n,date=100+n,status=status,bytes_read=3 if status=='read' else 0,actual_bytes=3 if status=='read' else None,
                   sha256=h if status=='read' else None,seconds=1.5,mount_id=100+n,boot_id='a'*8+'-aaaa-aaaa-aaaa-'+'a'*12,
                   diskseq='1000',port='1-1',link_mbps=5000,error='E/S' if status in ('read_error','interrupted') else None,
                   preparation='declared-fsck-clean-and-target-flush-ro')
            s.update(kw); return s
        def value(self,*samples,session='c'*32):
            return seal(dict(schema=1,type=RESULT_TYPE,reference=copy.deepcopy(self.ref),reference_sha256=digest(self.ref),session=session,
                machine='d'*64,kernel='Linux-test',reader_version=VERSION,protocol=PROTOCOL,samples=list(samples)))
        def save(self,value,name='input.json'):
            path=self.root/name; path.write_bytes(json_bytes(value)); return path
        def context(self):
            root=self.root/'target'; root.mkdir(exist_ok=True)
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try: m=fd_mount(fd)
            finally: os.close(fd)
            dev=root.stat().st_dev
            return dict(root=root,dev=dev,record=dict(id=m),boot_id=self.s1['boot_id'],diskseq='1000',port='1-1',link_mbps=480,
                        numbers={f'{os.major(dev)}:{os.minor(dev)}'})
        def test_reference_roundtrip(self):
            self.assertEqual(read_reference(read_json(self.save(make_reference(self.ref)))),self.ref)
        def test_reference_from_archived(self):
            original=dict(self.ref,observations=[],iso_name='private.iso',journal_incomplete=False)
            original['volume']=dict(self.ref['volume'],label='TEST')
            self.assertEqual(from_archived_ref(original),self.ref)
            self.assertNotIn('iso_name',from_archived_ref(original))
        def test_reference_requires_hash_and_provenance(self):
            for change in (dict(expected_sha256=None),dict(reference_method='original_iso_required'),dict(iso_sha256='bad')):
                with self.assertRaises(ValueError): make_reference(dict(self.ref,**change))
        def test_path_escape_rejected(self):
            for path in ('/etc/passwd','../outside','x/../outside','x//y','./x','x\\y','x\x00y'):
                with self.assertRaises(ValueError): make_reference(dict(self.ref,path=path))
        def test_identity_insufficient_rejected(self):
            for change in (dict(vid=None),dict(serial=None,usb_serial='0000000000'),dict(capacity_bytes=True),dict(model='')):
                with self.assertRaises(ValueError): make_reference(dict(self.ref,support=dict(self.support,**change)))
        def test_mbr_reference_and_layout(self):
            v=dict(uuid='ABCD-1234',partuuid='1234abcd-01')
            validate_ref(dict(self.ref,volume=v))
            p=dict(parttype='0xc',partuuid=v['partuuid'])
            self.assertTrue(compatible_partition(dict(pttype='dos'),p))
            self.assertFalse(compatible_partition(dict(pttype='gpt'),p))
            self.assertFalse(compatible_partition(dict(pttype='dos'),dict(p,parttype='0xef')))
            for bad in ('00000000-01','1234abcd-02','invalid'):
                with self.assertRaises(ValueError):
                    validate_ref(dict(self.ref,volume=dict(v,partuuid=bad)))

        def test_bad_uuid_rejected(self):
            with self.assertRaises(ValueError): make_reference(dict(self.ref,volume=dict(uuid='bad',partuuid='bad')))
        def test_transport_tamper(self):
            value=make_reference(self.ref); value['reference']['expected_bytes']=4
            with self.assertRaisesRegex(ValueError,'transport'): read_reference(value)
        def test_wrong_version_or_unknown_field(self):
            for change in (dict(schema=True),dict(schema=2),dict(command='mkfs')):
                p=dict(schema=1,type=REF_TYPE,reference=self.ref);p.update(change)
                with self.assertRaises(ValueError): read_reference(seal(p))
        def test_json_duplicate_and_nonfinite(self):
            p=self.root/'bad.json'
            for raw in ('{"a":1,"a":2}','{"a":NaN}'):
                p.write_text(raw)
                with self.assertRaises(ValueError): read_json(p)
        def test_json_budget_before_parsing(self):
            p=self.root/'bad.json'; p.write_bytes(b'{')
            seen=[]
            with self.assertRaises(ValueError): read_json(p,reserve=seen.append)
            self.assertEqual(seen,[2])
            def refuse(n): raise RuntimeError('budget')
            with self.assertRaisesRegex(RuntimeError,'budget'): read_json(p,reserve=refuse)
        def test_json_size_and_symlink(self):
            p=self.root/'big.json'; p.write_bytes(b' '* (MAX_JSON+1))
            with self.assertRaises(ValueError): read_json(p)
            link=self.root/'link.json'; link.symlink_to(p)
            with self.assertRaises(OSError): read_json(link)
        def test_classification_conforming(self):
            self.assertEqual(validate_result(self.value(self.s1,self.s2))[1],'conforming')
        def test_classification_stable(self):
            self.assertEqual(validate_result(self.value(self.sample(1,'e'*64),self.sample(2,'e'*64)))[1],'stable_mismatch')
        def test_classification_unstable_and_transient(self):
            self.assertEqual(validate_result(self.value(self.sample(1,'e'*64),self.sample(2,'f'*64)))[1],'unstable_target')
            self.assertEqual(validate_result(self.value(self.s1,self.sample(2,'f'*64)))[1],'transient_match')
        def test_classification_missing(self):
            self.assertEqual(validate_result(self.value(self.sample(1,status='missing'),self.sample(2,status='missing')))[1],'missing')
            self.assertEqual(validate_result(self.value(self.sample(1,status='missing'),self.s2))[1],'transient_match')
        def test_classification_partial_error_and_cancel(self):
            for sample,verdict in ((self.s1,'inconclusive'),(self.sample(1,status='read_error'),'read_error'),(self.sample(1,status='interrupted'),'interrupted')):
                self.assertEqual(validate_result(self.value(sample))[1],verdict)
        def test_reject_same_mount_and_error_retry(self):
            with self.assertRaisesRegex(ValueError,'Seconde lecture'): validate_result(self.value(self.s1,dict(self.s2,mount_id=self.s1['mount_id'])))
            with self.assertRaises(ValueError): validate_result(self.value(self.sample(1,status='read_error'),self.s2))
        def test_sample_numbers_sizes_hash_and_preparation(self):
            for change in (dict(number=2),dict(bytes_read=2),dict(sha256='bad'),dict(preparation='unknown'),dict(seconds=-1),dict(mount_id=0),dict(date=True)):
                with self.assertRaises(ValueError): validate_result(self.value(dict(self.s1,**change)))
        def test_result_ref_digest_and_count(self):
            with self.assertRaises(ValueError): validate_result(self.value())
            value=self.value(self.s1); p={k:v for k,v in value.items() if k!='sha256'};p['reference_sha256']='f'*64
            with self.assertRaises(ValueError): validate_result(seal(p))
        def test_import_idempotent_and_no_replace(self):
            value=self.value(self.s1,self.s2)
            with patch.object(module,'require_user'):
                p,created=import_result(self.root,value); self.assertTrue(created)
                self.assertEqual(import_result(self.root,value),(p,False))
                self.assertEqual(read_json(p),value); self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
                p.write_text('{}')
                with self.assertRaises(ValueError): import_result(self.root,value)
                self.assertEqual(p.read_text(),'{}')
        def test_write_new_no_overwrite_symlink(self):
            dest=self.root/'keep';dest.write_bytes(b'old')
            with self.assertRaises(FileExistsError): write_new(dest,b'new')
            link=self.root/'link'; link.symlink_to(dest)
            with self.assertRaises(FileExistsError): write_new(link,b'new')
            self.assertEqual(dest.read_bytes(),b'old'); self.assertTrue(link.is_symlink())
        def test_import_note_keeps_raw(self):
            note=make_note(self.support,'F3 probe\nUsable size: 234.375 GB\n')
            self.assertEqual(validate_note(note)['output'],'F3 probe\nUsable size: 234.375 GB\n')
            self.assertIn('non interprétée',preview(note))
            with patch.object(module,'require_user'):
                p,created=import_result(self.root,note); self.assertTrue(created); self.assertEqual(read_json(p),note)
        def test_note_rejects_control_and_oversize(self):
            for raw in ('','x\x1b[31m','x'*65537):
                with self.assertRaises(ValueError): make_note(self.support,raw)
        def test_export_bundle_no_iso_or_usb_needed(self):
            with patch.object(module,'require_user'):
                p=export_bundle(self.root,self.ref)
            self.assertEqual(read_reference(read_json(p/'reference.json')),self.ref)
            self.assertTrue((p/'diagnostic_exchange.py').is_file());self.assertIn('--previous',(p/'LISEZ-MOI.txt').read_text())
            self.assertFalse(any('iso' in x.name.lower() for x in p.iterdir()))
        def test_mount_record_requires_ro_and_exact_unique(self):
            root=Path('/media/test/usb'); r=dict(id=10,device='8:1',root='/',path=str(root),options=['ro','nosuid','nodev','noexec'],filesystem='vfat',super_options=['ro'])
            self.assertEqual(mount_record([r],root,'8:1',{'8:0','8:1'}),r)
            for rows in ([dict(r,super_options=['rw'])],[dict(r,options=['ro'])],[dict(r,root='/sub')],[r,dict(r,path='/other')],[r,dict(r,device='8:2',path=str(root/'sub'))]):
                with self.assertRaises(ValueError): mount_record(rows,root,'8:1',{'8:0','8:1'})
        def test_read_sample_actual_file_and_no_writes(self):
            ctx=self.context(); p=ctx['root']/'SMS';p.mkdir(); f=p/'data.bin';f.write_bytes(b'abc')
            sample=read_sample(ctx['root'],self.ref,ctx,1,check=lambda c:None)
            self.assertEqual((sample['status'],sample['sha256'],sample['bytes_read']),('read',self.h,3));self.assertEqual(f.read_bytes(),b'abc')
        def test_read_sample_missing(self):
            ctx=self.context();s=read_sample(ctx['root'],self.ref,ctx,1,check=lambda c:None)
            self.assertEqual(s['status'],'missing');self.assertEqual(s['bytes_read'],0)
        def test_read_sample_symlink_denied(self):
            ctx=self.context(); p=ctx['root']/'SMS';p.mkdir(); outside=self.root/'outside';outside.write_bytes(b'abc');(p/'data.bin').symlink_to(outside)
            s=read_sample(ctx['root'],self.ref,ctx,1,check=lambda c:None)
            self.assertEqual(s['status'],'read_error');self.assertIsNone(s['sha256'])
        def test_read_sample_io_error_persistable(self):
            ctx=self.context(); p=ctx['root']/'SMS';p.mkdir();(p/'data.bin').write_bytes(b'abc')
            with patch.object(os,'read',side_effect=OSError(errno.EIO,'Input/output error')):
                s=read_sample(ctx['root'],self.ref,ctx,1,check=lambda c:None)
            self.assertEqual(s['status'],'read_error'); self.assertIsNone(s['sha256']);validate_sample(s,1)
        def test_output_on_target_rejected(self):
            ctx=self.context()
            with self.assertRaises(ValueError): output_fd(ctx['root']/'result.json',ctx)
            with self.assertRaises(ValueError): output_fd(self.root/'result.json',ctx)
        def test_collect_second_mount_unchanged_refused(self):
            ref=self.save(make_reference(self.ref),'ref.json');prev=self.save(self.value(self.s1),'first.json');ctx=self.context();ctx['record']['id']=self.s1['mount_id']
            with patch.object(module,'require_user'),patch.object(module,'machine_id',return_value='d'*64),patch.object(module,'inspect_mount',return_value=ctx),patch.object(module,'read_sample') as read:
                with self.assertRaisesRegex(ValueError,'montage inchangé'): collect(ref,ctx['root'],self.root/'out.json',prev)
                read.assert_not_called()
        def test_collect_two_passes_and_no_replace(self):
            ref=self.save(make_reference(self.ref),'ref.json');ctx=self.context();ctx['numbers']={'999:999'}
            first=self.root/'first.json';final=self.root/'final.json'
            with patch.object(module,'require_user'),patch.object(module,'machine_id',return_value='d'*64),patch.object(module,'inspect_mount',return_value=ctx),patch.object(module,'read_sample',side_effect=[self.s1,self.s2]),patch('builtins.print'):
                ctx['record']['id']=self.s1['mount_id'];self.assertEqual(collect(ref,ctx['root'],first),0)
                ctx['record']['id']=self.s2['mount_id'];self.assertEqual(collect(ref,ctx['root'],final,first),0)
                with self.assertRaises(FileExistsError): collect(ref,ctx['root'],final,first)
            self.assertEqual(validate_result(read_json(final))[1],'conforming')
            self.assertEqual(len(validate_result(read_json(first))[0]['samples']),1)
        def test_import_cannot_write_privileged(self):
            with patch.object(os,'geteuid',return_value=0):
                with self.assertRaises(ValueError): import_result(self.root,self.value(self.s1))
            self.assertFalse((self.root/IMPORT_DIR).exists())

    if history is not None:
        # Register integration cases only when the history module is supplied.
        def test_import_group_and_guard(self):
            with patch.object(module,'require_user'):
                import_result(self.root,self.value(self.sample(1,'e'*64),self.sample(2,'f'*64)))
                import_result(self.root,self.value(self.s1,self.s2,session='b'*32))
            h=history.load_history(self.root);g=h['groups'][0]
            self.assertEqual(g['record_count'],2);self.assertEqual(g['negative_records'],1)
            self.assertTrue(history.selection_assessment(h,self.support,'create')['blocked'])
            self.assertFalse(history.selection_assessment(h,self.support,'verify')['blocked'])
            self.assertTrue(all('externe' in r['provenance'] for r in g['records']))
            self.assertFalse(history.protected_history(self.root/'jobs',owner=os.getuid())['groups'])
        def test_import_note_no_capacity_verdict(self):
            with patch.object(module,'require_user'): import_result(self.root,make_note(self.support,'F3 probe success'))
            g=history.load_history(self.root)['groups'][0]
            self.assertEqual(g['history_by_axis']['capacity'],dict(negative=0,warning=1,positive=0))
            self.assertFalse(history.selection_assessment({'groups':[g]},self.support,'create')['blocked'])
        def test_import_variants_conflict_and_duplicate(self):
            with patch.object(module,'require_user'):
                a=self.value(self.s1,self.s2);import_result(self.root,a);import_result(self.root,a)
                import_result(self.root,self.value(self.s1,self.sample(2,'f'*64)))
            h=history.load_history(self.root);g=h['groups'][0]
            self.assertEqual(g['record_count'],2);self.assertTrue(g['archive_conflict']);self.assertTrue(h['partial'])
        def test_import_invalid_archive_reported(self):
            folder=self.root/IMPORT_DIR;folder.mkdir();(folder/'bad.json').write_text('{}')
            h=history.load_history(self.root);self.assertTrue(h['partial']);self.assertEqual(h['groups'],[])
        def test_import_identity_other_serial_not_merged(self):
            with patch.object(module,'require_user'): import_result(self.root,self.value(self.sample(1,'e'*64),self.sample(2,'f'*64)))
            h=history.load_history(self.root)
            self.assertFalse(history.selection_assessment(h,dict(self.support,serial='OTHER',usb_serial='OTHER'),'create')['blocked'])
        def test_import_reference_only_not_a_result(self):
            folder=self.root/IMPORT_DIR;folder.mkdir();(folder/'ref.json').write_bytes(json_bytes(make_reference(self.ref)))
            self.assertTrue(history.load_history(self.root)['partial'])
        for f in (test_import_group_and_guard,test_import_note_no_capacity_verdict,test_import_variants_conflict_and_duplicate,test_import_invalid_archive_reported,test_import_identity_other_serial_not_merged,test_import_reference_only_not_a_result):
            setattr(Tests,f.__name__,f)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__=='__main__':
    try: raise SystemExit(main())
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError) as e:
        print('ERREUR : '+str(e),file=__import__('sys').stderr); raise SystemExit(1)


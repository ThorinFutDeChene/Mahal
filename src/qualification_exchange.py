"""Portable, declarative USB qualification summaries (GPL-3.0-only).

A transfer is a single local operation, not a certificate, recovery record,
reference to a test pattern, or authorization. The digest checks transport
integrity, not authenticity. No raw device, mount, journal or arbitrary path
from a received record is accessed. No automatic network transfer.
"""
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
import re
import unicodedata

TYPE = 'mahal-external-qualification'
AXES = ('capacity','filesystem','content','stability','qualification','boot')
OUTCOMES = ('negative','warning','positive','unknown')
STATES = ('success','error','cancelled','interrupted')
KINDS = {
    'creation':'fichiers attendus de l’ISO', 'reprise':'fichiers attendus de l’ISO',
    'verification':'fichiers attendus de l’ISO', 'file-diagnostic':'diagnostic ciblé de fichier',
    'file_diagnostic':'diagnostic ciblé de fichier', 'diagnostic-fichier':'diagnostic ciblé de fichier',
    'integrite-f3':'espace libre du volume', 'integrite-bloc':'disque entier annoncé',
    'capacite-f3probe':'échantillonnage algorithmique du disque entier',
    'relecture-brute':'relecture du motif bloc après reconnexion',
    'relecture-f3':'relecture des fichiers F3 après reconnexion',
    'benchmark-sequentiel':'fichiers temporaires du benchmark séquentiel',
    'benchmark-prolonge':'fichiers temporaires du benchmark prolongé',
    'benchmark-petits-fichiers':'petits fichiers temporaires du benchmark',
    'benchmark-ancien':'périmètre du benchmark ancien',
}
COUNTS = ('expected_bytes','tested_bytes','written_bytes','lost_bytes','usable_bytes')
META = ('kernel','version','port','filesystem','protocol')
FIELDS = {'schema','type','sha256','origin','source_fingerprint','support','kind','status',
          'date','machine','link_mbps','observations','operation_warning','source_conflict',*COUNTS,*META}
HEX = re.compile(r'[0-9a-f]{64}\Z')
ORIGIN = re.compile(r'(?:[0-9a-f]{32}|ancien-[0-9a-f]{64})\Z')
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._:+()~-]{0,255}\Z')
SERIAL_PLACEHOLDERS = {'unknown','none','n/a','na','null','not specified','default','123456789','1234567890','0123456789','0000000000'}


def require(ok,message):
    if not ok: raise ValueError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')).hexdigest()


def hex_hash(v):
    return isinstance(v,str) and HEX.fullmatch(v) is not None


def uint(v):
    return type(v) is int and 0 <= v < 2**64


def number(v, limit):
    return type(v) in (int,float) and 0 <= v <= limit and math.isfinite(v)


def human(v):
    return isinstance(v,str) and 0<len(v)<=256 and v==v.strip() and all(unicodedata.category(c)[0]!='C' for c in v)


def support_ok(i):
    require(isinstance(i,dict) and set(i)=={'model','capacity_bytes','serial','usb_serial','vid','pid'},'Identité matérielle incomplète.')
    require(human(i['model']) and uint(i['capacity_bytes']) and i['capacity_bytes']>0,'Modèle ou capacité invalide.')
    for key in ('serial','usb_serial'):
        v=i[key]
        require(v is None or (human(v) and v.casefold() not in SERIAL_PLACEHOLDERS and bool(v.strip('0 -_'))),'Série invalide ou générique.')
    require(bool(i['serial'] or i['usb_serial']),'Série matérielle obligatoire.')
    for key in ('vid','pid'):
        require(isinstance(i[key],str) and re.fullmatch(r'[0-9a-f]{4}',i[key]) is not None,'VID/PID non normalisés.')
    return i


def validate(value):
    require(isinstance(value,dict) and set(value)==FIELDS,'Champs de qualification inattendus ou manquants.')
    require(type(value['schema']) is int and value['schema']==1 and value['type']==TYPE,'Schéma de qualification inconnu.')
    require(hex_hash(value['sha256']) and value['sha256']==digest({k:v for k,v in value.items() if k!='sha256'}),'Empreinte de transport incohérente (pas une signature).')
    require(isinstance(value['origin'],str) and ORIGIN.fullmatch(value['origin']) is not None and hex_hash(value['source_fingerprint']),'Identifiant ou empreinte du rapport source invalide.')
    support_ok(value['support'])
    require(isinstance(value['kind'],str) and value['kind'] in KINDS and value['status'] in STATES,'Opération ou état terminal non admissible.')
    require(value['date'] is None or number(value['date'],253402300799),'Date invalide.')
    require(value['machine'] is None or hex_hash(value['machine']),'Pseudonyme de machine invalide.')
    require(value['link_mbps'] is None or number(value['link_mbps'],1000000) and value['link_mbps']>0,'Vitesse de liaison invalide.')
    for k in META:
        v=value[k]
        require(v is None or isinstance(v,str) and TOKEN.fullmatch(v) is not None,'Métadonnée non canonique : '+k)
    for k in COUNTS:
        require(value[k] is None or uint(value[k]),'Compteur invalide : '+k)
    require(all(type(value[k]) is bool for k in ('operation_warning','source_conflict')),'Indicateur d’alerte invalide.')
    obs=value['observations']
    require(isinstance(obs,list) and len(obs)<=len(AXES)*len(OUTCOMES),'Observations trop nombreuses ou invalides.')
    pairs=[]
    for o in obs:
        require(isinstance(o,dict) and set(o)=={'axis','outcome'} and o['axis'] in AXES and o['outcome'] in OUTCOMES,'Axe ou observation invalide.')
        pairs.append((o['axis'],o['outcome']))
    require(pairs==sorted(set(pairs)),'Observations dupliquées ou non canoniques.')
    require(bool(pairs) or value['operation_warning'] or value['source_conflict'],'Aucun résultat de qualification à échanger.')
    return value


def make(row):
    require(isinstance(row,dict) and row.get('provenance')=='archive locale utilisateur' and not row.get('exchange_sha256'),'Seul un rapport local est exportable ; aucun réexport comme résultat natif.')
    require(row.get('status') in STATES and row.get('kind') in KINDS,'Sélectionnez une opération locale terminée et éligible.')
    pairs=set()
    for o in row.get('observations',[]):
        require(isinstance(o,dict) and o.get('axis') in AXES and o.get('outcome') in OUTCOMES,'Observation locale non reconnue.')
        pairs.add((o['axis'],o['outcome']))
    i=dict(support_ok(row.get('identity')))
    p=dict(schema=1,type=TYPE,origin=row.get('id'),source_fingerprint=row.get('fingerprint'),support=i,
           kind=row['kind'],status=row['status'],date=row.get('date'),
           machine=row.get('machine') if hex_hash(row.get('machine')) else None,
           link_mbps=row.get('link_mbps') if number(row.get('link_mbps'),1000000) and row['link_mbps']>0 else None,observations=[dict(axis=a,outcome=o) for a,o in sorted(pairs)],
           operation_warning=bool(row.get('operation_warning')),source_conflict=bool(row.get('archive_conflict')))
    for k in META:
        v=row.get(k)
        # Never pass free-text path, hostname or message fields across machines.
        p[k]=v if isinstance(v,str) and TOKEN.fullmatch(v) is not None else None
    for k in COUNTS:
        v=(row.get('capacity_result') or {}).get('usable_bytes') if k=='usable_bytes' else row.get(k)
        p[k]=v if uint(v) else None
    return validate(dict(p,sha256=digest(p)))


def preview(value):
    v=validate(value); s=v['support']; date=v['date']
    try: stamp=dt.datetime.fromtimestamp(date,dt.timezone.utc).isoformat() if date is not None else 'non renseignée'
    except (OSError,ValueError,OverflowError): stamp='non représentable'
    lines=['QUALIFICATION EXTERNE DÉCLARÉE — NON AUTHENTIFIÉE',
           f"{s['model']} | série bloc : {s['serial']} | série USB : {s['usb_serial']}",
           f"Capacité annoncée : {s['capacity_bytes']} octets | {s['vid']}:{s['pid']}",
           'Rapport source : '+v['origin'],'Empreinte de la projection locale : '+v['source_fingerprint'],
           'Type : '+v['kind']+' | État déclaré : '+v['status'], 'Périmètre : '+KINDS[v['kind']],
           'Date UTC : '+stamp,'Machine (pseudonyme) : '+str(v['machine'] or 'non renseignée'),
           'Noyau / Mahal : '+str(v['kernel'])+' / '+str(v['version']),
           'Port / liaison : '+str(v['port'])+' / '+str(v['link_mbps'])+' Mbit/s',
           'Format / protocole : '+str(v['filesystem'])+' / '+str(v['protocol'])]
    lines += [k+' : '+str(v[k])+' octets' for k in COUNTS if v[k] is not None]
    lines += [o['axis']+' : '+o['outcome']+' (déclaré)' for o in v['observations']]
    if v['operation_warning'] or v['source_conflict']: lines.append('Alerte / contradiction signalée dans le rapport source.')
    lines += ['', 'Résumé d’une seule opération, pas de l’ensemble de l’historique ; aucune sortie brute transférée.',
              'SHA-256 vérifie la cohérence du fichier, pas l’identité de son auteur.',
              'Les anomalies déclarées restent des alertes de sélection ; une anomalie grave peut bloquer le déploiement dans l’interface.',
              'Aucun résultat positif importé ne devient une qualification locale positive ni une autorisation privilégiée.',
              'Identifiants matériels et pseudonyme de machine : communiquer uniquement à un destinataire autorisé.']
    return '\n'.join(lines)


def normalize(value,source,history):
    v=validate(value); i=history.identity_fields(v['support']); key=history.identity_key(i)
    require(key is not None and i==v['support'],'Identité incompatible avec le registre local.')
    # Separate namespace: local native report and its externally declared copy
    # must not overwrite each other. Variants of one origin retain the same id.
    ident=digest([TYPE,v['origin']])[:32]
    row=dict(id=ident,kind='qualification-externe',status='importé — déclaré',date=v['date'],updated=None,
             identity=i,group=key,model_label=i['model'],machine=v['machine'],kernel=v['kernel'],version=v['version'],
             port=v['port'],link_mbps=v['link_mbps'],filesystem=v['filesystem'],iso=None,observations=[],sources=[str(source)],
             provenance='qualification externe déclarée — non authentifiée',message=v['kind']+' — '+v['status'],
             scope=KINDS[v['kind']],expected_bytes=v['expected_bytes'],tested_bytes=v['tested_bytes'],
             written_bytes=v['written_bytes'],lost_bytes=v['lost_bytes'],identity_basis='tuple matériel déclaré dans l’échange',
             origin_job=v['origin'],source_fingerprint=v['source_fingerprint'],declared_kind=v['kind'],declared_status=v['status'],
             declared_observations=v['observations'],declared_usable_bytes=v['usable_bytes'],declared_protocol=v['protocol'],
             source_conflict=v['source_conflict'],operation_warning=True,journals={},exchange_sha256=v['sha256'],payload_fingerprint=v['sha256'])
    for o in v['observations']:
        axis,original=o['axis'],o['outcome']
        # Never promote a declared positive into a verified local result.
        outcome='negative' if original=='negative' else 'warning'
        row['observations'].append(dict(axis=axis,outcome=outcome,declared_outcome=original,
            text={'negative':'Anomalie externe déclarée ; non authentifiée.', 'positive':'Résultat positif externe déclaré ; à confirmer localement.',
                  'warning':'Alerte externe déclarée.', 'unknown':'Résultat externe non établi.'}[original]))
    if v['source_conflict']: row['archive_conflict']=True
    row['fingerprint']=history.digest({k:x for k,x in row.items() if k!='sources'})
    return row


def export_record(root,row,exchange):
    exchange.require_user(); value=make(row)
    folder=Path(root)/'Echanges USB'; folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    path=folder/('qualification-'+value['sha256']+'.json')
    try:
        exchange.write_new(path,exchange.json_bytes(value)); return path,True
    except FileExistsError:
        require(exchange.read_json(path)==value,'Nom d’export occupé par une archive différente ; aucun écrasement.')
        return path,False


def local_row(history,ident):
    require(isinstance(ident,str) and ORIGIN.fullmatch(ident) is not None,'Identifiant de rapport invalide.')
    rows=[r for g in history.get('groups',[]) for r in g['records']]+history.get('unassigned',[])
    matches=[r for r in rows if r.get('id')==ident and r.get('provenance')=='archive locale utilisateur']
    require(len(matches)==1,'Rapport local absent ou ambigu ; sélectionner la variante dans l’historique GTK.')
    make(matches[0]); return matches[0]


def export_dialog(parent,root,row,exchange):
    exchange.require_user()
    from gi.repository import Gtk
    try:
        value=make(row)
        d=Gtk.Dialog(title='Exporter une qualification USB',transient_for=parent,modal=True)
        d.set_default_size(850,520); d.add_buttons('Annuler',Gtk.ResponseType.CANCEL,'Exporter',Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.CANCEL)
        box=d.get_content_area(); box.set_border_width(10)
        label=Gtk.Label(label='Vérifiez les données transmises. Aucun fichier ne sera envoyé automatiquement.',xalign=0,wrap=True)
        box.pack_start(label,False,False,6)
        scroll=Gtk.ScrolledWindow(); view=Gtk.TextView(editable=False,cursor_visible=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.get_buffer().set_text(preview(value)); scroll.add(view); box.pack_start(scroll,True,True,4)
        d.show_all()
        try: accepted=d.run()==Gtk.ResponseType.OK
        finally: d.destroy()
        if not accepted: return False
        path,created=export_record(root,row,exchange)
        msg=Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.INFO,buttons=Gtk.ButtonsType.OK,
                              text='Qualification exportée' if created else 'Qualification déjà exportée')
        msg.format_secondary_text(str(path)); msg.run(); msg.destroy(); return True
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,OverflowError,RecursionError) as exc:
        msg=Gtk.MessageDialog(transient_for=parent,modal=True,message_type=Gtk.MessageType.ERROR,buttons=Gtk.ButtonsType.OK,text='Export refusé')
        msg.format_secondary_text(str(exc)); msg.run(); msg.destroy(); return False


def self_test(h=None,ex=None):
    import tempfile
    import unittest
    from unittest.mock import patch
    class Tests(unittest.TestCase):
        def setUp(self):
            self.i=dict(model='Test USB',capacity_bytes=1024**3,serial='SERIAL-A',usb_serial='USB-A',vid='1234',pid='abcd')
            self.row=dict(id='a'*32,fingerprint='b'*64,identity=self.i,kind='integrite-f3',status='success',
                          provenance='archive locale utilisateur',date=12345,machine='c'*64,version='2.0.0-rc4-dev20',
                          kernel='6.8.0-31-generic',port='1-1',link_mbps=5000,filesystem='vfat',protocol='f3-cold-v1',
                          expected_bytes=512,tested_bytes=512,written_bytes=512,lost_bytes=0,
                          observations=[dict(axis='qualification',outcome='positive',text='private file path')],
                          iso='/home/private/customer.iso',message='client secret',journals={'operation':'/secret'},operation_warning=False)
        def value(self): return make(self.row)
        def reseal(self,v):
            v=dict(v); v.pop('sha256',None); return dict(v,sha256=digest(v))
        def test_roundtrip(self): self.assertEqual(validate(json.loads(json.dumps(self.value()))),self.value())
        def test_deterministic(self): self.assertEqual(self.value(),self.value())
        def test_privacy(self):
            s=json.dumps(self.value()); self.assertNotIn('private',s); self.assertNotIn('secret',s); self.assertNotIn('journals',s)
        def test_no_reexport(self):
            for k,v in [('provenance','qualification externe'),('exchange_sha256','f'*64)]:
                with self.assertRaises(ValueError): make(dict(self.row,**{k:v}))
        def test_no_running(self):
            with self.assertRaises(ValueError): make(dict(self.row,status='running'))
        def test_no_cleanup(self):
            with self.assertRaises(ValueError): make(dict(self.row,kind='nettoyage-f3'))
        def test_missing_identity(self):
            with self.assertRaises(ValueError): make(dict(self.row,identity=dict(self.i,serial=None,usb_serial=None)))
        def test_generic_identity(self):
            with self.assertRaises(ValueError): make(dict(self.row,identity=dict(self.i,serial='0000')))
        def test_transport_tamper(self):
            with self.assertRaises(ValueError): validate(dict(self.value(),status='error'))
        def test_wrong_schema(self):
            with self.assertRaises(ValueError): validate(self.reseal(dict(self.value(),schema=True)))
        def test_extra_field(self):
            with self.assertRaises(ValueError): validate(self.reseal(dict(self.value(),command='mkfs')))
        def test_bad_counter(self):
            for v in (-1,True,2**64,'512'):
                with self.assertRaises(ValueError): validate(self.reseal(dict(self.value(),lost_bytes=v)))
        def test_bad_machine(self):
            with self.assertRaises(ValueError): validate(self.reseal(dict(self.value(),machine='hostname')))
            self.assertIsNone(make(dict(self.row,machine='hostname'))['machine'])
        def test_bad_metadata_path(self):
            with self.assertRaises(ValueError): validate(self.reseal(dict(self.value(),port='/dev/sda')))
            self.assertIsNone(make(dict(self.row,port='/dev/sda'))['port'])
        def test_duplicate_observation(self):
            v=self.value(); v['observations']*=2
            with self.assertRaises(ValueError): validate(self.reseal(v))
        def test_unknown_axis(self):
            with self.assertRaises(ValueError): validate(self.reseal(dict(self.value(),observations=[dict(axis='erase',outcome='positive')])))
        def test_conflicting_outcomes_retained(self):
            self.row['observations'].append(dict(axis='qualification',outcome='negative'))
            self.assertEqual([x['outcome'] for x in self.value()['observations']],['negative','positive'])
        def test_no_evidence(self):
            with self.assertRaises(ValueError): make(dict(self.row,observations=[]))
            self.assertTrue(make(dict(self.row,observations=[],operation_warning=True))['operation_warning'])
        def test_preview_disclaimer(self):
            s=preview(self.value()); self.assertIn('NON AUTHENTIFIÉE',s); self.assertIn('pas l’identité',s)
        def test_local_lookup_ambiguous(self):
            with self.assertRaises(ValueError): local_row(dict(groups=[dict(records=[self.row,self.row])]),self.row['id'])
        def test_local_lookup_unique(self): self.assertEqual(local_row(dict(groups=[dict(records=[self.row])]),self.row['id']),self.row)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    if h is not None and ex is not None:
        class Integration(Tests):
            # Inherit fixture only; run explicit integration methods below.
            def test_integration_positive_warning(self):
                row=normalize(self.value(),'external.json',h); self.assertEqual(row['group'],h.identity_key(self.i)); self.assertEqual(row['observations'][0]['outcome'],'warning'); self.assertEqual(row['observations'][0]['declared_outcome'],'positive')
            def test_integration_native_negative_survives(self):
                row=normalize(self.value(),'external.json',h); native=dict(row,id='d'*32,observations=[dict(axis='stability',outcome='negative',text='native')],provenance='archive locale utilisateur')
                groups,unassigned=h.group_rows([row,native]); a=h.selection_assessment(dict(groups=groups,unassigned=unassigned,errors=[]),self.i,'create'); self.assertTrue(a['blocked'])
            def test_integration_import_idempotent_and_variants(self):
                with tempfile.TemporaryDirectory() as td,patch.object(ex,'require_user'):
                    root=Path(td); v=self.value(); p,created=ex.import_result(root,v); self.assertTrue(created); self.assertFalse(ex.import_result(root,v)[1]); self.assertEqual(ex.read_json(p),v)
                    self.row['observations'].append(dict(axis='qualification',outcome='negative')); self.row['fingerprint']='e'*64
                    ex.import_result(root,self.value()); hist=h.load_history(root); g=hist['groups'][0]
                    self.assertEqual(g['record_count'],2); self.assertTrue(g['archive_conflict']); self.assertEqual(g['negative_records'],1); self.assertTrue(h.selection_assessment(hist,self.i,'create')['blocked']); self.assertFalse(h.selection_assessment(hist,self.i,'verify')['blocked'])
                    self.assertFalse((root/'Rapports').exists())
            def test_integration_export_idempotent_and_conflict(self):
                with tempfile.TemporaryDirectory() as td,patch.object(ex,'require_user'):
                    root=Path(td); p,created=export_record(root,self.row,ex); self.assertTrue(created); self.assertFalse(export_record(root,self.row,ex)[1]); p.write_text('{}')
                    with self.assertRaises(ValueError): export_record(root,self.row,ex)
                    self.assertEqual(p.read_text(),'{}')
            def test_integration_different_support(self):
                row=normalize(self.value(),'a',h); groups,unassigned=h.group_rows([row]); a=h.selection_assessment(dict(groups=groups,unassigned=unassigned,errors=[]),dict(self.i,serial='B',usb_serial='C'),'create'); self.assertFalse(a['matched']); self.assertFalse(a['blocked'])
            def test_integration_preview_and_normalize(self):
                v=self.value(); self.assertIn('QUALIFICATION EXTERNE',ex.preview(v)); self.assertEqual(h.normalize_import(v,'a')['declared_kind'],'integrite-f3')
            def test_integration_import_cannot_write_protected(self):
                with tempfile.TemporaryDirectory() as td,patch.object(ex,'require_user'):
                    root=Path(td); ex.import_result(root,self.value()); hist=h.protected_history(root,owner=__import__('os').getuid()); self.assertEqual(hist['groups'],[])
        suite.addTests(unittest.TestSuite(Integration(n) for n in dir(Integration) if n.startswith('test_integration_')))
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

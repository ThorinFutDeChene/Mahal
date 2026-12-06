"""Mahal quick capacity test, GPL-3.0-only.

Audited F3 8/9 output and no-reset protocol. The privileged supervisor supplies
an exclusive O_DIRECT descriptor and the existing launch lock; F3 runs as the
normal user and can only acquire its target through a duplicate of that fd.
No capacity estimate certifies integrity, durability or bootability.
"""
import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import tempfile
import time

MAX_OUTPUT = 65536
MAX_SECONDS = 7200
SUPPORTED = {'8.0', '9.0'}
MAGIC = '/proc/self/status/mahal-pinned-disk'
MARK = b'MAHAL_FD_BOUND_V1\n'
LABELS = {'no_capacity_deficit': 'Aucune capacité falsifiée détectée par F3probe',
          'capacity_deficit': 'Capacité utilisable estimée inférieure à la capacité annoncée',
          'damaged': 'Support déclaré endommagé par F3probe',
          'inconclusive': 'Contrôle rapide non concluant'}
LIMITS = ['Test destructif par échantillonnage algorithmique F3 ; le contenu et les partitions peuvent être perdus.',
          'Capacité logique estimée, pas de contrôle exhaustif des adresses ni de certification des cellules NAND.',
          'Les valeurs de cache et Module sont des estimations F3, pas une capacité utilisable supplémentaire.',
          'Aucun reset USB ni reconnexion physique ; caches internes non garantis invalidés.',
          'Compteurs de blocs cumulés, pas une couverture unique ni un débit de copie soutenu.',
          'Aucune réparation, aucun f3fix, aucun formatage automatique ; aucun feu vert de déploiement.']


def one(text, pattern):
    matches = re.findall(pattern, text, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError('Sortie F3probe incomplète ou ambiguë : ' + pattern[:48])
    return matches[0]


def uint(s):
    if not isinstance(s, str) or not re.fullmatch(r'[0-9]{1,20}', s) or int(s) >= 2**64:
        raise ValueError('Compteur F3probe invalide.')
    return int(s)


def version_from_output(output):
    v = one(output, r'^F3 [Pp]robe ([0-9]+\.[0-9]+)\s*$')
    if v not in SUPPORTED:
        raise ValueError('Version F3probe non prise en charge : ' + v + ' (8.0 et 9.0 validées pour ce protocole).')
    return v


def parse_output(output, capacity, *, sector=None, returncode=None, expected_version=None, target=None):
    """Strict grammar for complete English F3 8/9 output. No path is executed.

    returncode=None describes an external log, not a confirmed native result.
    Count blocks using F3's explicitly printed logical block order (labelled
    Physical block size in F3 8/9), not the rounded GB values or Module.
    """
    if not isinstance(output,str) or len(output.encode('utf-8')) > MAX_OUTPUT or any(ord(c)<32 and c not in '\r\n\t' for c in output):
        raise ValueError('Sortie F3probe non valide ou trop longue.')
    if type(capacity) is not int or not 0 < capacity < 2**64:
        raise ValueError('Capacité annoncée non valide.')
    output=output.replace('\r\n','\n')
    v=version_from_output(output)
    if expected_version is not None and v!=expected_version:
        raise ValueError('Version du résultat différente de la version détectée.')
    one(output,r'^Device geometry:\s*$')
    u=uint(one(output,r'^\s*\*Usable\* size:[^\n]*?\(([0-9]+) (?:blocks|sectors)\)\s*$'))
    a=uint(one(output,r'^\s*Announced size:[^\n]*?\(([0-9]+) (?:blocks|sectors)\)\s*$'))
    order=uint(one(output,r'^\s*Physical block size:[^\n]*?\(2\^([0-9]+) Bytes\)\s*$'))
    module=uint(one(output,r'^\s*Module:[^\n]*?\(2\^([0-9]+) Bytes\)\s*$'))
    cache,reset=one(output,r'^\s*Approximate cache size:[^\n]*?\(([0-9]+) blocks\), need-reset=(yes|no)\s*$')
    if order not in (9,12) or module>63 or (sector is not None and sector != 2**order):
        raise ValueError('Taille de bloc F3probe non compatible avec la géométrie vérifiée.')
    block=2**order; cache=uint(cache)
    if a==0 or u>a or a*block!=capacity or cache*block>=2**64:
        raise ValueError('Compteurs de capacité F3probe incohérents avec le support.')
    news,device,verdict_text=one(output,r'^(Good news|Bad news): The device [`\']([^\n\']+)\' (is the real thing|is damaged|is a counterfeit of type (?:limbo|wraparound|chain))\s*$')
    if (news=='Good news') != (verdict_text=='is the real thing'):
        raise ValueError('Annonce F3probe contradictoire.')
    if target is not None and device!=target:
        raise ValueError('Le résultat ne désigne pas le descripteur attendu.')
    # Reject conflicting news lines, even if a second one has unknown wording.
    if len(re.findall(r'^(?:Good news|Bad news):',output,re.M))!=1:
        raise ValueError('Verdicts F3probe contradictoires.')
    if verdict_text=='is the real thing' and u==a:
        verdict,expected_rc='no_capacity_deficit',0
    elif verdict_text=='is damaged' and u==0:
        verdict,expected_rc='damaged',101
    elif verdict_text.startswith('is a counterfeit of type ') and 0<u<a:
        verdict='capacity_deficit'; expected_rc={'limbo':102,'wraparound':103,'chain':104}[verdict_text.split()[-1]]
    else:
        raise ValueError('Verdict F3probe incompatible avec les compteurs.')
    # F3 8/9 report_ops counts blocks, including repeated accesses. Keep the
    # original durations; do not pretend the count is unique covered sectors.
    duration=one(output,r'^Probe time: ([^\r\n]+)$').strip()
    ops={}
    for name in ('Read','Write','Reset'):
        p=r'^\s*'+name+r': ([^\r\n/]+) / ([0-9]+) = ([^\r\n]+)$'
        elapsed,count,avg=one(output,p)
        n=uint(count)
        if name!='Reset' and (not n or n*block>=2**64):
            raise ValueError('Compteur E/S F3probe incohérent.')
        ops[name.lower()]=dict(count=n,total_time=elapsed.strip(),average_time=avg.strip(),
                                cumulative_bytes=n*block if name!='Reset' else None)
    if returncode is not None and (type(returncode) is not int or returncode!=expected_rc):
        raise ValueError('Code retour F3probe incompatible avec le verdict et les compteurs.')
    if target is not None and (re.search(r'^WARNING: device .*moved to',output,re.M) or 'recovering blocks...' in output):
        raise ValueError('Protocole sans reset/destructif non confirmé.')
    return dict(tool_version=v,verdict=verdict,expected_returncode=expected_rc,returncode_confirmed=returncode is not None,
                announced_blocks=a,usable_blocks=u,block_bytes=block,announced_bytes=a*block,usable_bytes=u*block,
                module_order=module,module_bytes=2**module,cache_blocks=cache,cache_estimate_bytes=cache*block,
                need_reset=reset,probe_time_text=duration,operations=ops,reported_device=device,
                capacity_type=verdict_text.split()[-1] if verdict=='capacity_deficit' else verdict)


def checked_tool(candidates):
    for name in candidates:
        p=Path(name)
        try:
            real=p.resolve(strict=True); s=real.stat()
            if stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode & 0o6022 and os.access(real,os.X_OK):
                return str(p)
        except OSError:
            pass
    raise RuntimeError('Outil système absent ou non sûr : '+candidates[0])


def prerequisites():
    probe=checked_tool(('/usr/bin/f3probe','/usr/sbin/f3probe'))
    compiler=checked_tool(('/usr/bin/cc','/usr/bin/gcc'))
    source=Path(__file__).with_name('f3probe_fd.c')
    s=source.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
        raise RuntimeError('Source de l’adaptateur F3 non protégée.')
    return probe,compiler,source


def command(probe,version):
    if version not in SUPPORTED:
        raise ValueError('Version F3probe non validée.')
    return [probe,'--destructive','--time-ops','--reset-type=2',MAGIC]


def tool_env():
    return dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',LANG='C',HOME=str(Path.home()))


def package_version(env):
    try:
        r=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Version}','f3'],env=env,stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=True)
        return r.stdout.decode('utf-8','replace')[:128].strip() or None
    except (OSError,subprocess.SubprocessError):
        return None


def collect(proc, check, emit, *, limit=MAX_OUTPUT, timeout=MAX_SECONDS):
    """Keep the parent's lock until F3 has exited, including cancellation.
    No unbounded captured stdout and no fabricated percentages.
    """
    start=time.monotonic(); last=-1.; stopped=None; stopping=None; output=bytearray(); truncated=False
    fd=proc.stdout.fileno(); os.set_blocking(fd,False)
    eof=False
    try:
        while proc.poll() is None or not eof:
            now=time.monotonic()
            if stopped is None:
                try:
                    check()
                    if now-start>=timeout:
                        raise RuntimeError('Durée maximale préventive de 2 h atteinte.')
                except Exception as exc:
                    stopped=str(exc) or type(exc).__name__
                    stopping=now
                    with contextlib.suppress(ProcessLookupError): proc.terminate()
            elif proc.poll() is None and now-stopping>=5:
                with contextlib.suppress(ProcessLookupError): proc.kill()
            if not eof:
                readable,_,_=select.select([fd],[],[],.2)
                if readable:
                    try: data=os.read(fd,8192)
                    except BlockingIOError: data=None
                    if data==b'': eof=True
                    elif data:
                        room=max(0,limit-len(output)); output.extend(data[:room])
                        if len(data)>room:
                            truncated=True
                            if stopped is None:
                                stopped='Sortie F3probe trop volumineuse ; contrôle interrompu.'; stopping=now
                                with contextlib.suppress(ProcessLookupError): proc.terminate()
            else:
                time.sleep(.2)
            if now-last>=1:
                emit('probe',int(now-start),0,None,('Arrêt demandé ; attente du processus F3 et de la synchronisation.' if stopped else
                       'F3probe en cours — durée écoulée '+str(int(now-start))+' s ; progression non estimable.'))
                last=now
        return proc.wait(),bytes(output),truncated,stopped,max(0.,time.monotonic()-start)
    finally:
        # Never release the lock while the native writer can still execute.
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError): proc.kill()
            proc.wait()


def run(engine, expected, fd, lock_fd, emit):
    """Called exclusively by the unprivileged raw worker."""
    if os.getuid()==0 or os.geteuid()==0:
        raise RuntimeError('F3probe Mahal doit fonctionner sans droits root.')
    if not fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_DIRECT:
        raise RuntimeError('Descripteur O_DIRECT obligatoire.')
    raw=engine.load_raw_integrity(); user=engine.pwd.getpwuid(os.getuid()).pw_name
    capacity,sector=raw.geometry(fd,expected)
    disk=raw.check_target(engine,expected,user)
    support=engine.support_metadata(disk)
    diag=engine.load_diagnostics(); usb=diag.usb_details(diag.block_sysfs(disk['kname']))
    r=dict(schema=2,profile='f3probe',status='error',verdict='inconclusive',integrity=None,
           disk=expected,support=support,usb=usb,environment=dict(kernel=os.uname().release,machine=engine.history_machine()),
           mahal_version=engine.VERSION,timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),
           volume=dict(filesystem=None,capacity_bytes=capacity),announced_bytes=capacity,sector_bytes=sector,
           method='F3probe destructif, sans reset USB, descripteur bloc exclusif O_DIRECT dupliqué',
           limitations=list(LIMITS),error=None,returncode=None,raw_output='',output_complete=False,
           descriptor_bound=False,probe_started=False,sync_ok=None,package_version=None,tool_version=None)
    monitor=engine.BatteryMonitor(on_event=lambda e: engine.load_benchmark().emit_json(dict(event='power',power=e))); stop=False; battery=None; last_check=0.; began=time.monotonic()
    def stop_signal(*_):
        nonlocal stop
        stop=True
    signal.signal(signal.SIGTERM,stop_signal);signal.signal(signal.SIGINT,stop_signal)
    def check(force=False):
        nonlocal battery,stop,last_check
        reading=monitor.poll(force=force)
        if reading is not None:
            battery=reading; raise raw.Stop('Batterie critique : arrêt du test F3probe.')
        if not stop and not os.isatty(0) and select.select([0],[],[],0)[0]:
            os.read(0,128);stop=True
        if stop:
            raise raw.Stop('Annulation demandée ; le contenu du support peut être détruit.')
        now=time.monotonic()
        if force or now-last_check>=1:
            raw.geometry(fd,expected);raw.check_target(engine,expected,user);last_check=now
    try:
        check(True)
        probe,cc,source=prerequisites();env=tool_env()
        r['package_version']=package_version(env)
        info=subprocess.run([probe,'--version'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                            env=env,check=True,timeout=10).stdout.decode('utf-8','replace')
        r['version_output']=info[:4096];version=version_from_output(info);r['tool_version']=version
        # No privileged compilation, no write access to the selected disk from
        # the compiler, and no library installed system-wide or run as root.
        with tempfile.TemporaryDirectory(prefix='mahal-f3probe-',dir='/tmp') as tmp:
            bridge=Path(tmp)/'fd.so'
            emit('probe',0,0,None,'Préparation de l’adaptateur F3probe non privilégié…')
            comp=subprocess.run([cc,'-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(bridge),str(source)],
                                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=env,timeout=60)
            if comp.returncode:
                raise RuntimeError('Compilation de l’adaptateur impossible : '+comp.stdout.decode('utf-8','replace')[-4096:])
            check(True)
            major,minor=expected['major_minor'].split(':')
            child_env=dict(env,LD_PRELOAD=str(bridge),MAHAL_PROBE_FD=str(fd),MAHAL_PROBE_SEQ=str(expected['diskseq']),
                           MAHAL_PROBE_SIZE=str(capacity),MAHAL_PROBE_MAJOR=major,MAHAL_PROBE_MINOR=minor,MAHAL_PROBE_PARENT=str(os.getpid()))
            r['command_protocol']='f3probe --destructive --time-ops --reset-type=2 (descripteur exclusif, nom fictif)'
            r['probe_started']=True
            with subprocess.Popen(command(probe,version),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                  env=child_env,pass_fds=(fd,lock_fd),start_new_session=True) as proc:
                rc,data,truncated,reason,seconds=collect(proc,check,emit)
            r['tool_output_original']=engine.load_tool_output().inline_bytes(data,truncated=truncated,returncode=rc)
            clean=data.replace(MARK,b'')
            try:
                text=clean.decode('utf-8'); encoding_ok=True
            except UnicodeDecodeError:
                text=clean.decode('utf-8','replace'); encoding_ok=False
            r.update(returncode=rc,elapsed_probe_seconds=seconds,descriptor_bound=data.count(MARK)==1,
                     raw_output=text,output_complete=not truncated and encoding_ok)
            if reason:
                raise raw.Stop(reason) if stop or battery is not None else RuntimeError(reason)
            if not r['output_complete'] or not r['descriptor_bound']:
                raise RuntimeError('Sortie incomplète ou utilisation du descripteur non confirmée.')
            check(True)
            parsed=parse_output(r['raw_output'],capacity,sector=sector,returncode=rc,expected_version=version,target=MAGIC)
            r['capacity_result']=parsed
    except raw.Stop as exc:
        r.update(status='interrupted' if battery is not None else 'cancelled',error=str(exc))
    except Exception as exc:
        r.update(status='error',error=str(exc))
    finally:
        if r['probe_started']:
            emit('probe',0,0,None,'Synchronisation ciblée du descripteur avant libération…')
            start=time.monotonic()
            try:
                os.fsync(fd);raw.geometry(fd,expected);raw.check_target(engine,expected,user)
                r['sync_ok']=True
            except Exception as exc:
                r.update(sync_ok=False,status='error',error=(r['error'] or '')+' | Synchronisation ou identité finale non validée : '+str(exc))
            r['sync_seconds']=time.monotonic()-start
        r.update(monitor.audit())
        if battery is not None: r['battery_stop']=battery
        if r.get('capacity_result') and r['sync_ok'] is True and not r['error']:
            verdict=r['capacity_result']['verdict']
            r.update(verdict=verdict,status='success' if verdict=='no_capacity_deficit' else 'error')
        r['elapsed_seconds']=time.monotonic()-began
        try: r['kernel']=diag.kernel_events(disk,usb)
        except Exception as exc: r['kernel']=dict(status='unavailable',detail=str(exc),events=[])
    return r


def capacity_text(n):
    if type(n) is not int: return 'non établie'
    return f'{n:,} octets — {n/1e9:.2f} Go / {n/2**30:.3f} Gio'.replace(',',' ')


def summary(r):
    p=r.get('capacity_result') or {}
    lines=['F3probe — estimation rapide DESTRUCTIVE (pas une qualification complète)',
           'Résultat : '+LABELS.get(r.get('verdict'),LABELS['inconclusive']),
           'Version F3 : '+str(r.get('tool_version') or 'non confirmée')+' ; paquet : '+str(r.get('package_version') or 'non renseigné'),
           'Capacité annoncée : '+capacity_text(r.get('announced_bytes')),
           'Capacité utilisable estimée : '+capacity_text(p.get('usable_bytes')),
           'Code retour : '+str(r.get('returncode'))+' ; durée mesurée : '+str(round(r.get('elapsed_probe_seconds',0),2))+' s']
    if p:
        lines += [f"Blocs F3 : {p['usable_blocks']} / {p['announced_blocks']} × {p['block_bytes']} octets",
                  'Module (paramètre F3 distinct) : 2^'+str(p['module_order'])+' octets',
                  'Cache estimé : '+capacity_text(p['cache_estimate_bytes'])+' ; need-reset='+p['need_reset'],
                  'E/S cumulées : lecture '+capacity_text(p['operations']['read']['cumulative_bytes'])+' ; écriture '+capacity_text(p['operations']['write']['cumulative_bytes'])]
    if r.get('error'):lines.append(r['error'])
    lines += ['La sortie originale figure dans le rapport JSON. Aucun f3fix ni formatage automatique.',
              'Une réussite de capacité ne lève aucune alerte historique. L’intégrité, la stabilité et le démarrage restent distincts.']
    return '\n'.join(lines)


def fixture(*, blocks=491520000, usable=None, order=9, version='9.0', verdict='good', target=MAGIC):
    """Synthetic, non-customer test output, no real device name."""
    u=blocks if usable is None else usable
    news={'good':"Good news: The device `%s' is the real thing",'damaged':"Bad news: The device `%s' is damaged",
          'limbo':"Bad news: The device `%s' is a counterfeit of type limbo",'wraparound':"Bad news: The device `%s' is a counterfeit of type wraparound",
          'chain':"Bad news: The device `%s' is a counterfeit of type chain"}[verdict] % target
    return f'''F3 probe {version}
Copyright (C) F3 synthetic test

{news}

Device geometry:
             *Usable* size: 234.38 GB ({u} blocks)
            Announced size: 234.38 GB ({blocks} blocks)
                    Module: 256.00 GB (2^38 Bytes)
    Approximate cache size: 0.00 Byte (0 blocks), need-reset=no
       Physical block size: 512.00 Byte (2^{order} Bytes)

Probe time: 2'17"
 Operation: total time / count = avg time
      Read: 1'13" / 4100000 = 17us
     Write: 1'04" / 4000000 = 16us
     Reset: 1us / 1 = 1us
'''


def self_test(history=None):
    import unittest
    import sys
    import copy
    from unittest.mock import Mock, patch
    module=sys.modules[__name__]
    class Tests(unittest.TestCase):
        cap=491520000*512
        def parse(self,text=None,rc=0,**kw):
            args=dict(sector=512,returncode=rc,expected_version='9.0',target=MAGIC);args.update(kw)
            return parse_output(fixture() if text is None else text,self.cap,**args)
        def test_exact_capacity_and_units(self):
            p=self.parse();self.assertEqual(p['announced_bytes'],251658240000);self.assertEqual(p['usable_bytes'],self.cap)
            self.assertEqual(p['usable_bytes']/2**30,234.375);self.assertIn('251.66 Go / 234.375 Gio',capacity_text(self.cap))
        def test_module_distinct_from_usable(self):
            p=self.parse();self.assertEqual(p['module_bytes'],2**38);self.assertNotEqual(p['usable_bytes'],p['module_bytes'])
        def test_counts_are_cumulative_not_coverage(self):
            p=self.parse();self.assertEqual(p['operations']['read']['cumulative_bytes'],4100000*512);self.assertEqual(p['operations']['reset']['count'],1)
            self.assertNotIn('coverage_fraction',p);self.assertEqual(p['probe_time_text'],"2'17\"")
        def test_limbo(self):self.assertEqual(self.parse(fixture(usable=4096,verdict='limbo'),102)['verdict'],'capacity_deficit')
        def test_wraparound(self):self.assertEqual(self.parse(fixture(usable=4096,verdict='wraparound'),103)['capacity_type'],'wraparound')
        def test_chain(self):self.assertEqual(self.parse(fixture(usable=4096,verdict='chain'),104)['capacity_type'],'chain')
        def test_damaged(self):self.assertEqual(self.parse(fixture(usable=0,verdict='damaged'),101)['verdict'],'damaged')
        def test_code_zero_not_enough(self):
            for s in ('','F3 probe 9.0\n',fixture(usable=4096),fixture(usable=4096,verdict='limbo')):
                with self.assertRaises(ValueError):self.parse(s)
        def test_conflicting_prefix(self):
            with self.assertRaises(ValueError):self.parse(fixture().replace('Good news:','Bad news:'))
        def test_conflicting_lines(self):
            with self.assertRaises(ValueError):self.parse(fixture()+"Bad news: The device `/dev/other' is damaged\n")
        def test_nonzero_for_good_is_inconclusive(self):
            for rc in (1,101,-15):
                with self.assertRaises(ValueError):self.parse(rc=rc)
        def test_wrong_counter(self):
            with self.assertRaises(ValueError):self.parse(fixture(blocks=491520001))
        def test_usable_larger(self):
            with self.assertRaises(ValueError):self.parse(fixture(usable=491520001))
        def test_sector_mismatch(self):
            with self.assertRaises(ValueError):self.parse(fixture(order=12))
        def test_4096_block_geometry(self):
            p=parse_output(fixture(blocks=8192,order=12),8192*4096,sector=4096,returncode=0)
            self.assertEqual(p['usable_bytes'],33554432)
        def test_duplicate_geometry(self):
            with self.assertRaises(ValueError):self.parse(fixture()+'Announced size: 1 GB (1 blocks)\n')
        def test_incomplete_ops(self):
            with self.assertRaises(ValueError):self.parse(fixture().split('     Write:')[0])
        def test_wrong_target(self):
            with self.assertRaises(ValueError):self.parse(fixture(target='/dev/not-the-selected-device'))
        def test_reset_or_recovery_refused(self):
            for extra in ('WARNING: device `a\' moved to `b\' due to the resets\n','Probe finished, recovering blocks... Done\n'):
                with self.assertRaises(ValueError):self.parse(fixture()+extra)
        def test_unsupported_version(self):
            with self.assertRaises(ValueError):self.parse(fixture(version='10.0'))
            with self.assertRaises(ValueError):command('/usr/bin/f3probe','10.0')
        def test_8_version(self):self.assertEqual(self.parse(fixture(version='8.0'),expected_version='8.0')['tool_version'],'8.0')
        def test_native_command_has_no_user_device_path(self):
            self.assertEqual(command('/usr/bin/f3probe','9.0'),['/usr/bin/f3probe','--destructive','--time-ops','--reset-type=2',MAGIC]);self.assertNotIn('/dev/sda',command('/usr/bin/f3probe','9.0'))
        def test_external_missing_code_is_declared(self):
            p=parse_output(fixture(target='/dev/external'),self.cap)
            self.assertFalse(p['returncode_confirmed']);self.assertEqual(p['verdict'],'no_capacity_deficit')
        def test_oversize_and_control(self):
            for s in (fixture()+'x'*MAX_OUTPUT,fixture()+'\x00'):
                with self.assertRaises(ValueError):self.parse(s)
        def test_collect_complete_and_marker(self):
            script='import os;os.write(1,b"MAHAL_FD_BOUND_V1\\nabc\\n")'
            with subprocess.Popen([sys.executable,'-c',script],stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as p:
                rc,data,truncated,reason,seconds=collect(p,lambda:None,lambda *a:None)
            self.assertEqual((rc,data,truncated,reason),(0,MARK+b'abc\n',False,None));self.assertGreaterEqual(seconds,0)
        def test_collect_cancellation(self):
            with subprocess.Popen([sys.executable,'-c','import time;time.sleep(10)'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as p:
                rc,data,truncated,reason,seconds=collect(p,Mock(side_effect=RuntimeError('stop')),lambda *a:None)
            self.assertNotEqual(rc,0);self.assertEqual(reason,'stop');self.assertIsNotNone(p.poll())
        def test_collect_bounded(self):
            with subprocess.Popen([sys.executable,'-c','import os;os.write(1,b"x"*4096)'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as p:
                rc,data,truncated,reason,seconds=collect(p,lambda:None,lambda *a:None,limit=32)
            self.assertTrue(truncated);self.assertEqual(len(data),32);self.assertIsNotNone(reason)
        def test_summary_does_not_execute_or_certify(self):
            text=summary(dict(verdict='no_capacity_deficit',capacity_result=self.parse(),announced_bytes=self.cap))
            self.assertIn('ne lève aucune alerte',text);self.assertIn('251.66 Go',text)
        def test_bridge_compiles_if_compiler_available(self):
            if not Path('/usr/bin/cc').exists():self.skipTest('compilateur optionnel absent')
            with tempfile.TemporaryDirectory() as td:
                lib=Path(td)/'fd.so';source=Path(__file__).with_name('f3probe_fd.c')
                subprocess.run(['/usr/bin/cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(lib),str(source)],check=True,timeout=60)
                self.assertGreater(lib.stat().st_size,0)
                # Even a writable regular FD cannot be used as a block device.
                # Root is also refused by the constructor. This test never opens
                # a physical block device, nor does it call F3probe.
                regular=Path(td)/'file';regular.write_bytes(b'unchanged')
                with regular.open('r+b') as f:
                    env=dict(tool_env(),LD_PRELOAD=str(lib),MAHAL_PROBE_FD=str(f.fileno()),MAHAL_PROBE_SEQ='1',MAHAL_PROBE_SIZE='9',
                             MAHAL_PROBE_MAJOR='1',MAHAL_PROBE_MINOR='1',MAHAL_PROBE_PARENT=str(os.getpid()))
                    r=subprocess.run(['/usr/bin/true'],env=env,pass_fds=(f.fileno(),),timeout=10)
                self.assertEqual(r.returncode,125);self.assertEqual(regular.read_bytes(),b'unchanged')
        def test_history_capacity_does_not_clear_stability(self):
            if history is None:self.skipTest('module historique non fourni')
            i=dict(model='USB test',capacity_bytes=self.cap,serial='SERIAL-TEST-1',usb_serial='USB-TEST-1',vid='1234',pid='5678')
            p=dict(schema=2,profile='f3probe',status='success',verdict='no_capacity_deficit',announced_bytes=self.cap,sector_bytes=512,
                   support=i,tool_version='9.0',returncode=0,raw_output=fixture(),output_complete=True,descriptor_bound=True,sync_ok=True,probe_started=True,
                   capacity_result=self.parse())
            rec=dict(id='a'*32,kind='capacite-f3probe',status='success',started=100,detail=p)
            row=history.normalize(rec,'new');self.assertEqual(row['observations'][0]['axis'],'capacity');self.assertEqual(row['observations'][0]['outcome'],'positive')
            prev=copy.deepcopy(row);prev.update(id='b'*32,date=50,kind='verification',observations=[dict(axis='stability',outcome='negative',text='Instabilité historique')])
            groups,unassigned=history.group_rows([row,prev]);a=history.selection_assessment(dict(groups=groups,unassigned=unassigned),i,'create')
            self.assertTrue(a['blocked']);self.assertEqual(a['counts']['capacity']['positive'],1);self.assertEqual(a['counts']['stability']['negative'],1)
        def test_history_failed_sync_not_positive(self):
            if history is None:self.skipTest('module historique non fourni')
            i=dict(model='USB test',capacity_bytes=self.cap,serial='SERIAL-TEST-1',usb_serial='USB-TEST-1',vid='1234',pid='5678')
            p=dict(profile='f3probe',status='success',verdict='no_capacity_deficit',announced_bytes=self.cap,sector_bytes=512,support=i,
                   tool_version='9.0',returncode=0,raw_output=fixture(),output_complete=True,descriptor_bound=True,sync_ok=False,probe_started=True)
            row=history.normalize(dict(id='b'*32,kind='capacite-f3probe',status='success',started=100,detail=p),'x')
            self.assertFalse(any(o['outcome']=='positive' for o in row['observations']))
        def test_history_capacity_deficit_blocks_only_deployment(self):
            if history is None:self.skipTest('module historique non fourni')
            i=dict(model='USB test',capacity_bytes=self.cap,serial='SERIAL-TEST-1',usb_serial='USB-TEST-1',vid='1234',pid='5678')
            output=fixture(usable=1234,verdict='limbo')
            p=dict(profile='f3probe',status='error',verdict='capacity_deficit',announced_bytes=self.cap,sector_bytes=512,support=i,
                   tool_version='9.0',returncode=102,raw_output=output,output_complete=True,descriptor_bound=True,sync_ok=True,probe_started=True,
                   capacity_result=self.parse(output,102))
            row=history.normalize(dict(id='c'*32,kind='capacite-f3probe',status='error',started=100,detail=p),'x')
            groups,unassigned=history.group_rows([row]);h=dict(groups=groups,unassigned=unassigned)
            self.assertTrue(history.selection_assessment(h,i,'resume')['blocked']);self.assertFalse(history.selection_assessment(h,i,'raw')['blocked'])
        def test_external_note_is_warning_not_positive(self):
            if history is None:self.skipTest('module historique non fourni')
            i=dict(model='USB test',capacity_bytes=self.cap,serial='SERIAL-TEST-1',usb_serial='USB-TEST-1',vid='1234',pid='5678')
            v=history.load_exchange().make_note(i,fixture(target='/dev/external'),100)
            row=history.normalize_import(v,'note');self.assertEqual(row['capacity_result']['usable_bytes'],self.cap)
            self.assertFalse(any(o['outcome']=='positive' for o in row['observations']))
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


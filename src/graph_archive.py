"""Read-only visualization of Mahal's existing block telemetry (GPL-3.0-only).

No new USB measurements, privilege elevation or interpretation as flash speed.
All PNGs are user archives; rendering failure never changes an operation verdict.
"""
import bisect
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
from collections import namedtuple

MAX_BYTES = 64 * 2**20
MAX_LINE = 65536
MAX_SAMPLES = 120000
MAX_RECORDS = 240000  # All lines, including invalid records and kernel events.
TAIL_BYTES = 1024 * 1024
# Each sample's values are interval measurements (not instantaneous rates).
METRICS = (
    ('Débits bloc', 'Mio/s', ('read_Bps','write_Bps'), 2**20, ('Lecture','Écriture')),
    ('Latence moyenne par intervalle', 'ms', ('read_latency_ms','write_latency_ms'), 1, ('Lecture','Écriture')),
    ('Opérations terminées', 'IOPS', ('read_iops','write_iops'), 1, ('Lecture','Écriture')),
    ('Occupation estimée du disque', '%', ('busy_percent',), 1, ('Occupation',)),
    ('File de requêtes', 'requêtes', ('average_queue','in_flight'), 1, ('Moyenne','En vol')),
)
KEYS=tuple(dict.fromkeys(k for _,_,keys,_,_ in METRICS for k in keys))
INDEX={k:i for i,k in enumerate(KEYS)}
COLORS=((.10,.35,.72),(.82,.34,.06))
PHASES={'prepare':'Préparation','copy':'Copie','verify':'Vérification','resume_check':'Reprise',
        'raw_preflight':'Source RAW','sync_final':'Sync finale','sync_periodic':'Sync périodique','fat_check':'FSCK',
        'eject':'Éjection','repair':'Réparation','finished':'Fin','unknown':'Inconnue'}
Point=namedtuple('Point','elapsed phase paused interval values gap warning')
Series=namedtuple('Series','points markers partial issues digest size tail')


def number(v, limit=1e15):
    if type(v) not in (int,float): return None
    try: return float(v) if math.isfinite(v) and 0<=v<=limit else None
    except (ValueError,OverflowError): return None


def phase(v):
    return v if isinstance(v,str) and re.fullmatch(r'[a-zA-Z0-9_:-]{1,48}',v) else 'unknown'


def read_series(path, *, tail=False):
    """Snapshot a finite prefix. In tail mode intentionally omit older samples.

    Invalid/missing samples break lines; a partial last line is never parsed.
    Full mode refuses oversized data rather than presenting a partial prefix as
    a complete session. Kernel markers represent reception, not exact event time.
    """
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode): raise ValueError('Journal non ordinaire.')
        if not tail and st.st_size>MAX_BYTES: raise ValueError('Session supérieure à 64 Mio ; PNG global indisponible, JSONL conservé.')
        offset=max(0,st.st_size-TAIL_BYTES) if tail else 0
        f.seek(offset); raw=f.read(st.st_size-offset)
        if len(raw)!=st.st_size-offset: raise ValueError('Journal modifie pendant la lecture.')
        after=os.fstat(f.fileno())
        if after.st_size<st.st_size or (after.st_size==st.st_size and after.st_mtime_ns!=st.st_mtime_ns):
            raise ValueError('Journal modifie pendant la lecture.')
    digest=hashlib.sha256(raw).hexdigest()
    if offset:
        _,sep,raw=raw.partition(b'\n')
        if not sep: raw=b''
    points=[]; markers=[]; issues=0; gap=True; last=None
    # Do not materialize millions of empty/malformed lines as a Python list.
    # Iteration over the bounded snapshot also limits pathological event logs.
    for index,line in enumerate(io.BytesIO(raw),1):
        if index>MAX_RECORDS:
            raise RuntimeError('Session supérieure à 240 000 lignes ; PNG global indisponible, JSONL conservé.')
        if not line.endswith(b'\n'):
            issues+=1; break
        line=line[:-1]
        try:
            if len(line)>MAX_LINE: raise ValueError('Ligne trop longue.')
            r=json.loads(line)
            if not isinstance(r,dict): raise ValueError('Objet attendu.')
            if r.get('type')=='kernel':
                if last is not None:
                    if markers and markers[-1][0]==last: markers[-1]=(last,markers[-1][1]+1)
                    else: markers.append((last,1))
                else: issues+=1
                continue
            if r.get('type')!='sample': raise ValueError('Type inconnu.')
            t=number(r.get('elapsed'),1e9)
            if t is None or (last is not None and t<=last): raise ValueError('Temps invalide.')
            if len(points)>=MAX_SAMPLES: raise RuntimeError('Session supérieure à 120 000 relevés ; PNG global indisponible, JSONL conservé.')
            p=phase(r.get('phase')); paused=r.get('paused') is True
            v=r.get('values') if r.get('status')=='ok' else None
            v=v if isinstance(v,dict) else {}
            values=tuple(number(v.get(k),100 if k=='busy_percent' else 1e15) for k in KEYS)
            interval=phase(r.get('interval_phase'))
            # Older archives can omit interval_phase: do not infer a transition
            # measurement as belonging to either neighboring phase.
            boundary=gap or last is None or t-last>5 or interval=='transition'
            if points and (points[-1].phase!=p or points[-1].paused!=paused): boundary=True
            points.append(Point(t,p,paused,interval,values,boundary,bool(r.get('warning'))))
            gap=not any(x is not None for x in values) or interval=='transition'; last=t
        except (ValueError,TypeError,OverflowError,UnicodeError,RecursionError):
            issues+=1; gap=True
    return Series(points,markers,bool(issues or after.st_size!=st.st_size),issues,digest,st.st_size,tail)


def bounds(series, seconds=None, position=1):
    if not series.points: return 0.,1.
    end=series.points[-1].elapsed
    origin=0. if not series.tail or seconds is not None else series.points[0].elapsed
    if seconds is None or end-origin<=seconds: return origin,max(origin+1,end)
    start=origin+(end-origin-seconds)*max(0.,min(1.,position))
    return start,start+seconds


def selected_points(series,start,end):
    # Bisect once over the time axis, then only plot the requested window.
    ts=[p.elapsed for p in series.points]
    return series.points[bisect.bisect_left(ts,start):bisect.bisect_right(ts,end)]


def segments(points,key):
    """Break at invalid measurements, pauses, transitions and clock gaps."""
    i=INDEX[key]; group=[]
    for p in points:
        v=p.values[i]
        if p.gap or v is None:
            if group: yield group; group=[]
        if v is not None: group.append((p.elapsed,v))
    if group: yield group


def envelope(points,start,end,pixels):
    """Retain first/last and extrema within each pixel, in original time order."""
    if len(points)<=4*pixels: return points
    result=[]; bucket=[]; previous=None
    def flush():
        if bucket:
            indices={0,len(bucket)-1,min(range(len(bucket)),key=lambda i:bucket[i][1]),max(range(len(bucket)),key=lambda i:bucket[i][1])}
            result.extend(bucket[i] for i in sorted(indices))
    for point in points:
        key=int((point[0]-start)/max(end-start,.001)*pixels)
        if previous is not None and key!=previous:
            flush(); bucket=[]
        bucket.append(point); previous=key
    flush(); return result


def safe_text(v,limit=100):
    # Cairo toy text cannot accept embedded NUL or surrogate characters.
    return ''.join(c if c.isprintable() else ' ' for c in str(v))[:limit]


def text(cr,x,y,s,size=11,color=(.13,.17,.22)):
    cr.set_source_rgb(*color); cr.select_font_face('Sans'); cr.set_font_size(size)
    cr.move_to(x,y); cr.show_text(safe_text(s,180))


def clock(t):
    t=int(t); h,rest=divmod(t,3600); m,s=divmod(rest,60)
    return f'{h:02d}:{m:02d}:{s:02d}' if h else f'{m:02d}:{s:02d}'


def plot(cr,w,top,height,series,points,start,end,metric):
    title,unit,keys,scale,labels=metric
    left,right=85,w-25; y0,bottom=top+35,top+height-30
    if right<=left or bottom<=y0: return
    def x(t): return left+(t-start)/(end-start)*(right-left)
    values=[p.values[INDEX[k]]/scale for p in points for k in keys if p.values[INDEX[k]] is not None]
    maximum=100 if unit=='%' else max(1,max(values,default=0)*1.10)
    def y(v): return bottom-v/maximum*(bottom-y0)
    text(cr,left,top+15,title+' ('+unit+')',13)
    for n,label in enumerate(labels): text(cr,right-245+n*120,top+15,label,11,COLORS[n])
    cr.save(); cr.rectangle(left,y0,right-left,bottom-y0); cr.clip()
    # Merge adjacent spans before drawing to avoid antialias seams.
    span=None
    def fill_span(span):
        if span is not None:
            kind,t0,t1=span
            cr.set_source_rgb(*((.95,.91,.78) if kind=='pause' else (.86,.92,.89)))
            cr.rectangle(x(t0),y0,x(t1)-x(t0),bottom-y0);cr.fill()
    for a,b in zip(points,points[1:]):
        kind=('pause' if a.paused and b.paused else 'sync' if a.phase==b.phase and a.phase.startswith('sync_') else None) if not b.gap else None
        if span is not None and kind==span[0] and a.elapsed==span[2]:
            span=(kind,span[1],b.elapsed);continue
        fill_span(span);span=(kind,a.elapsed,b.elapsed) if kind else None
    fill_span(span)
    for i in range(5):
        py=y(maximum*i/4); cr.set_source_rgb(.85,.87,.90); cr.set_line_width(1); cr.move_to(left,py); cr.line_to(right,py); cr.stroke()
        px=x(start+(end-start)*i/4); cr.move_to(px,y0); cr.line_to(px,bottom); cr.stroke()
    prior=None; last_label=[-1e9,-1e9]
    for p in points:
        current=(p.phase,p.paused)
        if current!=prior:
            px=x(p.elapsed); cr.set_source_rgb(.45,.48,.52); cr.set_line_width(1); cr.set_dash([3,3]); cr.move_to(px,y0); cr.line_to(px,bottom); cr.stroke(); cr.set_dash([])
            for lane,previous in enumerate(last_label):
                if px-previous>115:
                    text(cr,px+3,y0+12+12*lane,('Pause - ' if p.paused else '')+PHASES.get(p.phase,p.phase),9);last_label[lane]=px;break
            prior=current
        if p.warning:
            px=x(p.elapsed); cr.set_source_rgb(.75,.49,.05); cr.rectangle(px-1,y0+15,2,6); cr.fill()
    for t,count in series.markers:
        if start<=t<=end:
            px=x(t); cr.set_source_rgb(.76,.12,.17); cr.set_line_width(1.3); cr.move_to(px,y0); cr.line_to(px,bottom); cr.stroke()
    for n,key in enumerate(keys):
        cr.set_source_rgb(*COLORS[n]); cr.set_line_width(1.6); cr.set_dash([] if n==0 else [5,3])
        for group in segments(points,key):
            simplified=envelope(group,start,end,max(1,int(right-left)))
            if len(simplified)==1:
                t,v=simplified[0]; cr.arc(x(t),y(v/scale),2,0,2*math.pi); cr.fill(); continue
            cr.move_to(x(simplified[0][0]),y(simplified[0][1]/scale))
            for t,v in simplified[1:]: cr.line_to(x(t),y(v/scale))
            cr.stroke()
        cr.set_dash([])
    if not values: text(cr,left+12,y0+35,'Aucune mesure exploitable',12)
    cr.restore()
    for i in range(5):
        v=maximum*i/4; text(cr,5,y(v)+4,f'{v:.3g}',10)
        t=start+(end-start)*i/4; text(cr,min(x(t)-8,right-30),bottom+16,clock(t),10)


def render(cr,w,h,series,start,end,title,metrics=METRICS,*,status=None):
    cr.set_source_rgb(1,1,1); cr.paint()
    text(cr,20,25,title,17)
    text(cr,20,45,f'{len(series.points)} relevés chargés | {clock(start)} - {clock(end)} | '+('fenêtre récente' if series.tail else 'journal observé')+(' | '+str(status) if status else ''),11)
    text(cr,20,62,'Jaune : pause / avertissement | vert : sync | rouge : signal noyau reçu (association indicative)',10)
    if series.partial: text(cr,20,78,f'Journal partiel / en cours de modification : {series.issues} ligne(s) non exploitable(s).',11,(.70,.20,.10))
    else: text(cr,20,78,'Lacunes non interpolées ; absence de signal noyau ne prouve pas absence d’erreur.',10)
    points=selected_points(series,start,end)
    panel=max(70,(h-105)/len(metrics))
    for i,metric in enumerate(metrics): plot(cr,w,85+i*panel,panel,series,points,start,end,metric)
    text(cr,20,h-7,'Mesures du noyau sur le disque entier ; distinctes des débits applicatifs et de la vitesse physique flash.',10)


def cairo_module():
    import cairo
    return cairo


def png_bytes(draw,width,height):
    c=cairo_module(); surface=c.ImageSurface(c.FORMAT_ARGB32,width,height)
    cr=c.Context(surface); draw(cr,width,height); buffer=io.BytesIO(); surface.write_to_png(buffer); surface.finish()
    return buffer.getvalue()


def load_storage_guard():
    import importlib.util
    import sys
    name = 'mahal_storage_guard'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('storage_guard.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return sys.modules[name]


def publish_png(root,ident,label,data):
    """User-only, content-addressed PNG, atomic no-clobber publication."""
    if os.getuid()==0 or os.geteuid()==0: raise RuntimeError('Export graphique interdit en root.')
    if not re.fullmatch(r'[0-9a-f]{32}',ident) or not re.fullmatch(r'[a-z0-9-]{1,30}',label): raise ValueError('Identifiant graphique invalide.')
    folder=Path(root)/'Graphiques'
    guard=load_storage_guard().Guard();guard.tree(folder)
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    dfd=guard.open_directory(folder,no_follow=True)
    name=ident+'_'+label+'_'+hashlib.sha256(data).hexdigest()[:20]+'.png'
    tmp=None
    try:
        candidate='.tmp-'+os.urandom(16).hex()
        fd=os.open(candidate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
        tmp=candidate
        with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        try: os.link(tmp,name,src_dir_fd=dfd,dst_dir_fd=dfd,follow_symlinks=False)
        except FileExistsError:
            existing=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
            with os.fdopen(existing,'rb') as f:
                st=os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size!=len(data) or f.read(len(data)+1)!=data:
                    raise ValueError('PNG existant divergent ; aucun écrasement.')
        os.fsync(dfd)
        return folder/name
    finally:
        if tmp is not None:
            try: os.unlink(tmp,dir_fd=dfd)
            except FileNotFoundError: pass
        os.close(dfd)


def export_session(root,ident,series,start=None,end=None,*,status=None,metrics=METRICS):
    if not series.points: raise ValueError('Aucun relevé de session.')
    if start is None or end is None: start,end=bounds(series)
    data=png_bytes(lambda cr,w,h:render(cr,w,h,series,start,end,'Mahal - session '+ident[:12],metrics,status=status),1440,160+230*len(metrics))
    full=not series.tail and (start,end)==bounds(series) and metrics==METRICS
    return publish_png(root,ident,'session' if full else 'zoom',data)


# Reconciliation may be called repeatedly for a finished service. Avoid
# repeated parsing/rendering in the same process, but invalidate if either
# journal or PNG changes. The raw journal remains the authoritative archive.
_CACHE={}
def automatic(root,ident,journal,status,*,incomplete=False):
    st=journal.lstat()
    key=(str(root),ident,str(journal),st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,status,incomplete)
    prior=_CACHE.get(key)
    if prior:
        path,signature,detail=prior
        try:
            ps=path.lstat()
            if (ps.st_dev,ps.st_ino,ps.st_size,ps.st_mtime_ns)==signature: return detail
        except OSError: pass
    s=read_series(journal)
    if incomplete or status=='interrupted': s=s._replace(partial=True)
    path=export_session(root,ident,s,status=status)
    detail=dict(name=path.name,source_sha256=s.digest,source_bytes=s.size,partial=s.partial,samples=len(s.points),status=status)
    ps=path.lstat(); _CACHE[key]=(path,(ps.st_dev,ps.st_ino,ps.st_size,ps.st_mtime_ns),detail)
    if len(_CACHE)>64: _CACHE.pop(next(iter(_CACHE)))
    return detail


def archive_path(root,row):
    ident=row.get('id'); source=Path(row.get('source') or '')
    if not isinstance(ident,str) or not re.fullmatch(r'[0-9a-f]{32}',ident) or not source.name.endswith('_'+ident+'.json'):
        raise ValueError('Journal de session non associé à ce rapport.')
    return Path(root)/'Journaux'/(source.stem+'_io.jsonl')


def show_graph(parent,path,ident,label,root,Gtk,GLib,*,live=False):
    if os.getuid()==0 or os.geteuid()==0: raise RuntimeError('Graphique interdit en root.')
    import gi
    import threading
    gi.require_foreign('cairo')
    d=Gtk.Dialog(title='Mahal - E/S bloc - '+safe_text(label),transient_for=parent,destroy_with_parent=True,modal=not live)
    d.set_default_size(980,670); d.add_button('Fermer',Gtk.ResponseType.CLOSE)
    box=d.get_content_area(); box.set_border_width(8); box.set_spacing(6)
    toolbar=Gtk.Box(spacing=8); box.pack_start(toolbar,False,False,0)
    window=Gtk.ComboBoxText()
    for k,t in [('300','5 minutes'),('60','1 minute'),('1800','30 minutes'),('3600','1 heure'),('all','Session entière')]: window.append(k,t)
    window.set_active_id('300' if live else 'all'); toolbar.pack_start(window,False,False,0)
    metric=Gtk.ComboBoxText()
    for n,m in enumerate(METRICS): metric.append(str(n),m[0])
    metric.set_active(0); toolbar.pack_start(metric,True,True,0)
    follow=Gtk.CheckButton(label='Suivre la fin'); follow.set_active(live); toolbar.pack_start(follow,False,False,0)
    refresh_button=Gtk.Button(label='Actualiser'); toolbar.pack_start(refresh_button,False,False,0)
    export_button=Gtk.Button(label='Exporter PNG'); toolbar.pack_start(export_button,False,False,0)
    position=Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL,0,1000,1); position.set_draw_value(False); position.set_value(1000)
    box.pack_start(position,False,False,0)
    info=Gtk.Label(xalign=0,wrap=True,selectable=True); box.pack_start(info,False,False,0)
    canvas=Gtk.DrawingArea(); canvas.set_size_request(550,340); box.pack_start(canvas,True,True,0)
    state=dict(series=None,key=None,alive=True,request=0,loading=False,exporting=False)
    def interval():
        s=state['series']; mode=window.get_active_id(); return bounds(s,None if mode=='all' else int(mode),1 if follow.get_active() else position.get_value()/1000)
    def draw(widget,cr):
        s=state['series']; w,h=widget.get_allocated_width(),widget.get_allocated_height()
        if s is None:
            cr.set_source_rgb(1,1,1);cr.paint();text(cr,20,30,'Journal indisponible'); return False
        start,end=interval(); render(cr,w,h,s,start,end,'Mahal - '+ident[:12],(METRICS[metric.get_active()],));return False
    def redraw(*_):
        position.set_sensitive(not follow.get_active() and window.get_active_id()!='all')
        canvas.queue_draw()
    def refresh(*_,force=False):
        # Recent bounded snapshots may refresh frequently. Parse a full archive
        # outside GTK's main loop; suppress concurrent full readers and stale callbacks.
        tail=live and follow.get_active() and window.get_active_id() in ('60','300')
        try:
            st=path.lstat(); key=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,tail)
        except OSError as exc:
            state.update(series=None,key=None);info.set_text(str(exc));export_button.set_sensitive(False);redraw();return True
        if state['loading']:
            return True
        if not force and state['key']==key: return True
        state.update(loading=True,request=state['request']+1); request=state['request']
        export_button.set_sensitive(False); refresh_button.set_sensitive(False);window.set_sensitive(False);follow.set_sensitive(False)
        info.set_text('Lecture du journal…')
        def done(series,error):
            if not state['alive'] or request!=state['request']: return False
            state.update(series=series,key=key if series is not None else None,loading=False)
            if error: info.set_text(error)
            else: info.set_text(f'{len(series.points)} relevés | '+('fin du journal' if tail else 'session chargée')+(' | données partielles' if series.partial else '')+' | Export dans Documents/Mahal/Graphiques.')
            export_button.set_sensitive(bool(series and series.points) and not state['exporting']);refresh_button.set_sensitive(True);window.set_sensitive(True);follow.set_sensitive(True);redraw();return False
        def work():
            try: series=read_series(path,tail=tail); error=None
            except (OSError,ValueError,RuntimeError) as exc: series=None;error=str(exc)
            GLib.idle_add(done,series,error)
        threading.Thread(target=work,daemon=True).start(); return True
    def tick():
        if live and follow.get_active() and window.get_active_id() in ('60','300'): refresh()
        return state['alive']
    def changed(*_): refresh(force=True)
    def export(*_):
        series=state['series']
        if state['exporting'] or state['loading'] or not series or not series.points: return
        start,end=interval(); metrics=(METRICS[metric.get_active()],)
        state['exporting']=True; export_button.set_sensitive(False)
        def work():
            try: message='PNG enregistré : '+str(export_session(root,ident,series,start,end,metrics=metrics))
            except Exception as exc: message='Export impossible : '+str(exc)
            def done():
                state['exporting']=False
                if state['alive']:
                    info.set_text(message);export_button.set_sensitive(bool(state['series'] and state['series'].points) and not state['loading'])
                return False
            GLib.idle_add(done)
        threading.Thread(target=work,daemon=True).start()
    window.connect('changed',changed); follow.connect('toggled',changed); metric.connect('changed',redraw); position.connect('value-changed',redraw)
    refresh_button.connect('clicked',lambda *_:refresh(force=True)); export_button.connect('clicked',export); canvas.connect('draw',draw)
    timer=GLib.timeout_add_seconds(2,tick) if live else None
    def destroy(*_):
        state['alive']=False
        if timer is not None: GLib.source_remove(timer)
    d.connect('destroy',destroy);d.connect('response',lambda dialog,*_:dialog.destroy());refresh(force=True);d.show_all();return d


def comparison_png(root,reference,rows,maximum,total):
    # The caller provides only the existing compatible cohort; no new ranking.
    if not rows or not reference.get('cohort'): raise ValueError('Aucune mesure comparable.')
    if any(r.get('cohort')!=reference['cohort'] for r in rows): raise ValueError('Protocoles incompatibles.')
    def draw(cr,w,h):
        cr.set_source_rgb(1,1,1);cr.paint();text(cr,20,30,'Mahal - Comparatif des mesures compatibles',19)
        text(cr,20,52,f'{len(rows)} / {total} mesures | Mio/s | Échelle commune | Débits applicatifs/logiques (pas bloc)',12)
        text(cr,20,70,'Bleu : écriture | orange : lecture / vérification | référence signalée par *',11)
        text(cr,20,89,'Profil : '+str(reference.get('kind') or '?')+' | Taille : '+(f"{reference['size']/2**20:.2f} Mio" if number(reference.get('size')) is not None else 'non renseignée')+' | Mahal : '+str(reference.get('version') or '?')+' | Réf. : '+reference['id'][:12],11)
        text(cr,20,107,'Méthode : '+safe_text(reference.get('read_method') or 'non renseignée',110),10)
        left=225; right=w-120
        for i,r in enumerate(rows):
            y=128+i*82
            label=('* ' if r['id']==reference['id'] else '')+str(r.get('date_label') or '')+' | '+str(r.get('model') or '?')+' | '+str(r.get('serial') or '?')+' | '+str(r.get('port') or '?')+' | '+str(r.get('filesystem') or '?')
            text(cr,20,y,safe_text(label,140),12)
            for n,k in enumerate(('write','read')):
                v=number(r.get(k)); yy=y+10+n*23
                text(cr,20,yy+12,'Écriture' if n==0 else 'Lecture / vérification',10)
                if v is None: text(cr,left,yy+12,'indisponible',10);continue
                cr.set_source_rgb(*COLORS[n]); cr.rectangle(left,yy,(right-left)*v/max(maximum,1),16); cr.fill()
                text(cr,right+8,yy+12,f'{v/2**20:.2f}',10)
        text(cr,20,h-12,'Comparaison observationnelle ; charge, support et caches peuvent varier.',11)
    ident=reference['id']
    if not re.fullmatch(r'[0-9a-f]{32}',ident): ident=hashlib.sha256(ident.encode()).hexdigest()[:32]
    return publish_png(root,ident,'comparatif',png_bytes(draw,1440,166+82*len(rows)))


def self_test():
    import sys
    import unittest
    import tempfile
    from unittest.mock import patch
    module=sys.modules[__name__]
    class Tests(unittest.TestCase):
        def setUp(self):
            t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name);self.path=self.root/'io.jsonl';self.ident='a'*32
            p=patch.object(load_storage_guard().Guard,'mount',return_value=None);p.start();self.addCleanup(p.stop)
        def row(self,t,**kw):
            r=dict(type='sample',elapsed=t,phase='copy',paused=False,status='ok',interval_phase='copy',values={'read_Bps':1048576,'write_Bps':2097152,'read_latency_ms':3,'write_latency_ms':4,'read_iops':10,'write_iops':20,'busy_percent':90,'in_flight':1,'average_queue':.5})
            r.update(kw);return r
        def write(self,*rows,tail=b''):
            self.path.write_bytes(b''.join(json.dumps(r).encode()+b'\n' if isinstance(r,dict) else r for r in rows)+tail)
            return read_series(self.path)
        def user(self):
            a=patch.object(os,'getuid',return_value=1000);b=patch.object(os,'geteuid',return_value=1000)
            a.start();b.start();self.addCleanup(a.stop);self.addCleanup(b.stop)
        def test_metrics_and_zero(self):
            s=self.write(self.row(0,values={'read_Bps':0,'write_latency_ms':None}),self.row(1))
            self.assertEqual(s.points[0].values[INDEX['read_Bps']],0);self.assertIsNone(s.points[0].values[INDEX['write_latency_ms']]);self.assertEqual(s.points[1].values[INDEX['read_iops']],10)
        def test_unavailable_break(self):
            s=self.write(self.row(0),self.row(1,status='unavailable'),self.row(2));self.assertEqual(len(list(segments(s.points,'read_Bps'))),2)
        def test_long_gap_break(self):
            s=self.write(self.row(0),self.row(7));self.assertTrue(s.points[-1].gap);self.assertEqual(len(list(segments(s.points,'read_Bps'))),2)
        def test_transition_break(self):
            s=self.write(self.row(0),self.row(1,phase='sync_final',interval_phase='transition'),self.row(2,phase='sync_final'));self.assertEqual(len(list(segments(s.points,'read_Bps'))),3)
        def test_pause_break(self):
            s=self.write(self.row(0),self.row(1,paused=True),self.row(2,paused=True),self.row(3));self.assertEqual([len(x) for x in segments(s.points,'read_Bps')],[1,2,1])
        def test_phase_break(self):
            s=self.write(self.row(0),self.row(1,phase='verify'));self.assertTrue(s.points[-1].gap)
        def test_malformed_break(self):
            s=self.write(self.row(0),b'bad\n',self.row(1));self.assertTrue(s.partial);self.assertTrue(s.points[-1].gap)
        def test_partial_last_line(self):
            s=self.write(self.row(0),tail=b'{"type":');self.assertTrue(s.partial);self.assertEqual(len(s.points),1)
        def test_duplicate_time(self):
            s=self.write(self.row(0),self.row(0),self.row(1));self.assertEqual(s.issues,1);self.assertTrue(s.points[-1].gap)
        def test_kernel_receive_markers(self):
            s=self.write(self.row(1),{'type':'kernel','timestamp':90000000},{'type':'kernel','timestamp':1},self.row(2));self.assertEqual(s.markers,[(1,2)])
        def test_kernel_before_sample(self):
            s=self.write({'type':'kernel'},self.row(1));self.assertTrue(s.partial);self.assertFalse(s.markers)
        def test_nonfinite_and_negative(self):
            s=self.write(self.row(0,values={'read_Bps':float('nan'),'write_Bps':-1,'busy_percent':101,'read_iops':True}));self.assertTrue(all(v is None for v in s.points[0].values))
        def test_bounds_and_zoom(self):
            s=self.write(self.row(0),self.row(7200));self.assertEqual(bounds(s),(0,7200));self.assertEqual(bounds(s,300,0),(0,300));self.assertEqual(bounds(s,300,1),(6900,7200));self.assertEqual(len(selected_points(s,6900,7200)),1)
        def test_tail_explicit(self):
            self.write(*(self.row(i) for i in range(10)))
            with patch.object(module,'TAIL_BYTES',1000): s=read_series(self.path,tail=True)
            self.assertTrue(s.tail);self.assertGreater(s.points[0].elapsed,0);self.assertEqual(s.points[-1].elapsed,9)
        def test_maximum_bytes(self):
            self.write(self.row(0))
            with patch.object(module,'MAX_BYTES',1),self.assertRaises(ValueError):read_series(self.path)
        def test_maximum_samples(self):
            self.write(self.row(0),self.row(1))
            with patch.object(module,'MAX_SAMPLES',1),self.assertRaises(RuntimeError):read_series(self.path)
        def test_all_lines_bounded_even_if_invalid(self):
            self.path.write_bytes(b'\n'*4)
            with patch.object(module,'MAX_RECORDS',3),self.assertRaisesRegex(RuntimeError,'240 000'):
                read_series(self.path)
        def test_all_lines_bounded_even_if_kernel(self):
            self.write(self.row(0),*([{'type':'kernel'}]*4))
            with patch.object(module,'MAX_RECORDS',3),self.assertRaises(RuntimeError):
                read_series(self.path)
        def test_fifo_and_symlink(self):
            self.write(self.row(0));link=self.root/'link';link.symlink_to(self.path);fifo=self.root/'fifo';os.mkfifo(fifo)
            with self.assertRaises(OSError):read_series(link)
            with self.assertRaises(ValueError):read_series(fifo)
        def test_envelope_preserves_spike(self):
            points=[(i,100 if i==357 else 0) for i in range(1000)];out=envelope(points,0,1000,25);self.assertIn((357,100),out);self.assertEqual(out[0],points[0]);self.assertEqual(out[-1],points[-1]);self.assertLessEqual(len(out),104);self.assertEqual(out,sorted(out))
        def test_archive_path_not_json_path(self):
            row=dict(id=self.ident,source='/irrelevant/prefix_'+self.ident+'.json');self.assertEqual(archive_path(self.root,row),self.root/'Journaux'/('prefix_'+self.ident+'_io.jsonl'))
            with self.assertRaises(ValueError):archive_path(self.root,dict(id=self.ident,source='/tmp/other.json'))
        def test_root_refusal(self):
            with patch.object(os,'getuid',return_value=0),self.assertRaises(RuntimeError):publish_png(self.root,self.ident,'session',b'x')
        def test_png_render_and_idempotence(self):
            self.user();s=self.write(self.row(0),self.row(1),self.row(2,phase='verify'),{'type':'kernel'},self.row(3))
            p=export_session(self.root,self.ident,s);self.assertTrue(p.read_bytes().startswith(b'\x89PNG\r\n\x1a\n'));self.assertEqual(p,export_session(self.root,self.ident,s));self.assertEqual(len(list(p.parent.glob('*.png'))),1)
        def test_png_storage_refusal_before_directory_creation(self):
            self.user()
            with patch.object(load_storage_guard().Guard,'tree',side_effect=RuntimeError('USB')):
                with self.assertRaisesRegex(RuntimeError,'USB'): publish_png(self.root,self.ident,'session',b'png')
            self.assertFalse((self.root/'Graphiques').exists())
        def test_png_collision_refused(self):
            self.user();p=publish_png(self.root,self.ident,'session',b'original');p.write_bytes(b'changed')
            with self.assertRaises(ValueError):publish_png(self.root,self.ident,'session',b'original')
            self.assertEqual(p.read_bytes(),b'changed')
        def test_png_symlink_refused(self):
            self.user();p=publish_png(self.root,self.ident,'session',b'x');p.unlink();p.symlink_to('/dev/null')
            with self.assertRaises(OSError):publish_png(self.root,self.ident,'session',b'x')
        def test_automatic_partial_and_digest(self):
            self.user();s=self.write(self.row(0),self.row(1),tail=b'partial');a=automatic(self.root,self.ident,self.path,'interrupted');self.assertTrue(a['partial']);self.assertEqual(a['source_sha256'],s.digest);self.assertEqual(a,automatic(self.root,self.ident,self.path,'interrupted'));self.assertTrue((self.root/'Graphiques'/a['name']).is_file())
        def test_comparison_png_and_incompatible(self):
            self.user();r=dict(id=self.ident,cohort=('compatible',),write=1024,read=2048,model='Test',serial='X',port='1',filesystem='vfat')
            p=comparison_png(self.root,r,[r],2048,1);self.assertTrue(p.read_bytes().startswith(b'\x89PNG'))
            with self.assertRaises(ValueError):comparison_png(self.root,r,[dict(r,cohort=('other',))],2048,1)
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=='__main__':
    raise SystemExit(self_test())

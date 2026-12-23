"""Read-only per-job progress and block-I/O history. No GTK import in the worker."""
import json
import math
import time

MAX_TAIL = 1024 * 1024
HISTORY_SECONDS = 300
FRESH_SECONDS = 8


def number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


def fresh(stamp, now):
    stamp = number(stamp)
    return stamp is not None and 0 <= now - stamp <= FRESH_SECONDS


def duration(seconds):
    seconds = number(seconds)
    if seconds is None:
        return 'indisponible'
    n = int(seconds + .5)
    h, rest = divmod(n, 3600)
    m, s = divmod(rest, 60)
    return f'{h} h {m:02d} min {s:02d} s' if h else f'{m} min {s:02d} s'


def volume(value):
    return 'indisponible' if value is None else f'{value / 2**20:.2f} Mio'


def rate(value):
    return 'indisponible' if value is None else f'{value / 1e6:.2f} Mo/s'


def phase_info(state, io, now):
    m = state.get('metrics') or {}
    phase = m.get('active_phase') or 'unknown'
    # The monitor samples the actual service phase even during blocking sync calls.
    row = (io or {}).get('latest') or {}
    if phase == 'copy' and state.get('status') == 'running':
        if m.get('final_sync_active'):
            phase = 'sync_final'
        elif (not (io or {}).get('finished') and fresh(row.get('timestamp'), now)
              and row['timestamp'] >= (number(state.get('updated')) or 0)
              and row.get('phase') in ('sync_final', 'sync_periodic')):
            phase = row['phase']
        elif m.get('sync_active') and not fresh(row.get('timestamp'), now):
            phase = 'sync_periodic'
    return phase


def progress_values(m, phase):
    meta, c = m.get('metadata') or {}, m.get('counts') or {}
    if meta.get('creation_engine') == 'RAW':
        if phase in ('copy', 'sync_final', 'sync_periodic'):
            return ('Octets RAW écrits', number(c.get('written_bytes')), number(meta.get('logical_bytes')), None, None)
        if phase == 'verify':
            return ('Octets RAW relus', number(c.get('target_read_bytes')), number(meta.get('logical_bytes')), None, None)
    if phase in ('copy', 'sync_final', 'sync_periodic'):
        return ('Octets écrits', number(c.get('written_bytes')), number(meta.get('planned_bytes')),
                number(c.get('copied_files')), number(meta.get('planned_files')))
    if phase == 'verify':
        a, b = number(c.get('source_read_bytes')), number(c.get('target_read_bytes'))
        size = number(meta.get('logical_bytes'))
        return ('Lecture logique ISO + USB', a+b if a is not None and b is not None else None,
                2*size if size is not None else None, number(c.get('verified_files')), number(meta.get('file_count')))
    if phase == 'resume_check':
        return ('Lecture de reprise ISO + USB', number(c.get('resume_read_bytes')), number(meta.get('resume_check_bytes')),
                number(c.get('resume_checked_files')), number(meta.get('resume_check_files')))
    return None


class Estimate:
    """Independent estimator per task, based on monotonic active phase time.

    Never forecast the entire job from a copy rate. Pauses, stale snapshots,
    syncs, phase changes and gaps invalidate recent rates. Repeated GUI refreshes
    of the same snapshot do not count as additional measurements.
    """
    def __init__(self):
        self.reset()

    def reset(self):
        self.previous = None
        self.smooth = None
        self.instant = None
        self.valid = 0

    def sample(self, state, io=None, now=None, busy=True):
        now = time.time() if now is None else now
        m = state.get('metrics') or {}
        phase = phase_info(state, io, now)
        values = progress_values(m, phase)
        # Old worker snapshots without per-phase pause data are intentionally
        # not used for a rate if pauses occurred; no invented active duration.
        active = number((m.get('phase_active_seconds') or {}).get(phase))
        if active is None and m.get('pause_seconds', 0) == 0:
            active = number((m.get('phases_seconds') or {}).get(phase))
        result = dict(phase=phase, values=values, instant=None, average=None, eta=None,
                      elapsed=number(m.get('elapsed_seconds')), pauses=number(m.get('pause_seconds')),
                      stale=busy and not fresh(state.get('updated'), now))
        if not values:
            self.reset()
            return result
        _, done, total, _, _ = values
        if phase in ('sync_final', 'sync_periodic') or not busy or state.get('status') != 'running' or result['stale'] or active is None or done is None or total is None or done > total:
            self.reset()
            return result
        if active > 0:
            result['average'] = done / active
        point = (phase, total, done, active, number(m.get('pause_seconds')))
        if self.previous is None or point[:2] != self.previous[:2] or point[4] != self.previous[4]:
            self.reset()
            self.previous = point
        elif point != self.previous:
            dt, n = active - self.previous[3], done - self.previous[2]
            if dt >= .25:
                self.previous = point
                if n <= 0 or dt > 15:
                    self.reset()
                    self.previous = point
                else:
                    self.instant = n / dt
                    self.smooth = self.instant if self.smooth is None else .35*self.instant + .65*self.smooth
                    self.valid += 1
            elif dt < 0 or n < 0:
                self.reset()
                self.previous = point
        result['instant'] = self.instant
        if (m.get('metadata',{}).get('creation_engine') == 'RAW' and
                phase in ('copy','verify') and active >= 10 and done >= 16*2**20 and done < total):
            # Include completed syncs in the cumulative copy rate. A slow
            # key can sync too often to produce two fresh adjacent samples.
            result['eta'] = (total-done) / result['average']
        elif self.valid >= 2 and self.smooth and done < total:
            result['eta'] = (total-done) / self.smooth
        return result


def progress_text(data, labels, status):
    phase = data['phase']
    title = {'sync_final': 'Synchronisation finale', 'sync_periodic': 'Synchronisation périodique'}.get(phase, labels.get(phase, 'Terminée' if phase == 'finished' else phase if phase != 'unknown' else 'indisponible'))
    text = [f'Phase : {title} | Temps observé : {duration(data["elapsed"])} | Pauses : {duration(data["pauses"])}']
    if data['values']:
        label, done, total, files, count = data['values']
        f = 'indisponible' if files is None or count is None else f'{int(files)}/{int(count)}'
        text.append(f'{label} : {volume(done)} / {volume(total)}' + ('' if label.startswith('Octets RAW') else f' | Fichiers : {f}'))
        if phase in ('copy', 'verify', 'resume_check') and status == 'running':
            text.append(f'Débit logique récent : {rate(data["instant"])} | Moyen hors pauses : {rate(data["average"])}')
            text.append('Reste de cette phase (hors pauses futures et phases suivantes) : ' + duration(data['eta']))
    if data['stale']:
        text.append('Dernier état persisté : actualisation en attente ; estimation indisponible.')
    return '\n'.join(text)


def read_samples(path, max_bytes=MAX_TAIL, window=HISTORY_SECONDS):
    """Bound the read even for multi-day jobs. Skip partial records, not gaps."""
    try:
        with path.open('rb') as f:
            end = f.seek(0, 2)
            offset = max(0, end-max_bytes)
            f.seek(offset)
            raw = f.read(max_bytes)
    except OSError:
        return []
    if offset:
        _, sep, raw = raw.partition(b'\n')
        if not sep:
            return []
    rows = []
    for line in raw.split(b'\n')[:-1]:
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get('type') != 'sample':
                continue
            stamp = number(row.get('elapsed'))
            if stamp is None or (rows and stamp <= rows[-1]['elapsed']):
                continue
            v = row.get('values') if row.get('status') == 'ok' else None
            read = number(v.get('read_Bps')) if isinstance(v, dict) else None
            write = number(v.get('write_Bps')) if isinstance(v, dict) else None
            rows.append(dict(elapsed=stamp, read=read, write=write, phase=row.get('phase'), paused=bool(row.get('paused'))))
        except (ValueError, TypeError, UnicodeError, OverflowError):
            continue
    if not rows:
        return []
    cutoff = rows[-1]['elapsed'] - window
    return [r for r in rows if r['elapsed'] >= cutoff]


def segments(rows, key):
    groups, current = [], []
    for row in rows:
        if row[key] is None or (current and row['elapsed'] - current[-1][0] > 4):
            if current:
                groups.append(current)
            current = []
        if row[key] is not None:
            current.append((row['elapsed'], row[key]))
    if current:
        groups.append(current)
    return groups


def show_graph(parent, job, label, Gtk, GLib):
    import gi
    gi.require_foreign('cairo')
    d = Gtk.Dialog(title='E/S bloc - ' + label, transient_for=parent, destroy_with_parent=True, modal=False)
    d.add_button('Fermer', Gtk.ResponseType.CLOSE)
    d.set_default_size(850, 430)
    box = d.get_content_area()
    details = Gtk.Label(xalign=0, label='Lecture et écriture du disque cible (Mo/s).')
    details.set_line_wrap(True)
    box.pack_start(details, False, False, 8)
    canvas = Gtk.DrawingArea()
    canvas.set_size_request(480, 250)
    box.pack_start(canvas, True, True, 8)
    note = Gtk.Label(xalign=0, label='Lecture : bleu continu | Écriture : orange discontinu. Les lacunes ne sont pas interpolées.\nMesures bloc, pas débit physique de la mémoire flash. Dernières 5 minutes observées.')
    note.set_line_wrap(True)
    box.pack_start(note, False, False, 8)
    rows = []
    def draw(widget, cr):
        w, h = widget.get_allocated_width(), widget.get_allocated_height()
        cr.set_source_rgb(1,1,1); cr.paint()
        left, top, right, bottom = 75, 20, w-20, h-43
        if right <= left or bottom <= top:
            return False
        def txt(x, y, value):
            cr.move_to(x,y); cr.show_text(str(value))
        cr.select_font_face('Sans'); cr.set_font_size(11)
        cr.set_source_rgb(.18,.20,.23)
        vals = [r[k] for r in rows for k in ('read','write') if r[k] is not None]
        if not vals:
            txt(left, top+30, 'Aucune mesure exploitable (aucune valeur remplacée par zéro).')
            return False
        end = rows[-1]['elapsed']; start = max(0, end-HISTORY_SECONDS)
        end = max(end, start+1)
        max_rate = max(1e6, max(vals)*1.10)
        def x(t): return left+(t-start)/(end-start)*(right-left)
        def y(v): return bottom-v/max_rate*(bottom-top)
        for i in range(5):
            value = max_rate*i/4
            py=y(value); cr.set_source_rgb(.88,.90,.92); cr.set_line_width(1)
            cr.move_to(left,py); cr.line_to(right,py); cr.stroke()
            cr.set_source_rgb(.18,.20,.23); txt(4,py+4,f'{value/1e6:.1f}')
        for i in range(5):
            t=start+(end-start)*i/4; px=x(t)
            cr.set_source_rgb(.88,.90,.92); cr.move_to(px,top); cr.line_to(px,bottom); cr.stroke()
            cr.set_source_rgb(.18,.20,.23); txt(min(px-8,right-33),bottom+16,f'{int(t)} s')
        txt(4,12,'Mo/s'); txt(left,bottom+34,'Temps depuis le début de la surveillance')
        cr.save(); cr.rectangle(left,top,right-left,bottom-top); cr.clip()
        for key, color, dash in [('read',(.10,.34,.72),[]),('write',(.77,.31,.05),[6,3])]:
            cr.set_source_rgb(*color); cr.set_line_width(2)
            for group in segments(rows,key):
                cr.set_dash(dash)
                cr.move_to(x(group[0][0]),y(group[0][1]))
                for t,v in group[1:]: cr.line_to(x(t),y(v))
                cr.stroke()
                cr.set_dash([])
                for t,v in group:
                    cr.arc(x(t),y(v),1.7,0,2*math.pi); cr.fill()
        cr.restore()
        return False
    def refresh():
        nonlocal rows
        rows = read_samples(job/'io-samples.jsonl')
        last = rows[-1] if rows else {}
        details.set_text('Tâche '+job.name[:12]+' | Dernier relevé conservé : '+duration(last.get('elapsed'))+
                         '\nLecture : '+rate(last.get('read'))+' | Écriture : '+rate(last.get('write'))+
                         (' | Pause' if last.get('paused') else '')+' | Phase : '+str(last.get('phase') or 'indisponible'))
        canvas.queue_draw()
        return True
    canvas.connect('draw',draw)
    timer = GLib.timeout_add_seconds(1,refresh)
    d.connect('destroy',lambda *_: GLib.source_remove(timer))
    d.connect('response',lambda dialog,*_: dialog.destroy())
    refresh(); d.show_all()
    return d


def self_test():
    import tempfile
    import unittest
    from pathlib import Path
    class Tests(unittest.TestCase):
        def state(self,n=0,t=0,phase='copy',pause=0,status='running',updated=100):
            return dict(status=status,updated=updated,metrics=dict(active_phase=phase,elapsed_seconds=t+pause,pause_seconds=pause,
                phase_active_seconds={phase:t},counts=dict(written_bytes=n,copied_files=1,source_read_bytes=n,target_read_bytes=n,verified_files=1,
                    resume_read_bytes=n,resume_checked_files=1),metadata=dict(planned_bytes=1000,planned_files=10,logical_bytes=1000,file_count=10,
                    resume_check_bytes=2000,resume_check_files=10)))
        def test_estimate_two_intervals(self):
            e=Estimate(); self.assertIsNone(e.sample(self.state(),now=100)['eta'])
            self.assertIsNone(e.sample(self.state(100,1),now=100)['eta'])
            r=e.sample(self.state(300,2),now=100)
            self.assertEqual(r['instant'],200); self.assertEqual(r['average'],150)
            self.assertAlmostEqual(r['eta'],700/135)
        def test_repeat_does_not_create_samples(self):
            e=Estimate(); e.sample(self.state(),now=100); s=self.state(100,1)
            for _ in range(5): self.assertIsNone(e.sample(s,now=100)['eta'])
        def test_stale_and_pause(self):
            e=Estimate(); e.sample(self.state(),now=100); e.sample(self.state(100,1),now=100)
            self.assertIsNone(e.sample(self.state(200,2,status='paused'),now=100)['eta'])
            r=e.sample(self.state(300,3),now=110); self.assertTrue(r['stale']); self.assertIsNone(r['instant'])
        def test_pause_even_between_updates(self):
            e=Estimate(); e.sample(self.state(),now=100); e.sample(self.state(100,1),now=100)
            self.assertIsNone(e.sample(self.state(200,2,pause=6),now=100)['eta'])
        def test_sync_and_phase_reset(self):
            e=Estimate(); e.sample(self.state(),now=100); e.sample(self.state(100,1),now=100)
            s=self.state(200,2); io={'latest':{'timestamp':100,'phase':'sync_final'}}
            self.assertEqual(e.sample(s,io,100)['phase'],'sync_final')
            self.assertIsNone(e.sample(self.state(10,1,'verify'),now=100)['eta'])
        def test_verify_counts_both_reads(self):
            r=Estimate().sample(self.state(100,2,'verify'),now=100)
            self.assertEqual(r['values'][1:3],(200,2000)); self.assertEqual(r['average'],100)
        def test_resume_and_old_state(self):
            r=Estimate().sample(self.state(100,2,'resume_check'),now=100)
            self.assertEqual(r['values'][1:3],(100,2000))
            self.assertIsNone(Estimate().sample({},now=100)['eta'])
        def test_gap_and_zero_progress(self):
            e=Estimate(); e.sample(self.state(),now=100); e.sample(self.state(100,1),now=100)
            self.assertIsNone(e.sample(self.state(200,20),now=100)['eta'])
            self.assertIsNone(e.sample(self.state(200,21),now=100)['instant'])
        def test_completed_and_missing(self):
            self.assertIsNone(Estimate().sample(self.state(1000,10,status='success'),now=100,busy=False)['eta'])
            self.assertEqual(read_samples(Path('/does-not-exist/mahal')),[])
        def test_per_task_independent(self):
            a,b=Estimate(),Estimate(); a.sample(self.state(),now=100); a.sample(self.state(100,1),now=100)
            self.assertIsNone(b.sample(self.state(300,2),now=100)['eta'])
            self.assertIsNotNone(a.sample(self.state(300,2),now=100)['eta'])
        def test_tail_and_gaps(self):
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/'io.jsonl'; rows=[dict(type='sample',elapsed=t,status=status,values=dict(read_Bps=0,write_Bps=100)) for t,status in [(0,'ok'),(5,'ok'),(6,'unavailable'),(7,'ok'),(8,'ok')]]
                p.write_text('\n'.join(json.dumps(r) for r in rows)+'\n{"partial":')
                a=read_samples(p); self.assertEqual(len(a),5); self.assertIsNone(a[2]['read'])
                self.assertEqual(segments(a,'read'),[[(0,0)],[(5,0)],[(7,0),(8,0)]])
                self.assertLess(len(read_samples(p,max_bytes=180)),5)
        def test_window_and_bad_rows(self):
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/'io.jsonl'
                rows=[dict(type='sample',elapsed=t,status='ok',values=dict(read_Bps=-1,write_Bps=100)) for t in (0,10,400,401)]
                p.write_text('broken\n'+''.join(json.dumps(r)+'\n' for r in rows))
                a=read_samples(p); self.assertEqual([r['elapsed'] for r in a],[400,401]); self.assertIsNone(a[0]['read'])
        def test_phase_not_stale_io(self):
            self.assertEqual(phase_info(self.state(10,1),{'latest':{'timestamp':80,'phase':'sync_final'}},100),'copy')
        def test_newer_state_overrides_older_sync_sample(self):
            self.assertEqual(phase_info(self.state(10,1,updated=100),{'latest':{'timestamp':99,'phase':'sync_final'}},101),'copy')
        def test_final_sync_without_monitor(self):
            s=self.state(1000,10); s['metrics']['final_sync_active']=True
            r=Estimate().sample(s,now=100); self.assertEqual(r['phase'],'sync_final'); self.assertIsNone(r['eta'])
        def test_old_pause_without_phase_time(self):
            s=self.state(100,2,pause=5); del s['metrics']['phase_active_seconds']; s['metrics']['phases_seconds']={'copy':7}
            self.assertIsNone(Estimate().sample(s,now=100)['average'])
    return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

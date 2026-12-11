"""Persist L06 attempt summaries; exact fast path or explicit replay request."""
import json
import sqlite3

from .graph_checks import checkpoint as _graph_checkpoint
from .anti_loop import PREFIX, _Snapshot, _cycle, _prefix, _receipt, _scope
from .bounded import LimitExceeded, _Meter, _Replay, _positive
from .incremental import _source
from .journal import Conflict, canonical, digest, instant
from .progress import project_progress


class ReplayRequired(Conflict):
    """A fresh, bounded bootstrap is required; existing cache stays intact."""


def _record(tracks, event, snapshot, latest, period):
    v = _receipt(event)
    key, at = v['task'], event['at']
    old = tracks.get(key)
    if v['ordinal'] != (old['count'] + 1 if old else 1):
        raise Conflict('non-contiguous attempt ordinal: ' + event['id'])
    if old and instant(at) < instant(old['at']):
        raise Conflict('attempt clock regressed: ' + event['id'])
    projection = project_progress(_Snapshot(snapshot, at), as_of=at)
    rows = {r['key']: r for r in projection['tasks']}
    if key not in rows:
        raise Conflict('attempt task absent at receipt: ' + event['id'])
    scope = set(old['scope']) if old else _scope(key, latest)
    complete = {k for k in scope if k in rows and rows[k]['effective'] == 'complete'}
    if old is None:
        old = {'count': 0, 'stagnant': 0, 'scope': sorted(scope),
               'seen': sorted(complete), 'previous': sorted(complete),
               'actions': [], 'credits': 0, 'at': at}
        tracks[key] = old
    seen = set(old['seen'])
    credit = set(old['previous']) < complete and bool(complete - seen)
    old['count'] += 1
    old['at'] = at
    old['seen'] = sorted(seen | complete)
    old['previous'] = sorted(complete)
    if credit:
        old['credits'] += 1
        old['stagnant'] = 0
        old['actions'] = []
    else:
        old['stagnant'] += 1
        old['actions'] = (old['actions'] + [v['action']])[-2 * period:]


def _report(state, snapshot, limits):
    at = state['as_of']
    current = project_progress(_Snapshot(snapshot, at), as_of=at)
    items = []
    for row in current['tasks']:
        _graph_checkpoint()
        key = row['key']
        t = state['tracks'].get(key, {'count': 0, 'stagnant': 0, 'credits': 0, 'actions': []})
        period = _cycle(t['actions'], limits['max_cycle_period'])
        signals = []
        if t['count'] >= limits['max_attempts']:
            signals.append('attempt_limit_reached')
        if t['stagnant'] >= limits['max_stagnant']:
            signals.append('stagnation_limit_reached')
        if period is not None:
            signals.append('repeated_action' if period == 1 else 'action_cycle')
        status = ('task_complete' if row['effective'] == 'complete' else
                  'task_unavailable' if row['effective'] in ('blocked', 'review_required') else
                  'review_required' if signals else 'no_loop_signal')
        items.append({'task': key, 'effective': row['effective'], 'status': status,
                      'attempts_recorded': t['count'], 'stagnant_attempts': t['stagnant'],
                      'structural_progress_credits': t['credits'], 'cycle_period': period,
                      'signals': signals})
    return {'schema': 'aco-anti-loop-v1', 'project': state['project'],
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'], 'as_of': at,
            'limits': limits, 'items': items, 'action_authorized': False}


def _check_entries(state, cap):
    count = len(state['latest']) + len(state['future']) + len(state['tracks'])
    for t in state['tracks'].values():
        _graph_checkpoint()
        count += sum(len(t[k]) for k in ('scope', 'seen', 'previous', 'actions'))
    if count > cap:
        raise LimitExceeded('loop state entry budget exceeded')


def _compact(state, at, meter):
    meter.projection(len(state['latest']))
    entries = [e for _, e in state['latest'].values()]
    return _prefix(state, entries, at)


def _activate(state, seq, e):
    previous = state['latest'].get(e['key'])
    if previous is None or seq > previous[0]:
        state['latest'][e['key']] = [seq, e]


def _advance_time(state, at, meter):
    pending = []
    for seq, e in state['future']:
        _graph_checkpoint()
        meter.visit()
        if e['at'] <= at:
            if e['key'].startswith(PREFIX):
                raise ReplayRequired('previously future receipt now visible')
            _activate(state, seq, e)
        else:
            pending.append([seq, e])
    state['future'] = pending


class IncrementalLoops:
    """Trusted append-only journal/cache, with bounded bootstrap and suffix reads.

    Fast path requires nondecreasing report time and newly visible receipts at
    or after the previous report time, in nondecreasing receipt time order.
    A new cache is needed for replay-required cases or cycle-period changes.
    Other limits may change. No action, external I/O, or history truth claim.
    """
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('CREATE TABLE IF NOT EXISTS loops_v1 (project TEXT PRIMARY KEY, payload TEXT NOT NULL, checksum TEXT NOT NULL)')

    def close(self):
        self.db.close()

    def advance(self, journal, *, source_epoch, as_of, max_attempts, max_stagnant,
                max_cycle_period, max_receipts, page_size, max_delta_rows,
                max_row_bytes, max_delta_bytes, max_state_bytes, max_entries,
                max_replay_visits, max_projection_entries):
        instant(as_of)
        limits = dict(max_attempts=max_attempts, max_stagnant=max_stagnant,
                      max_cycle_period=max_cycle_period, max_receipts=max_receipts)
        for name, val in dict(limits, page_size=page_size, max_delta_rows=max_delta_rows,
                              max_row_bytes=max_row_bytes, max_delta_bytes=max_delta_bytes,
                              max_state_bytes=max_state_bytes, max_entries=max_entries,
                              max_replay_visits=max_replay_visits,
                              max_projection_entries=max_projection_entries).items():
            _positive(name, val)
        meter = _Meter(max_replay_visits, max_projection_entries)
        db = journal._db
        if db.in_transaction or self.db.in_transaction:
            raise Conflict('caller transaction already active')
        source = _source(journal, source_epoch)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            size = self.db.execute('SELECT length(CAST(payload AS BLOB)) FROM loops_v1 WHERE project=?', (journal.project,)).fetchone()
            bootstrap = size is None
            if bootstrap:
                state = dict(schema='aco-loop-cache-v1', project=journal.project,
                             source=source, period=max_cycle_period, as_of=as_of,
                             ordinal=0, cursor=0, checkpoint=None, anchor=None,
                             latest={}, future=[], tracks={})
            else:
                if size[0] > max_state_bytes:
                    raise LimitExceeded('stored loop state byte budget exceeded')
                payload, checksum = self.db.execute('SELECT payload,checksum FROM loops_v1 WHERE project=?', (journal.project,)).fetchone()
                state = json.loads(payload)
                if canonical(state) != payload or digest(state) != checksum:
                    raise Conflict('loop cache integrity mismatch')
                if (state['schema'], state['project'], state['source']) != ('aco-loop-cache-v1', journal.project, source):
                    raise Conflict('source generation mismatch')
                if state['period'] != max_cycle_period:
                    raise ReplayRequired('cycle period changed')
                if as_of < state['as_of']:
                    raise ReplayRequired('report clock regressed')
            _check_entries(state, max_entries)
            db.execute('BEGIN')
            try:
                cp = db.execute('SELECT ordinal,cursor,length(CAST(id AS BLOB)) FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
                ordinal, cursor, total = cp or (0, 0, 0)
                if total > min(max_row_bytes, max_delta_bytes):
                    raise LimitExceeded('checkpoint byte budget exceeded')
                checkpoint = db.execute('SELECT id FROM checkpoints WHERE ordinal=?', (ordinal,)).fetchone()[0] if cp else None
                last = state['cursor']
                if ordinal < state['ordinal'] or cursor < last:
                    raise Conflict('journal regressed')
                if state['ordinal'] and db.execute('SELECT 1 FROM checkpoints WHERE ordinal=? AND id=? AND cursor=?', (state['ordinal'], state['checkpoint'], last)).fetchone() is None:
                    raise Conflict('cached checkpoint missing')
                if last and db.execute('SELECT 1 FROM events WHERE seq=? AND sha256=?', (last, state['anchor'])).fetchone() is None:
                    raise Conflict('cached boundary missing')
                delta = []
                while last < cursor:
                    _graph_checkpoint()
                    page = db.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?', (last, cursor, min(page_size, max_delta_rows-len(delta)+1))).fetchall()
                    if not page:
                        raise Conflict('checkpoint cursor missing')
                    for seq, size in page:
                        _graph_checkpoint()
                        if len(delta) == max_delta_rows or size > max_row_bytes or size > max_delta_bytes-total:
                            raise LimitExceeded('delta budget exceeded')
                        row = db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?', (seq,)).fetchone()
                        _, event = journal._decode(row)
                        delta.append((seq, event))
                        last, state['anchor'] = seq, row[-1]
                        total += size
                if last != cursor:
                    raise Conflict('checkpoint cursor missing')
                # Detect old future receipts even before applying new events.
                if not bootstrap and any(e['key'].startswith(PREFIX) and e['at'] <= as_of for _, e in state['future']):
                    raise ReplayRequired('previously future receipt now visible')
                records = [(i, e) for i, (_, e) in enumerate(delta) if e['key'].startswith(PREFIX) and e['at'] <= as_of]
                if sum(t['count'] for t in state['tracks'].values()) + len(records) > max_receipts:
                    raise Conflict('attempt receipt budget exceeded')
                if bootstrap:
                    history = [e for _, e in delta]
                    replay = _Replay(state, history, meter)
                    for i, e in records:
                        _graph_checkpoint()
                        snapshot, latest = replay.project(i, e['at'])
                        _record(state['tracks'], e, snapshot, latest, max_cycle_period)
                        _check_entries(state, max_entries)
                    # Current projection only needs non-receipt latest entries.
                    for seq, e in delta:
                        _graph_checkpoint()
                        meter.visit()
                        if e['at'] > as_of:
                            state['future'].append([seq, e])
                        elif not e['key'].startswith(PREFIX):
                            _activate(state, seq, e)
                        _check_entries(state, max_entries)
                else:
                    at = state['as_of']
                    for seq, e in delta:
                        _graph_checkpoint()
                        meter.visit()
                        if e['key'].startswith(PREFIX) and e['at'] <= as_of:
                            if e['at'] < at:
                                raise ReplayRequired('backdated or reordered receipt')
                            at = e['at']
                            _advance_time(state, at, meter)
                            snapshot, latest = _compact(state, at, meter)
                            _record(state['tracks'], e, snapshot, latest, max_cycle_period)
                        elif e['at'] <= at:
                            _activate(state, seq, e)
                        else:
                            state['future'].append([seq, e])
                        _check_entries(state, max_entries)
                    _advance_time(state, as_of, meter)
                state.update(as_of=as_of, ordinal=ordinal, checkpoint=checkpoint, cursor=cursor)
                snapshot, _ = _compact(state, as_of, meter)
                snapshot.update(checkpoint=checkpoint, cursor=cursor)
                report = _report(state, snapshot, limits)
                payload = canonical(state)
                if len(payload) > max_state_bytes:
                    raise LimitExceeded('new loop state byte budget exceeded')
                if _source(journal, source_epoch) != source:
                    raise Conflict('source identity changed')
                self.db.execute('INSERT INTO loops_v1 VALUES (?,?,?) ON CONFLICT(project) DO UPDATE SET payload=excluded.payload,checksum=excluded.checksum', (journal.project, payload, digest(state)))
                db.execute('COMMIT')
                self.db.execute('COMMIT')
                return {'report': report, 'delta_rows': len(delta), 'bootstrap': bootstrap}
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

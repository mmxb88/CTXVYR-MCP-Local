"""Opt-in bounded L06-compatible projection over a trusted L01 Journal.

No writes, migration, action authorization or production defaults.
"""
import heapq

from .journal import Conflict, instant
from .progress import project_progress
from .anti_loop import PREFIX, _Snapshot, _prefix, _receipt, _scope, _cycle


class LimitExceeded(Conflict):
    """No partial report is returned on exhaustion."""


def _positive(name, value):
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ValueError('positive signed 64-bit integer required: ' + name)


def _read(journal, page_size, max_rows, max_row_bytes, max_total_bytes):
    # L01 private connection/decoder: intentionally coupled to the sealed base.
    # A single read transaction pins both checkpoint and all pages.
    db = journal._db
    history, total, last = [], 0, 0
    db.execute('BEGIN')
    try:
        cp = db.execute('SELECT ordinal,cursor,length(CAST(id AS BLOB)) '
                        'FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
        checkpoint, cursor = None, 0
        if cp is not None:
            ordinal, cursor, size = cp
            if size > max_row_bytes or size > max_total_bytes:
                raise LimitExceeded('checkpoint byte budget exceeded')
            total += size
            checkpoint = db.execute('SELECT id FROM checkpoints WHERE ordinal=?',
                                    (ordinal,)).fetchone()[0]
        while last < cursor:
            # Keyset pagination on the existing INTEGER PRIMARY KEY. At most
            # one metadata sentinel beyond the remaining row budget.
            limit = min(page_size, max_rows - len(history) + 1)
            page = db.execute(
                'SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+'
                'length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) '
                'FROM events WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?',
                (last, cursor, limit)).fetchall()
            if not page:
                break
            for seq, size in page:
                if len(history) == max_rows:
                    raise LimitExceeded('row budget exceeded')
                if size > max_row_bytes or size > max_total_bytes - total:
                    raise LimitExceeded('event byte budget exceeded')
                row = db.execute('SELECT seq,id,business_key,version,body,sha256 '
                                 'FROM events WHERE seq=?', (seq,)).fetchone()
                _, event = journal._decode(row)
                history.append(event)
                total += size
                last = seq
        if last != cursor:
            raise Conflict('checkpoint cursor missing')
        db.execute('COMMIT')
        return {'project': journal.project, 'checkpoint': checkpoint, 'cursor': cursor}, history
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise


class _Meter:
    def __init__(self, visits, entries):
        self.visits, self.entries = visits, entries

    def visit(self):
        if not self.visits:
            raise LimitExceeded('replay visit budget exceeded')
        self.visits -= 1

    def projection(self, count):
        if count > self.entries:
            raise LimitExceeded('projection entry budget exceeded')
        self.entries -= count


class _Replay:
    """Advance committed prefixes, activating future events at the right time."""
    def __init__(self, state, history, meter):
        self.state, self.history, self.meter = state, history, meter
        self._reset()

    def _reset(self):
        self.position, self.at = 0, None
        self.latest, self.future = {}, []

    def _activate(self, i, event):
        previous = self.latest.get(event['key'])
        if previous is None or i > previous[0]:
            self.latest[event['key']] = (i, event)

    def project(self, end, at):
        # Across tasks, receipt timestamps may regress legitimately. Rebuild
        # on regression rather than leaking future data; charge all revisits.
        if self.at is not None and (at < self.at or end < self.position):
            self._reset()
        self.at = at
        while self.future and self.future[0][0] <= at:
            self.meter.visit()
            _, i = heapq.heappop(self.future)
            self._activate(i, self.history[i])
        while self.position < end:
            self.meter.visit()
            i = self.position
            event = self.history[i]
            self.position += 1
            if event['at'] <= at:
                self._activate(i, event)
            else:
                heapq.heappush(self.future, (event['at'], i))
        self.meter.projection(len(self.latest))
        # L03 consumes only latest visible entries and the L01 active set.
        # Keep expired latest entries so older versions cannot reappear.
        compact = [e for _, e in self.latest.values()]
        snapshot, latest = _prefix(self.state, compact, at)
        snapshot['cursor'] = end
        return snapshot, latest


def diagnose_bounded(journal, *, as_of, max_attempts, max_stagnant,
                     max_cycle_period, max_receipts, page_size, max_rows,
                     max_row_bytes, max_total_bytes, max_replay_visits,
                     max_projection_entries):
    """One committed snapshot; advisory only. Limits have no production defaults."""
    for name, value in (('max_attempts', max_attempts), ('max_stagnant', max_stagnant),
                        ('max_cycle_period', max_cycle_period), ('max_receipts', max_receipts)):
        if type(value) is not int or value < 1:
            raise ValueError('positive integer required: ' + name)
    now = instant(as_of)
    for name, value in (("page_size", page_size), ("max_rows", max_rows),
                        ("max_row_bytes", max_row_bytes), ("max_total_bytes", max_total_bytes),
                        ("max_replay_visits", max_replay_visits),
                        ("max_projection_entries", max_projection_entries)):
        _positive(name, value)
    state, history = _read(journal, page_size, max_rows, max_row_bytes, max_total_bytes)
    meter = _Meter(max_replay_visits, max_projection_entries)
    records = [(i, e) for i, e in enumerate(history)
               if e['key'].startswith(PREFIX) and instant(e['at']) <= now]
    if len(records) > max_receipts:
        raise Conflict('attempt receipt budget exceeded')
    current_state, _ = _Replay(state, history, meter).project(len(history), as_of)
    current_state.update(state)
    current = project_progress(_Snapshot(current_state, as_of), as_of=as_of)
    replay = _Replay(state, history, meter)
    tracks = {}
    for i, e in records:
        v = _receipt(e)
        key, at = v['task'], e['at']
        old = tracks.get(key)
        if v['ordinal'] != (old['count'] + 1 if old else 1):
            raise Conflict('non-contiguous attempt ordinal: ' + e['id'])
        if old and instant(at) < instant(old['at']):
            raise Conflict('attempt clock regressed: ' + e['id'])
        prefix, latest = replay.project(i, at)
        projection = project_progress(_Snapshot(prefix, at), as_of=at)
        rows = {r['key']: r for r in projection['tasks']}
        if key not in rows:
            raise Conflict('attempt task absent at receipt: ' + e['id'])
        scope = old['scope'] if old else _scope(key, latest)
        complete = {k for k in scope if k in rows and rows[k]['effective'] == 'complete'}
        if old is None:
            old = {'count': 0, 'stagnant': 0, 'scope': scope, 'seen': set(complete),
                   'previous': set(complete), 'actions': [], 'credits': 0, 'at': at}
            tracks[key] = old
        # Only a strict improvement without loss and with a never-observed
        # completion earns credit. A recovered completion cannot reset the limit.
        credit = old['previous'] < complete and bool(complete - old['seen'])
        old['count'] += 1
        old['at'] = at
        old['seen'].update(complete)
        old['previous'] = complete
        if credit:
            old['credits'] += 1
            old['stagnant'] = 0
            old['actions'].clear()
        else:
            old['stagnant'] += 1
            old['actions'].append(v['action'])
    items = []
    for row in current['tasks']:
        key = row['key']
        t = tracks.get(key, {'count': 0, 'stagnant': 0, 'credits': 0, 'actions': []})
        period = _cycle(t['actions'], max_cycle_period)
        signals = []
        if t['count'] >= max_attempts:
            signals.append('attempt_limit_reached')
        if t['stagnant'] >= max_stagnant:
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
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'], 'as_of': as_of,
            'limits': {'max_attempts': max_attempts, 'max_stagnant': max_stagnant,
                       'max_cycle_period': max_cycle_period, 'max_receipts': max_receipts},
            'items': items, 'action_authorized': False}

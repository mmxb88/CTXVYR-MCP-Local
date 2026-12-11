"""Opt-in persisted current-knowledge projection, not a full L08 report."""
import json
import sqlite3
from pathlib import Path

from .bounded import LimitExceeded, _positive
from .journal import Conflict, canonical, digest, instant, nonempty
from .anti_loop import _prefix


def _source(journal, epoch):
    nonempty(epoch)
    path = Path(journal._db.execute('PRAGMA database_list').fetchone()[2]).resolve(strict=True)
    st = path.stat()
    return [str(path), st.st_dev, st.st_ino, epoch]


class IncrementalProjection:
    """Trusted append-only source and trusted local cache; one row per project.

    Caller changes epoch and uses a fresh cache on source restore/replacement.
    Returned view describes a pinned committed snapshot, not future freshness.
    No full history or permission to act is returned.
    """
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('CREATE TABLE IF NOT EXISTS projection_v1 (project TEXT PRIMARY KEY, payload TEXT NOT NULL, checksum TEXT NOT NULL)')

    def close(self):
        self.db.close()

    def advance(self, journal, *, source_epoch, as_of, page_size, max_delta_rows,
                max_row_bytes, max_delta_bytes, max_state_bytes, max_entries):
        instant(as_of)
        for name, value in [('page_size', page_size), ('max_delta_rows', max_delta_rows),
                            ('max_row_bytes', max_row_bytes), ('max_delta_bytes', max_delta_bytes),
                            ('max_state_bytes', max_state_bytes), ('max_entries', max_entries)]:
            _positive(name, value)
        db = journal._db
        if db.in_transaction or self.db.in_transaction:
            raise Conflict('caller transaction already active')
        source = _source(journal, source_epoch)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT length(CAST(payload AS BLOB)) FROM projection_v1 WHERE project=?', (journal.project,)).fetchone()
            if row is None:
                state = {'schema': 'aco-projection-v1', 'project': journal.project,
                         'source': source, 'as_of': as_of, 'ordinal': 0, 'checkpoint': None,
                         'cursor': 0, 'anchor': None, 'latest': {}, 'future': []}
            else:
                if row[0] > max_state_bytes:
                    raise LimitExceeded('stored state byte budget exceeded')
                payload, checksum = self.db.execute('SELECT payload,checksum FROM projection_v1 WHERE project=?', (journal.project,)).fetchone()
                state = json.loads(payload)
                if canonical(state) != payload or digest(state) != checksum:
                    raise Conflict('projection cache integrity mismatch')
                if (state['schema'], state['project'], state['source']) != ('aco-projection-v1', journal.project, source):
                    raise Conflict('source generation mismatch; use fresh cache')
                if instant(as_of) < instant(state['as_of']):
                    raise Conflict('projection clock regressed')
            latest, future = state['latest'], state['future']
            if len(latest) + len(future) > max_entries:
                raise LimitExceeded('stored entry budget exceeded')

            def activate(seq, event):
                prev = latest.get(event['key'])
                if prev is None or seq > prev[0]:
                    latest[event['key']] = [seq, event]

            # Keep expired latest revisions and pending future events; do not
            # resurrect old versions. Activate pending events before new rows.
            state['future'] = []
            for seq, event in future:
                if event['at'] <= as_of:
                    activate(seq, event)
                else:
                    state['future'].append([seq, event])
            future = state['future']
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
                count = 0
                while last < cursor:
                    page = db.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?', (last, cursor, min(page_size, max_delta_rows-count+1))).fetchall()
                    if not page:
                        raise Conflict('checkpoint cursor missing')
                    for seq, size in page:
                        if count == max_delta_rows or size > max_row_bytes or size > max_delta_bytes-total:
                            raise LimitExceeded('delta budget exceeded')
                        row = db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?', (seq,)).fetchone()
                        _, event = journal._decode(row)
                        if event['at'] <= as_of:
                            activate(seq, event)
                        else:
                            future.append([seq, event])
                        if len(latest) + len(future) > max_entries:
                            raise LimitExceeded('entry budget exceeded')
                        last, state['anchor'] = seq, row[-1]
                        total += size
                        count += 1
                if last != cursor:
                    raise Conflict('checkpoint cursor missing')
                state.update(as_of=as_of, ordinal=ordinal, checkpoint=checkpoint, cursor=cursor)
                # Reuse sealed L01 visibility rules on compact latest entries.
                compact = [pair[1] for pair in latest.values()]
                view, _ = _prefix({'project': journal.project}, compact, as_of)
                result = {k: view[k] for k in ('project', 'current', 'unsupported_fact_ids')}
                result.update(schema='aco-current-v1', checkpoint=checkpoint, cursor=cursor,
                              as_of=as_of, delta_rows=count, action_authorized=False,
                              truth_verified=False)
                payload = canonical(state)
                if len(payload) > max_state_bytes:
                    raise LimitExceeded('new state byte budget exceeded')
                if _source(journal, source_epoch) != source:
                    raise Conflict('source identity changed')
                self.db.execute('INSERT INTO projection_v1 VALUES (?,?,?) ON CONFLICT(project) DO UPDATE SET payload=excluded.payload,checksum=excluded.checksum', (journal.project, payload, digest(state)))
                db.execute('COMMIT')
                self.db.execute('COMMIT')
                return result
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

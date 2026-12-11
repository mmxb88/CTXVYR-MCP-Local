"""L10-C1: persistent, bounded slices of a pinned current-knowledge snapshot.

Trusted append-only source and local staging DB. No task/loop diagnostics or
freshness assertion. New target or clock requires a new job identifier.
"""
import json
import sqlite3
from dataclasses import dataclass

from .anti_loop import _prefix
from .bounded import LimitExceeded, _positive
from .incremental import _source
from .cache_checks import checked_pin
from .graph_checks import checkpoint as _graph_checkpoint
from .journal import Conflict, canonical, _decode_body, instant, nonempty


_SOURCE_REVISION = """SELECT e.id,e.business_key,e.version,e.body,e.sha256,
    n.seq,json_extract(n.body,'$.at') FROM events AS e
    LEFT JOIN events AS n ON n.business_key=e.business_key AND n.version=?
    WHERE e.seq=?"""

@dataclass(frozen=True)
class SliceCaps:
    rows: int
    row_bytes: int
    input_bytes: int
    state_entries: int
    state_bytes: int

    def __post_init__(self):
        for name in ('rows', 'row_bytes', 'input_bytes', 'state_entries', 'state_bytes'):
            _positive(name, getattr(self, name))


class ChunkedProjection:
    """Independent staging jobs; only complete historical views are exposed."""
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('''CREATE TABLE IF NOT EXISTS slice_jobs_v1 (
            project TEXT, job TEXT, source TEXT NOT NULL, at TEXT NOT NULL,
            ordinal INTEGER NOT NULL, checkpoint TEXT, target INTEGER NOT NULL,
            target_anchor TEXT, cursor INTEGER NOT NULL, anchor TEXT,
            entries INTEGER NOT NULL, bytes INTEGER NOT NULL,
            PRIMARY KEY(project,job))''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS slice_latest_v1 (
            project TEXT, job TEXT, key TEXT, seq INTEGER NOT NULL,
            body TEXT NOT NULL, sha TEXT NOT NULL, bytes INTEGER NOT NULL,
            PRIMARY KEY(project,job,key), FOREIGN KEY(project,job)
                REFERENCES slice_jobs_v1(project,job) ON DELETE CASCADE)''')

    def close(self):
        self.db.close()

    def _job(self, project, job):
        state = self.db.execute('SELECT source,at,ordinal,checkpoint,target,target_anchor,cursor,anchor,entries,bytes FROM slice_jobs_v1 WHERE project=? AND job=?', (project, job)).fetchone()
        present = self.db.execute('SELECT 1 FROM slice_latest_v1 WHERE project=? AND job=? LIMIT 1', (project, job)).fetchone()
        if state is None:
            if present:
                raise Conflict('orphaned projection rows')
            return None
        source, at, ordinal, cp, target, target_anchor, cursor, anchor, entries, size = state
        checked_pin([ordinal, cp, target, target_anchor])
        try:
            src = json.loads(source)
            if (type(src) is not list or len(src) != 4 or canonical(src) != source or
                    type(src[1]) is not int or src[1] < 0 or type(src[2]) is not int or src[2] < 0):
                raise ValueError('invalid source')
            nonempty(src[0]); nonempty(src[3]); instant(at)
        except (ValueError, TypeError, RecursionError) as exc:
            raise Conflict('invalid projection identity') from exc
        if (any(type(n) is not int for n in (cursor, entries, size)) or
                not 0 <= entries <= cursor <= target or size < 0 or
                bool(entries) != bool(size) or bool(entries) != bool(present) or
                (cursor == 0 and anchor is not None) or
                (cursor > 0 and (type(anchor) is not str or len(anchor) != 64 or
                    any(c not in '0123456789abcdef' for c in anchor))) or
                (cursor == target and anchor != target_anchor)):
            raise Conflict('invalid projection counters or anchor')
        return state

    def step(self, journal, *, job, source_epoch, as_of, caps):
        nonempty(job)
        instant(as_of)
        if type(caps) is not SliceCaps:
            raise ValueError('explicit slice caps required')
        source = canonical(_source(journal, source_epoch))
        db = journal._db
        if db.in_transaction or self.db.in_transaction or db is self.db:
            raise Conflict('caller transaction active')
        key = (journal.project, job)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            db.execute('BEGIN')
            state = self._job(*key)
            if state is None:
                cp = db.execute('SELECT ordinal,id,cursor FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
                ordinal, checkpoint, target = cp or (0, None, 0)
                target_anchor = self._anchor(db, target)
                cursor, anchor, entries, size = 0, None, 0, 0
                self.db.execute('INSERT INTO slice_jobs_v1 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', (*key, source, as_of, ordinal, checkpoint, target, target_anchor, cursor, anchor, entries, size))
            else:
                src, at, ordinal, checkpoint, target, target_anchor, cursor, anchor, entries, size = state
                if (src, at) != (source, as_of):
                    raise Conflict('job source or clock mismatch; use new job')
            if ordinal and db.execute('SELECT 1 FROM checkpoints WHERE ordinal=? AND id=? AND cursor=?', (ordinal, checkpoint, target)).fetchone() is None:
                raise Conflict('pinned checkpoint missing')
            if self._anchor(db, target) != target_anchor or self._anchor(db, cursor) != anchor:
                raise Conflict('pinned source boundary changed')
            if not (0 <= cursor <= target and 0 <= entries <= cursor and size >= 0):
                raise Conflict('invalid staging counters')
            if entries > caps.state_entries or size > caps.state_bytes:
                raise LimitExceeded('stored state budget exceeded')
            rows = total = 0
            while cursor < target and rows < caps.rows:
                meta = db.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq>? AND seq<=? ORDER BY seq LIMIT 1', (cursor, target)).fetchone()
                if meta is None or meta[0] != cursor + 1:
                    raise Conflict('gap in pinned journal')
                seq, cost = meta
                if cost > caps.row_bytes or cost > caps.input_bytes:
                    raise LimitExceeded('single event exceeds slice budget')
                if cost > caps.input_bytes - total:
                    break
                raw = db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?', (seq,)).fetchone()
                decoded_seq, event = journal._decode(raw)
                if decoded_seq != seq:
                    raise Conflict('decoded sequence mismatch')
                if event['at'] <= as_of:
                    previous = self.db.execute('SELECT bytes,seq FROM slice_latest_v1 WHERE project=? AND job=? AND key=?', (*key, event['key'])).fetchone()
                    if previous is not None and (type(previous[0]) is not int or
                            not 0 < previous[0] <= size or type(previous[1]) is not int or
                            not 1 <= previous[1] <= cursor):
                        raise Conflict('invalid previous projection row')
                    # Account for key, body and checksum bytes (not SQLite overhead).
                    new_size = sum(len(s.encode('utf-8')) for s in (event['key'], raw[4], raw[5]))
                    next_entries = entries + (previous is None)
                    next_size = size - (previous[0] if previous else 0) + new_size
                    if next_entries > caps.state_entries or next_size > caps.state_bytes:
                        raise LimitExceeded('staging state budget exceeded')
                    self.db.execute('INSERT INTO slice_latest_v1 VALUES (?,?,?,?,?,?,?) ON CONFLICT(project,job,key) DO UPDATE SET seq=excluded.seq,body=excluded.body,sha=excluded.sha,bytes=excluded.bytes', (*key, event['key'], seq, raw[4], raw[5], new_size))
                    entries, size = next_entries, next_size
                cursor, anchor = seq, raw[5]
                rows += 1
                total += cost
            if canonical(_source(journal, source_epoch)) != source:
                raise Conflict('source identity changed')
            self.db.execute('UPDATE slice_jobs_v1 SET cursor=?,anchor=?,entries=?,bytes=? WHERE project=? AND job=?', (cursor, anchor, entries, size, *key))
            db.execute('COMMIT')
            self.db.execute('COMMIT')
            return dict(project=key[0], job=job, checkpoint=checkpoint, target=target,
                        cursor=cursor, rows=rows, input_bytes=total, entries=entries,
                        state_bytes=size, complete=cursor == target, action_authorized=False)
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    @staticmethod
    def _anchor(db, seq):
        if not seq:
            return None
        row = db.execute('SELECT sha256 FROM events WHERE seq=?', (seq,)).fetchone()
        if row is None:
            raise Conflict('pinned source boundary missing')
        return row[0]

    def completed_view(self, project, job, *, max_entries, max_state_bytes):
        """Materialize a completed, historical current view; separate output caps."""
        _positive('max_entries', max_entries)
        _positive('max_state_bytes', max_state_bytes)
        self.db.execute('BEGIN')
        try:
            state = self._job(project, job)
            if state is None or state[4] != state[6]:
                raise Conflict('job incomplete')
            _, at, _, cp, target, _, _, _, entries, size = state
            if entries > max_entries or size > max_state_bytes:
                raise LimitExceeded('view state budget exceeded')
            compact = self._compact((project, job), state, max_entries, max_state_bytes)
            view, _ = _prefix({'project': project}, compact, at)
            result = dict(project=project, checkpoint=cp, cursor=target, as_of=at,
                          current=view['current'], unsupported_fact_ids=view['unsupported_fact_ids'],
                          historical=True, action_authorized=False, truth_verified=False)
            self.db.execute('COMMIT')
            return result
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def _compact(self, key, state, max_entries, max_state_bytes, source_db=None):
        """Read bounded compact rows inside the caller's staging transaction.

        Optional source comparison uses indexed sequence lookups, not history replay.
        It proves membership and latest visible revision under source lineage,
        not completeness against a coordinated cache rewrite.
        """
        _, at, ordinal, cp, target, target_anchor, _, _, entries, size = state
        if entries > max_entries or size > max_state_bytes:
            raise LimitExceeded('compact view exceeds budget')
        if source_db is not None:
            if ordinal and source_db.execute('SELECT 1 FROM checkpoints WHERE ordinal=? AND id=? AND cursor=?',
                    (ordinal, cp, target)).fetchone() is None:
                raise Conflict('projection checkpoint missing from source')
            if self._anchor(source_db, target) != target_anchor:
                raise Conflict('projection source anchor mismatch')
        compact, total, last = [], 0, 0
        for k, seq, body, sha, cost in self.db.execute('SELECT key,seq,body,sha,bytes FROM slice_latest_v1 WHERE project=? AND job=? ORDER BY seq', key):
            _graph_checkpoint()
            if (any(type(v) is not str for v in (k, body, sha)) or
                    type(seq) is not int or not last < seq <= target or type(cost) is not int):
                raise Conflict('invalid projection row structure')
            try:
                actual = sum(len(v.encode('utf-8')) for v in (k, body, sha))
                total += actual
                if total > max_state_bytes or len(compact) >= max_entries:
                    raise LimitExceeded('compact view exceeds budget')
                event = _decode_body(body, sha)
                if (event['key'] != k or
                        event['at'] > at or cost != actual):
                    raise Conflict('staged row integrity mismatch')
            except (TypeError, UnicodeError, RecursionError) as exc:
                raise Conflict('invalid projection row encoding') from exc
            except ValueError as exc:
                if isinstance(exc, (Conflict, LimitExceeded)):
                    raise
                raise Conflict('invalid projection event') from exc
            if source_db is not None:
                # Combine the two indexed probes in one SQLite statement.
                # Bind NULL at the signed integer boundary to avoid overflow.
                next_version = event['version'] + 1 if event['version'] < 2**63-1 else None
                source = source_db.execute(_SOURCE_REVISION, (next_version, seq)).fetchone()
                if source is None or source[:5] != (event['id'], k, event['version'], body, sha):
                    raise Conflict('projection row differs from source')
                # Journal._append guarantees monotonic time and consecutive
                # revisions per key. Expiry is deliberately ignored.
                if source[5] is not None and source[5] <= target:
                    try:
                        instant(source[6])
                    except (ValueError, TypeError) as exc:
                        raise Conflict('invalid successor timestamp') from exc
                    if source[6] <= at:
                        raise Conflict('projection contains superseded visible revision')
            compact.append(event)
            last = seq
        if (len(compact), total) != (entries, size):
            raise Conflict('staging totals mismatch')
        return compact

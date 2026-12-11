"""Resumable pinned L06 replay; bounded source reads, advisory only."""
import json
import sqlite3

from .graph_checks import checkpoint as _graph_checkpoint
from .anti_loop import PREFIX, _prefix
from .bounded import LimitExceeded, _positive
from .chunked import SliceCaps, ChunkedProjection
from .incremental import _source
from .incremental_loops import _check_entries, _record, _report
from .journal import Conflict, canonical, digest, instant, nonempty


class ChunkedLoops:
    """One persistent job per (project, job); trusted append-only source.

    Each receipt is replayed from its exact prefix in bounded slices. This
    bounds reads per call, not total work or physical CPU/RAM. No partial
    report is exposed. Change time, source epoch or limits with a new job.
    """
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS loop_jobs_v1 (project TEXT, job TEXT, payload TEXT NOT NULL, checksum TEXT NOT NULL, PRIMARY KEY(project,job))')

    def close(self):
        self.db.close()

    def _load(self, key, caps):
        row = self.db.execute('SELECT length(CAST(payload AS BLOB)) FROM loop_jobs_v1 WHERE project=? AND job=?', key).fetchone()
        if row is None:
            return None
        if row[0] > caps.state_bytes:
            raise LimitExceeded('stored replay state byte budget exceeded')
        body, sha = self.db.execute('SELECT payload,checksum FROM loop_jobs_v1 WHERE project=? AND job=?', key).fetchone()
        s = json.loads(body)
        if canonical(s) != body or digest(s) != sha:
            raise Conflict('replay state integrity mismatch')
        return s

    @staticmethod
    def _bound(s, caps):
        # Count replay entries and track containers, including bounded action tails.
        _check_entries(s, caps.state_entries)
        if len(canonical(s)) > caps.state_bytes:
            raise LimitExceeded('replay state byte budget exceeded')

    def step(self, journal, *, job, source_epoch, as_of, caps, max_attempts,
             max_stagnant, max_cycle_period, max_receipts):
        nonempty(job)
        instant(as_of)
        if type(caps) is not SliceCaps:
            raise ValueError('explicit slice caps required')
        limits = dict(max_attempts=max_attempts, max_stagnant=max_stagnant,
                      max_cycle_period=max_cycle_period, max_receipts=max_receipts)
        for name, value in limits.items():
            _graph_checkpoint()
            _positive(name, value)
        key = (journal.project, job)
        db = journal._db
        if db is self.db or db.in_transaction or self.db.in_transaction:
            raise Conflict('caller transaction active')
        source = _source(journal, source_epoch)
        anchor = ChunkedProjection._anchor
        self.db.execute('BEGIN IMMEDIATE')
        try:
            db.execute('BEGIN')
            s = self._load(key, caps)
            if s is None:
                cp = db.execute('SELECT ordinal,cursor,length(CAST(id AS BLOB)) FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
                ordinal, target, size = cp or (0, 0, 0)
                if size > caps.row_bytes or size > caps.input_bytes:
                    raise LimitExceeded('checkpoint byte budget exceeded')
                checkpoint = db.execute('SELECT id FROM checkpoints WHERE ordinal=?', (ordinal,)).fetchone()[0] if cp else None
                s = dict(schema='aco-chunked-loops-v1', project=key[0], job=job,
                         source=source, as_of=as_of, limits=limits, ordinal=ordinal,
                         checkpoint=checkpoint, cursor=target, target_anchor=anchor(db,target),
                         scan=0, scan_anchor=None, replay=0, replay_anchor=None,
                         phase='scan', pending=None, latest={}, future=[], tracks={}, report=None)
            else:
                size = 0
            if (s['schema'], s['project'], s['job'], s['source'], s['as_of'], s['limits']) != ('aco-chunked-loops-v1', key[0], job, source, as_of, limits):
                raise Conflict('job identity mismatch; use new job')
            target = s['cursor']
            if s['ordinal'] and db.execute('SELECT 1 FROM checkpoints WHERE ordinal=? AND id=? AND cursor=?', (s['ordinal'], s['checkpoint'], target)).fetchone() is None:
                raise Conflict('pinned checkpoint missing')
            for seq, sha in ((target,s['target_anchor']), (s['scan'],s['scan_anchor']), (s['replay'],s['replay_anchor'])):
                _graph_checkpoint()
                if not 0 <= seq <= target or anchor(db,seq) != sha:
                    raise Conflict('pinned boundary changed')
            self._bound(s, caps)
            rows, total = 0, size
            phase = s['phase']
            if phase not in ('scan', 'replay', 'final', 'done'):
                raise Conflict('invalid replay phase')
            if phase != 'done':
                field = 'scan' if phase == 'scan' else 'replay'
                end = s['scan'] - 1 if phase == 'replay' else target
                at = s['pending']['at'] if phase == 'replay' else as_of
                while s[field] < end and rows < caps.rows:
                    _graph_checkpoint()
                    meta = db.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq>? AND seq<=? ORDER BY seq LIMIT 1', (s[field],end)).fetchone()
                    if meta is None or meta[0] != s[field]+1:
                        raise Conflict('gap in pinned journal')
                    seq, cost = meta
                    if cost > min(caps.row_bytes,caps.input_bytes):
                        raise LimitExceeded('single event exceeds slice budget')
                    if cost > caps.input_bytes-total:
                        break
                    raw = db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?', (seq,)).fetchone()
                    actual, e = journal._decode(raw)
                    if actual != seq:
                        raise Conflict('decoded sequence mismatch')
                    s[field], s[field+'_anchor'] = seq, raw[-1]
                    rows, total = rows+1, total+cost
                    if phase == 'scan':
                        if e['key'].startswith(PREFIX) and e['at'] <= as_of:
                            if sum(t['count'] for t in s['tracks'].values()) >= max_receipts:
                                raise Conflict('attempt receipt budget exceeded')
                            s.update(phase='replay', pending=e, replay=0, replay_anchor=None, latest={})
                            break
                    elif e['at'] <= at:
                        s['latest'][e['key']] = e
                        self._bound(s,caps)
                if phase == 'scan' and s['phase'] == 'scan' and s['scan'] == target:
                    s.update(phase='final', replay=0, replay_anchor=None, latest={})
                elif phase in ('replay','final') and s['replay'] == end:
                    # One compact graph projection at most per call; never drop entries.
                    snapshot, latest = _prefix(s,list(s['latest'].values()),at)
                    if phase == 'replay':
                        _record(s['tracks'],s['pending'],snapshot,latest,max_cycle_period)
                        s.update(phase='scan',pending=None,replay=0,replay_anchor=None,latest={})
                    else:
                        s.update(phase='done',report=_report(s,snapshot,limits),latest={})
            self._bound(s,caps)
            if _source(journal,source_epoch) != source:
                raise Conflict('source identity changed')
            self.db.execute('INSERT INTO loop_jobs_v1 VALUES (?,?,?,?) ON CONFLICT(project,job) DO UPDATE SET payload=excluded.payload,checksum=excluded.checksum', (*key,canonical(s),digest(s)))
            db.execute('COMMIT')
            self.db.execute('COMMIT')
            return dict(project=key[0],job=job,checkpoint=s['checkpoint'],target=target,
                        scan=s['scan'],replay=s['replay'],phase=s['phase'],rows=rows,
                        input_bytes=total,complete=s['phase']=='done',report=s['report'],
                        historical=True,action_authorized=False)
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

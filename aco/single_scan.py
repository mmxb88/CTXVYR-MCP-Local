"""Single-scan pinned L06 replay for globally monotonic receipt times."""
import json
import sqlite3

from .graph_checks import checkpoint as _graph_checkpoint
from .anti_loop import PREFIX, _prefix
from .bounded import LimitExceeded, _positive
from .chunked import SliceCaps, ChunkedProjection
from .incremental import _source
from .incremental_loops import ReplayRequired, _activate, _check_entries, _record, _report
from .journal import Conflict, canonical, digest, instant, nonempty


class SingleScanLoops:
    """One persistent job per (project, job); trusted append-only source.

    A globally regressing receipt time requires the unchanged L10-C2 path.
    Source rows are decoded once per completed job; compact projections and
    pending future scans are still repeated. No physical resource guarantee.
    """
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS loop_jobs_v2 (project TEXT, job TEXT, payload TEXT NOT NULL, checksum TEXT NOT NULL, PRIMARY KEY(project,job))')

    def close(self):
        self.db.close()

    def _load(self, key, caps):
        row = self.db.execute('SELECT length(CAST(payload AS BLOB)) FROM loop_jobs_v2 WHERE project=? AND job=?', key).fetchone()
        if row is None:
            return None
        if row[0] > caps.state_bytes:
            raise LimitExceeded('stored replay state byte budget exceeded')
        body, sha = self.db.execute('SELECT payload,checksum FROM loop_jobs_v2 WHERE project=? AND job=?', key).fetchone()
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
                s = dict(schema='aco-single-scan-loops-v1', project=key[0], job=job,
                         source=source, as_of=as_of, limits=limits, ordinal=ordinal,
                         checkpoint=checkpoint, cursor=target, target_anchor=anchor(db,target),
                         scan=0, scan_anchor=None, replay=0, replay_anchor=None,
                         phase='scan', watermark=None, latest={}, future=[], tracks={}, report=None)
            else:
                size = 0
            if (s['schema'], s['project'], s['job'], s['source'], s['as_of'], s['limits']) != ('aco-single-scan-loops-v1', key[0], job, source, as_of, limits):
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
            if phase not in ('scan', 'done'):
                raise Conflict('invalid replay phase')
            if phase == 'scan':
                while s['scan'] < target and rows < caps.rows:
                    _graph_checkpoint()
                    meta = db.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq>? AND seq<=? ORDER BY seq LIMIT 1', (s['scan'],target)).fetchone()
                    if meta is None or meta[0] != s['scan']+1:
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
                    if e['key'].startswith(PREFIX) and e['at'] <= as_of:
                        if s['watermark'] is not None and e['at'] < s['watermark']:
                            raise ReplayRequired('global receipt time regressed; use L10-C2')
                        if sum(t['count'] for t in s['tracks'].values()) >= max_receipts:
                            raise Conflict('attempt receipt budget exceeded')
                        self._advance(s,e['at'])
                        snapshot, latest = self._snapshot(s,e['at'])
                        _record(s['tracks'],e,snapshot,latest,max_cycle_period)
                    if s['watermark'] is not None and e['at'] <= s['watermark']:
                        _activate(s,seq,e)
                    else:
                        s['future'].append([seq,e])
                    s['scan'], s['scan_anchor'] = seq, raw[-1]
                    rows, total = rows+1, total+cost
                    self._bound(s,caps)
                if s['scan'] == target:
                    self._advance(s,as_of)
                    snapshot, _ = self._snapshot(s,as_of)
                    s.update(phase='done',report=_report(s,snapshot,limits),latest={},future=[])
            self._bound(s,caps)
            if _source(journal,source_epoch) != source:
                raise Conflict('source identity changed')
            self.db.execute('INSERT INTO loop_jobs_v2 VALUES (?,?,?,?) ON CONFLICT(project,job) DO UPDATE SET payload=excluded.payload,checksum=excluded.checksum', (*key,canonical(s),digest(s)))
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

    @staticmethod
    def _advance(s, at):
        pending = []
        for seq, e in s['future']:
            _graph_checkpoint()
            if e['at'] <= at:
                _activate(s,seq,e)
            else:
                pending.append([seq,e])
        s['future'] = pending
        s['watermark'] = at

    @staticmethod
    def _snapshot(s, at):
        return _prefix(s,[e for _, e in s['latest'].values()],at)

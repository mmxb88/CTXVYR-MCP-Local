"""Opt-in integrated incremental diagnostics; atomic publication, not cache commit."""
import json
import sqlite3
from pathlib import Path

from .bounded import LimitExceeded, _positive
from .compact_diagnostics import assess_compact
from .incremental import IncrementalProjection, _source
from .incremental_loops import IncrementalLoops
from .journal import Conflict, canonical, digest, instant
from .stability import _identity

PROJECTION_KEYS = frozenset(('source_epoch', 'as_of', 'page_size', 'max_delta_rows',
    'max_row_bytes', 'max_delta_bytes', 'max_state_bytes', 'max_entries'))
LOOP_EXTRA = frozenset(('max_attempts', 'max_stagnant', 'max_cycle_period',
    'max_receipts', 'max_replay_visits', 'max_projection_entries'))


def _combine(current, loops):
    identity = _identity(current)
    if any(_identity(r) != identity for r in (current['context'], current['progress'],
            current['contradictions'], current['reflection'], loops)):
        raise Conflict('diagnostic snapshot mismatch')
    context, progress, contradictions, reflection = (current[k] for k in
        ('context', 'progress', 'contradictions', 'reflection'))
    if {r['key']: r['effective'] for r in progress['tasks']} != {
            r['task']: r['effective'] for r in loops['items']}:
        raise Conflict('diagnostic task projection mismatch')
    reasons = []
    if not any(e['kind'] == 'objective' for e in context['entries']):
        reasons.append('no_active_objective')
    if not progress['tasks']:
        reasons.append('no_tasks')
    if contradictions['disagreements']:
        reasons.append('unresolved_disagreement')
    if contradictions['excluded'] or context['unsupported_count']:
        reasons.append('unavailable_evidence_or_claims')
    if any(r['effective'] in ('blocked', 'review_required') for r in progress['tasks']):
        reasons.append('task_blocked_or_review_required')
    if any(r['signals'] for r in loops['items']):
        reasons.append('loop_signal')
    if any(r['status'] != 'review_proposed' for r in reflection['items']):
        reasons.append('review_not_proposed')
    if context['omitted_count']:
        reasons.append('context_omissions')
    return dict(schema='aco-unified-v1', **dict(zip(
        ('project', 'checkpoint', 'cursor', 'as_of'), identity)),
        status='review_required' if reasons else 'no_detected_signal',
        reasons=sorted(reasons), context=context, progress=progress,
        contradictions=contradictions, reflection=reflection, loops=loops,
        history_verified=False, action_authorized=False, truth_verified=False)


class UnifiedDiagnostics:
    """Private trusted cache directory; serialize cooperating publishers.

    Child caches can advance independently on failure. Only a complete report
    is published; last_report is historical, never proof of source freshness.
    Caller must use a fresh directory and epoch on source restoration.
    """
    def __init__(self, root):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(root / 'published.sqlite', isolation_level=None)
        self.projection = self.loops = None
        try:
            self.db.execute('CREATE TABLE IF NOT EXISTS unified_v1 (project TEXT PRIMARY KEY, source TEXT NOT NULL, ordinal INTEGER NOT NULL, as_of TEXT NOT NULL, payload TEXT NOT NULL, checksum TEXT NOT NULL)')
            self.projection = IncrementalProjection(root / 'current.sqlite')
            self.loops = IncrementalLoops(root / 'loops.sqlite')
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.projection is not None:
            self.projection.close()
        if self.loops is not None:
            self.loops.close()
        self.db.close()

    def last_report(self, project, *, report_bytes):
        """Return last published bytes (possibly stale), or None; no live claim."""
        _positive('report_bytes', report_bytes)
        self.db.execute('BEGIN')
        try:
            size = self.db.execute('SELECT length(CAST(payload AS BLOB)) FROM unified_v1 WHERE project=?', (project,)).fetchone()
            if size is None:
                result = None
            else:
                if size[0] > report_bytes:
                    raise LimitExceeded('stored report exceeds output budget')
                payload, checksum = self.db.execute('SELECT payload,checksum FROM unified_v1 WHERE project=?', (project,)).fetchone()
                report = json.loads(payload)
                if canonical(report) != payload or digest(report) != checksum or report['project'] != project:
                    raise Conflict('published report integrity mismatch')
                result = payload.encode('ascii')
            self.db.execute('COMMIT')
            return result
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def advance(self, journal, *, projection_limits, loop_limits, context_bytes,
                report_bytes, max_attempts_per_issue, max_proposals):
        _positive('report_bytes', report_bytes)
        if type(projection_limits) is not dict or set(projection_limits) != PROJECTION_KEYS:
            raise ValueError('invalid projection limits')
        if type(loop_limits) is not dict or set(loop_limits) != LOOP_EXTRA:
            raise ValueError('invalid loop limits')
        opts, extra = dict(projection_limits), dict(loop_limits)
        for key, value in extra.items():
            _positive(key, value)
        at = opts['as_of']
        instant(at)
        source = _source(journal, opts['source_epoch'])
        db = journal._db
        if db.in_transaction or self.db.in_transaction:
            raise Conflict('caller transaction already active')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            previous = self.db.execute('SELECT source,ordinal,as_of FROM unified_v1 WHERE project=?', (journal.project,)).fetchone()
            if previous and (previous[0] != canonical(source) or at < previous[2]):
                raise Conflict('published generation or clock regressed')
            current = json.loads(assess_compact(self.projection, journal,
                projection_limits=opts, context_bytes=context_bytes, report_bytes=report_bytes,
                max_attempts_per_issue=max_attempts_per_issue, max_proposals=max_proposals))
            loop_result = self.loops.advance(journal, **opts, **extra)
            result = _combine(current, loop_result['report'])
            if (result['project'], result['as_of']) != (journal.project, at):
                raise Conflict('unexpected diagnostic identity')
            payload = canonical(result)
            if len(payload) > report_bytes:
                raise LimitExceeded('unified report exceeds output budget')
            # Both children own their transactions. Pin the final committed source
            # checkpoint while publishing; writers after return can stale it.
            db.execute('BEGIN')
            try:
                cp = db.execute('SELECT ordinal,cursor,length(CAST(id AS BLOB)) FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
                ordinal, cursor, size = cp or (0, 0, 0)
                if size > min(opts['max_row_bytes'], opts['max_delta_bytes']):
                    raise LimitExceeded('checkpoint byte budget exceeded')
                checkpoint = db.execute('SELECT id FROM checkpoints WHERE ordinal=?', (ordinal,)).fetchone()[0] if cp else None
                if (checkpoint, cursor) != (result['checkpoint'], result['cursor']) or _source(journal, opts['source_epoch']) != source:
                    raise Conflict('source changed before publication')
                if previous and ordinal < previous[1]:
                    raise Conflict('published checkpoint regressed')
                self.db.execute('INSERT INTO unified_v1 VALUES (?,?,?,?,?,?) ON CONFLICT(project) DO UPDATE SET source=excluded.source,ordinal=excluded.ordinal,as_of=excluded.as_of,payload=excluded.payload,checksum=excluded.checksum',
                    (journal.project, canonical(source), ordinal, at, payload, digest(result)))
                self.db.execute('COMMIT')
                db.execute('COMMIT')
                return payload.encode('ascii')
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

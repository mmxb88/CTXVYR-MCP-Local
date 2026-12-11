"""Opt-in current diagnostics over L09-B; not a replacement for L08."""
import json

from .anti_loop import _prefix, _Snapshot
from .bounded import LimitExceeded, _positive
from .context import build_context
from .contradictions import project_contradictions
from .incremental import _source
from .journal import Conflict, canonical, digest, instant
from .progress import project_progress
from .reflection import plan_reflection


def assess_compact(projection, journal, *, projection_limits, context_bytes,
                   report_bytes, max_attempts_per_issue, max_proposals):
    """Advance L09-B, then assess a matching pinned compact snapshot.

    Only L02-L05 are included. Their latest visible revisions (including
    expired/unsupported entries) suffice; valid L05 receipts are immutable.
    L06/L07 historical loop analysis and L08 history digest are NOT computed.
    A failed assessment may leave a valid advanced cache, never a partial
    report. A returned snapshot is advisory, not a freshness guarantee.
    """
    _positive('report_bytes', report_bytes)
    _positive('max_attempts_per_issue', max_attempts_per_issue)
    if type(context_bytes) is not int or context_bytes < 0:
        raise ValueError('invalid context_bytes')
    if type(max_proposals) is not int or max_proposals < 0:
        raise ValueError('invalid max_proposals')
    if type(projection_limits) is not dict or set(projection_limits) != {
        'source_epoch', 'as_of', 'page_size', 'max_delta_rows', 'max_row_bytes',
        'max_delta_bytes', 'max_state_bytes', 'max_entries'}:
        raise ValueError('invalid projection limits')
    opts = dict(projection_limits)
    at = opts['as_of']
    instant(at)
    expected_source = _source(journal, opts['source_epoch'])
    view = projection.advance(journal, **opts)
    db = projection.db
    if db.in_transaction:
        raise Conflict('cache transaction already active')
    db.execute('BEGIN')
    try:
        size = db.execute('SELECT length(CAST(payload AS BLOB)) FROM projection_v1 WHERE project=?', (journal.project,)).fetchone()
        if size is None:
            raise Conflict('projection missing')
        if size[0] > opts['max_state_bytes']:
            raise LimitExceeded('stored state byte budget exceeded')
        payload, checksum = db.execute('SELECT payload,checksum FROM projection_v1 WHERE project=?', (journal.project,)).fetchone()
        state = json.loads(payload)
        if canonical(state) != payload or digest(state) != checksum:
            raise Conflict('projection cache integrity mismatch')
        if (state['schema'], state['source'], state['project'], state['as_of'],
            state['checkpoint'], state['cursor']) != ('aco-projection-v1',
                expected_source, journal.project, at, view['checkpoint'], view['cursor']):
            raise Conflict('projection changed; discard assessment')
        if len(state['latest']) + len(state['future']) > opts['max_entries']:
            raise LimitExceeded('stored entry budget exceeded')
        compact = [pair[1] for pair in sorted(state['latest'].values(), key=lambda pair: pair[0])]
        reconstructed, _ = _prefix({'project': journal.project}, compact, at)
        if any(reconstructed[k] != view[k] for k in ('project', 'current', 'unsupported_fact_ids')):
            raise Conflict('projection view mismatch')
        reconstructed.update(checkpoint=state['checkpoint'], cursor=state['cursor'])
        snapshot = _Snapshot(reconstructed, at)
        context = json.loads(build_context(snapshot, as_of=at, budget_bytes=context_bytes))
        progress = project_progress(snapshot, as_of=at)
        contradictions = project_contradictions(snapshot, as_of=at)
        reflection = plan_reflection(snapshot, as_of=at,
            max_attempts_per_issue=max_attempts_per_issue, max_proposals=max_proposals)
        if _source(journal, opts['source_epoch']) != expected_source:
            raise Conflict('source identity changed')
        result = {'schema': 'aco-compact-diagnostics-v1', 'project': journal.project,
                  'checkpoint': state['checkpoint'], 'cursor': state['cursor'],
                  'as_of': at, 'delta_rows': view['delta_rows'],
                  'context': context, 'progress': progress,
                  'contradictions': contradictions, 'reflection': reflection,
                  'coverage': 'current_only', 'loops_evaluated': False,
                  'history_verified': False, 'action_authorized': False,
                  'truth_verified': False}
        encoded = canonical(result).encode('ascii')
        if len(encoded) > report_bytes:
            raise LimitExceeded('compact diagnostics report exceeds output budget')
        db.execute('COMMIT')
        return encoded
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise

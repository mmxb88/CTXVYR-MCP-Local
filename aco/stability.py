"""Advisory integration of L02-L07 over matching committed snapshots."""
import json

from .anti_loop import _Snapshot, _prefix
from .bounded import _positive, _read, diagnose_bounded, LimitExceeded
from .context import build_context
from .contradictions import project_contradictions
from .journal import Conflict, canonical, digest, instant
from .progress import project_progress
from .reflection import plan_reflection

READ_LIMITS = ('page_size', 'max_rows', 'max_row_bytes', 'max_total_bytes')
LOOP_LIMITS = READ_LIMITS + ('max_replay_visits', 'max_projection_entries',
    'max_attempts', 'max_stagnant', 'max_cycle_period', 'max_receipts')


def _identity(report):
    return tuple(report[k] for k in ('project', 'checkpoint', 'cursor', 'as_of'))


def assess_stability(journal, *, as_of, context_bytes, report_bytes,
                     loop_limits, max_attempts_per_issue, max_proposals):
    """Return canonical JSON bytes or raise; never grant action permission.

    Two bounded reads are required because L07 owns its read transaction.
    Matching checkpoint identities rely on L01's append-only trusted writer.
    Limits apply per read; report_bytes bounds output, not intermediate RAM.
    """
    instant(as_of)
    _positive('report_bytes', report_bytes)
    if type(context_bytes) is not int or context_bytes < 0:
        raise ValueError('invalid context_bytes')
    if type(loop_limits) is not dict or set(loop_limits) != set(LOOP_LIMITS):
        raise ValueError('invalid loop limits')
    options = dict(loop_limits)
    for name in LOOP_LIMITS:
        _positive(name, options[name])
    _positive('max_attempts_per_issue', max_attempts_per_issue)
    if type(max_proposals) is not int or not 0 <= max_proposals <= 2**63-1:
        raise ValueError('invalid max_proposals')
    meta, history = _read(journal, **{k: options[k] for k in READ_LIMITS})
    state, _ = _prefix(meta, history, as_of)
    state.update(meta)
    snapshot = _Snapshot(state, as_of)
    context = json.loads(build_context(snapshot, as_of=as_of, budget_bytes=context_bytes))
    progress = project_progress(snapshot, as_of=as_of)
    contradictions = project_contradictions(snapshot, as_of=as_of)
    reflection = plan_reflection(snapshot, as_of=as_of,
        max_attempts_per_issue=max_attempts_per_issue, max_proposals=max_proposals)
    loops = diagnose_bounded(journal, as_of=as_of, **options)
    if any(_identity(r) != _identity(context) for r in
           (progress, contradictions, reflection, loops)):
        raise Conflict('snapshot identity changed; discard entire assessment')
    # Diagnostics do not depend on the optional entries selected by L02.
    reasons = []
    if not any(e['kind'] == 'objective' for e in state['current']):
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
    result = {'schema': 'aco-stability-v1', 'project': meta['project'],
              'checkpoint': meta['checkpoint'], 'cursor': meta['cursor'], 'as_of': as_of,
              'status': 'review_required' if reasons else 'no_detected_signal',
              'reasons': sorted(reasons), 'context': context, 'progress': progress,
              'contradictions': contradictions, 'reflection': reflection, 'loops': loops,
              'action_authorized': False, 'truth_verified': False,
              'history_digest': digest(history)}
    payload = canonical(result).encode('ascii')
    if len(payload) > report_bytes:
        raise LimitExceeded('complete stability report exceeds output budget')
    return payload

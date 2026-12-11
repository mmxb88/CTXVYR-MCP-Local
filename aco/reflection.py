"""Read-only bounded review proposals for exact structured disagreements."""
from .graph_checks import checkpoint as _graph_checkpoint
from .contradictions import project_contradictions
from .journal import Conflict, digest, instant

PREFIX = 'review:'
FIELDS = frozenset(('coordinate', 'basis', 'outcome'))
PRIORITY = {'fact_conflict': 0, 'hypothesis_review': 1,
            'hypothesis_disagreement': 2}


class _Snapshot:
    def __init__(self, state, as_of):
        self.state = state
        self.as_of = as_of

    def recover(self, *, as_of):
        if as_of != self.as_of:
            raise Conflict('snapshot time mismatch')
        return self.state


def _hex_digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in '0123456789abcdef' for c in value))


def _review(event):
    v = event['value']
    if (event['kind'] != 'decision' or event['version'] != 1
            or event['supersedes'] is not None or event['expires'] is not None
            or not isinstance(v, dict) or set(v) != FIELDS
            or not isinstance(v['coordinate'], list) or len(v['coordinate']) != 3
            or any(not isinstance(s, str) or not s.strip() for s in v['coordinate'])
            or not _hex_digest(v['basis'])
            or v['outcome'] not in ('inconclusive', 'reviewed')
            or event['key'] != PREFIX + digest(v['coordinate']) + ':' + v['basis']):
        raise Conflict('malformed review record: ' + event['id'])
    return tuple(v['coordinate']), v['basis']


def plan_reflection(journal, *, as_of, max_attempts_per_issue, max_proposals):
    """Return advisory proposals only; never execute or record a review.

    A basis fingerprints current L04 alternatives and evidence IDs, not
    wall time, checkpoints or unrelated events. An immutable decision record
    consumes that basis once, and the coordinate's cumulative attempt budget.
    The host must serialize review admission and persist trustworthy receipts;
    a proposal is not an authorization or a reservation.
    """
    if type(max_attempts_per_issue) is not int or max_attempts_per_issue < 1:
        raise ValueError('positive integer max_attempts_per_issue required')
    if type(max_proposals) is not int or max_proposals < 0:
        raise ValueError('nonnegative integer max_proposals required')
    now = instant(as_of)
    state = journal.recover(as_of=as_of)
    report = project_contradictions(_Snapshot(state, as_of), as_of=as_of)
    attempted = {}
    for e in state['history']:
        _graph_checkpoint()
        if instant(e['at']) > now or not e['key'].startswith(PREFIX):
            continue
        coordinate, basis = _review(e)
        bases = attempted.setdefault(coordinate, set())
        if basis in bases:
            raise Conflict('duplicate review basis: ' + e['id'])
        bases.add(basis)

    items = []
    proposals = 0
    ordered = sorted(report['disagreements'], key=lambda d: (
        PRIORITY[d['category']], d['scope'], d['subject'], d['predicate']))
    for d in ordered:
        _graph_checkpoint()
        coordinate = (d['scope'], d['subject'], d['predicate'])
        basis = digest({'coordinate': list(coordinate), 'category': d['category'],
                        'alternatives': d['alternatives']})
        seen = attempted.get(coordinate, set())
        if len(seen) >= max_attempts_per_issue:
            status = 'attempt_limit_reached'
        elif basis in seen:
            status = 'await_new_basis'
        elif proposals >= max_proposals:
            status = 'deferred'
        else:
            status = 'review_proposed'
            proposals += 1
        items.append({'coordinate': list(coordinate), 'basis': basis,
                      'category': d['category'], 'alternatives': d['alternatives'],
                      'status': status, 'attempts_recorded': len(seen),
                      'attempts_remaining': max(0, max_attempts_per_issue - len(seen)),
                      'review_key': PREFIX + digest(list(coordinate)) + ':' + basis,
                      'resolution': 'unresolved'})
    return {'schema': 'aco-reflection-v1', 'project': state['project'],
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'],
            'as_of': as_of, 'max_attempts_per_issue': max_attempts_per_issue,
            'max_proposals': max_proposals, 'proposals': proposals,
            'items': items, 'excluded': report['excluded'],
            'action_authorized': False}

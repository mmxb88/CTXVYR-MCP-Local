"""Persistent advisory review receipts in the original append-only journal."""
from dataclasses import dataclass

from .bounded import _positive
from .journal import Conflict, digest, instant, nonempty, normalize

PREFIX = 'logic:review:'


@dataclass(frozen=True)
class ReviewPolicy:
    max_attempts: int
    max_proposals: int

    def __post_init__(self):
        _positive('max_attempts', self.max_attempts)
        if type(self.max_proposals) is not int or not 0 <= self.max_proposals <= 2**63-1:
            raise ValueError('invalid max_proposals')


def _coordinate(value):
    if type(value) is not list or len(value) != 3:
        raise Conflict('invalid review coordinate')
    for part in value:
        nonempty(part)
    return tuple(value)


def _key(project, coordinate, basis):
    nonempty(project)
    if type(basis) is not str or len(basis) != 64 or any(c not in '0123456789abcdef' for c in basis):
        raise Conflict('invalid review basis')
    return PREFIX + digest({'project': project, 'coordinate': list(coordinate), 'basis': basis})


def make_receipt(project, item, *, at, source, outcome):
    """Build, but do not commit, a trusted host's explicit review receipt.

    Host must actually perform review, check pin freshness and serialize
    admission/commit; a proposal is neither a reservation nor authorization.
    """
    if item['status'] != 'review_proposed' or outcome not in ('reviewed', 'inconclusive'):
        raise Conflict('receipt requires proposed review and explicit outcome')
    coordinate = _coordinate(item['coordinate'])
    basis = item['basis']
    key = _key(project, coordinate, basis)
    if item['receipt_key'] != key:
        raise Conflict('receipt project or key mismatch')
    return normalize(dict(id=key, key=key, kind='decision', version=1, at=at,
        source=source, supersedes=None, expires=None, evidence=[],
        value=dict(project=project, coordinate=list(coordinate), basis=basis, outcome=outcome)))


def _receipt(event, project):
    v = event['value']
    if (type(v) is not dict or set(v) != {'project','coordinate','basis','outcome'}
            or v['project'] != project or v['outcome'] not in ('reviewed','inconclusive')
            or event['kind'] != 'decision' or event['version'] != 1
            or event['supersedes'] is not None or event['expires'] is not None
            or event['evidence']):
        raise Conflict('malformed logic review receipt')
    coordinate = _coordinate(v['coordinate'])
    key = _key(project, coordinate, v['basis'])
    if event['id'] != key or event['key'] != key:
        raise Conflict('logic review receipt identity mismatch')
    return coordinate, v['basis']


def plan_reviews(pin, history, active, as_of, reviews, policy, tick):
    """Use the audit's exact read snapshot and shared visit budget."""
    attempted = {}
    for event in history:
        tick()
        if event['at'] > as_of or not event['key'].startswith(PREFIX):
            continue
        coordinate, basis = _receipt(event, pin['project'])
        seen = attempted.setdefault(coordinate, set())
        if basis in seen:
            raise Conflict('duplicate logic review receipt')
        seen.add(basis)
    items, proposals = [], 0
    for review in reviews:
        tick()
        coordinate = _coordinate(review['disagreement']['coordinate'])
        pending = list(review['affected'])
        for alternative in review['disagreement']['alternatives']:
            tick()
            pending.extend(alternative['ids'])
        # Fingerprint active immutable events and their explicit proof/rule/premise
        # closure. No keyword-based inference of relevance or claim of truth.
        dependencies = {}
        while pending:
            tick()
            ident = pending.pop()
            if ident in dependencies:
                continue
            event = active.get(ident)
            if event is None:
                raise Conflict('review dependency unavailable')
            dependencies[ident] = digest(event)
            pending.extend(event['evidence'])
            if event['key'].startswith('logic:derive:'):
                pending.append(event['value']['rule'])
                pending.extend(event['value']['premises'])
        basis = digest(dict(review=review, dependencies=dependencies))
        seen = attempted.get(coordinate, set())
        if basis in seen:
            status = 'await_new_basis'
        elif len(seen) >= policy.max_attempts:
            status = 'attempt_limit_reached'
        elif proposals >= policy.max_proposals:
            status = 'deferred'
        else:
            proposals += 1
            status = 'review_proposed'
        items.append(dict(coordinate=list(coordinate), basis=basis,
            receipt_key=_key(pin['project'], coordinate, basis), review_id=review['review_id'],
            dependency_ids=sorted(dependencies), status=status, attempts_recorded=len(seen),
            attempts_remaining=max(0, policy.max_attempts-len(seen)), resolution='unresolved'))
    return dict(schema='aco-logic-audit-v3', review_items=items, review_proposals=proposals,
        review_receipts_persisted=True, review_receipts_written=0)

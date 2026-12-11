"""Opt-in advisory quarantine of structured claims, not a retrieval filter."""
import json

from .anti_loop import _prefix
from .bounded import LimitExceeded, _read
from .claim_support import SupportCaps, audit_claim_support, _audit_claim_support
from .graph_checks import checkpoint
from .journal import Conflict, canonical
from .sdk import CognitiveSession
from .source_trust import TrustPolicy, audit_source_trust, _audit_source_trust


def audit_quarantine(session, *, policy, attestations, review_at, caps):
    """Combine fresh direct-support and source audits on the same source pin.

    No caller-supplied reports, no mutation and no authorization. Transitive
    authentication is not established here; candidates require further review.
    Each child audit has its own caps; output and join visits are bounded too.
    """
    return _audit_quarantine(session, policy=policy, attestations=attestations,
        review_at=review_at, caps=caps)[0]


def _audit_quarantine(session, *, policy, attestations, review_at, caps, snapshot=None, structured=False):
    if (type(session) is not CognitiveSession or type(policy) is not TrustPolicy
            or type(caps) is not SupportCaps):
        raise ValueError('explicit session, policy and caps required')
    pin = session.describe()
    if snapshot is None:
        support = json.loads(audit_claim_support(session, caps=caps))
        trust = json.loads(audit_source_trust(session, policy=policy,
            attestations=attestations, review_at=review_at, caps=caps))
    else:
        support = _audit_claim_support(session, caps=caps, snapshot=snapshot, structured=True)
        trust = _audit_source_trust(session, policy=policy,
            attestations=attestations, review_at=review_at, caps=caps, snapshot=snapshot, structured=True)
    for report, schema in ((support, 'aco-claim-support-v1'),
                           (trust, 'aco-source-trust-v1')):
        if (report.get('schema') != schema or any(report.get(k) != pin[k]
                for k in ('project', 'checkpoint', 'cursor', 'as_of', 'resume_token'))
                or any(report.get(k) is not False for k in ('truth_verified',
                       'action_authorized', 'journal_write_authorized'))):
            raise Conflict('quarantine child report mismatch')
    if trust.get('policy_revision') != policy.revision or trust.get('review_at') != review_at:
        raise Conflict('quarantine policy mismatch')
    remaining = caps.visits

    def tick():
        nonlocal remaining
        if remaining == 0:
            raise LimitExceeded('quarantine join visit budget exceeded')
        remaining -= 1
        checkpoint()

    sources = {}
    for proof in trust['evidence']:
        tick()
        if proof['id'] in sources:
            raise Conflict('duplicate evidence status')
        sources[proof['id']] = proof['status']
    claims, seen = [], set()
    for claim in support['claims']:
        tick()
        if claim['id'] in seen:
            raise Conflict('duplicate claim status')
        seen.add(claim['id'])
        reasons = []
        if claim['status'] != 'exact_declaration' or not claim['matching_ids']:
            reasons.append('support:' + claim['status'])
        if claim['kind'] != 'fact':
            reasons.append('not_fact')
        untrusted = []
        for ident in claim['matching_ids'] + claim['contrary_ids'] + claim['other_ids']:
            tick()
            status = sources.get(ident, 'unavailable')
            if status != 'authenticated':
                untrusted.append(dict(id=ident, status=status))
        if untrusted:
            reasons.append('direct_source_not_authenticated')
        claims.append(dict(id=claim['id'], kind=claim['kind'],
            disposition='quarantined' if reasons else 'direct_review_candidate',
            reasons=reasons, untrusted_direct=untrusted, truth_verified=False))
    report = dict(schema='aco-claim-quarantine-v1',
        **{k: pin[k] for k in ('project', 'checkpoint', 'cursor', 'as_of', 'resume_token')},
        policy_revision=policy.revision, review_at=review_at, claims=claims,
        transitive_authentication_verified=False, retrieval_filtered=False,
        truth_verified=False, action_authorized=False,
        journal_write_authorized=False)
    payload = canonical(report).encode('ascii')
    if len(payload) > caps.output_bytes:
        raise LimitExceeded('quarantine output budget exceeded')
    session.describe()
    return (report if structured else payload), trust


def audit_transitive_quarantine(session, *, policy, attestations, review_at, caps):
    """Propagate unavailable or unauthenticated evidence through exact ID edges.

    Opt-in read-only report. Existing direct audit remains unchanged. Each
    stage has explicit caps; no truth inference or retrieval enforcement.
    """
    return _audit_transitive_quarantine(session, policy=policy, attestations=attestations,
        review_at=review_at, caps=caps)


def _audit_transitive_quarantine(session, *, policy, attestations, review_at, caps, structured=False):
    if (type(session) is not CognitiveSession or type(policy) is not TrustPolicy
            or type(caps) is not SupportCaps):
        raise ValueError('explicit session, policy and caps required')
    pin = session.describe()
    meta, history = _read(session.journal, min(128, caps.rows), caps.rows,
                          caps.row_bytes, caps.input_bytes)
    if len(history) != meta['cursor'] or any(meta[k] != pin[k] for k in meta):
        raise Conflict('transitive snapshot mismatch')
    state, latest = _prefix(meta, history, session.as_of)
    # Private, synchronous snapshot only. Never cache across calls or phases.
    # All stages retain their independent visit/output budgets and pin checks.
    direct, trust = _audit_quarantine(session, policy=policy, attestations=attestations,
        review_at=review_at, caps=caps, snapshot=(meta, history, state, latest), structured=True)
    session.describe()
    remaining = caps.visits

    def tick():
        nonlocal remaining
        if not remaining:
            raise LimitExceeded('transitive quarantine visit budget exceeded')
        remaining -= 1
        checkpoint()

    for _ in history:
        tick()
    current = {e['id']: e for e in latest.values()}
    sources = {e['id']: e['status'] for e in trust['evidence']}
    if set(sources) != {i for i, e in current.items() if e['kind'] == 'evidence'}:
        raise Conflict('transitive evidence set mismatch')
    effective = {}
    evidence = []
    # Journal append only accepts references to earlier evidence IDs. Scan
    # in committed sequence order, not key order; superseded IDs never revive.
    for e in history:
        tick()
        ident = e['id']
        if ident not in sources:
            continue
        blocked = []
        for ref in e['evidence']:
            tick()
            if ref in sources and ref not in effective:
                raise Conflict('noncausal evidence dependency')
            if not effective.get(ref, False):
                blocked.append(ref)
        ok = sources[ident] == 'authenticated' and not blocked
        effective[ident] = ok
        evidence.append(dict(id=ident, source_status=sources[ident],
            closure_authenticated=ok, blocked_dependencies=blocked))
    claims = []
    for c in direct['claims']:
        tick()
        e = current.get(c['id'])
        if e is None:
            raise Conflict('transitive claim set mismatch')
        blocked = []
        for ref in e['evidence']:
            tick()
            if not effective.get(ref, False):
                blocked.append(ref)
        reasons = list(c['reasons'])
        if blocked:
            reasons.append('evidence_closure_not_authenticated')
        claims.append(dict(c, reasons=reasons, blocked_dependencies=blocked,
            closure_authenticated=bool(e['evidence']) and not blocked,
            disposition='quarantined' if reasons else 'closure_review_candidate'))
    report = dict(direct, schema='aco-transitive-quarantine-v1',
        claims=claims, evidence=evidence, transitive_authentication_verified=False,
        closure_authentication_evaluated=True)
    payload = canonical(report).encode('ascii')
    if len(payload) > caps.output_bytes:
        raise LimitExceeded('transitive quarantine output budget exceeded')
    session.describe()
    return report if structured else payload

"""Opt-in fail-closed admission of a complete model context, not truth inference."""
from dataclasses import dataclass, field

from .bounded import LimitExceeded
from .claim_quarantine import _audit_transitive_quarantine
from .claim_support import SupportCaps
from .graph_checks import checkpoint
from .journal import Conflict, instant
from .source_trust import TrustPolicy


@dataclass(frozen=True)
class ExchangeTrust:
    policy: TrustPolicy = field(repr=False)
    attestations: tuple = field(repr=False)
    review_at: str
    caps: SupportCaps

    def __post_init__(self):
        if (type(self.policy) is not TrustPolicy or type(self.attestations) is not tuple
                or type(self.caps) is not SupportCaps):
            raise ValueError('explicit host trust inputs required')
        instant(self.review_at)


def admit(session, context, trust):
    """Check all transmitted entries; never drop a required or optional entry.

    The trusted host supplies current policy/time at both boundaries. Host
    objectives, constraints, decisions and artifacts are not factual verdicts.
    Every supplied evidence ID must have an authenticated active closure.
    Only structured fact candidates may pass; hypotheses and other facts fail.
    """
    if type(trust) is not ExchangeTrust:
        raise ValueError('explicit exchange trust required')
    pin = session.describe()
    if any(context.get(k) != pin[k] for k in ('project','checkpoint','cursor','as_of')):
        raise Conflict('trust context pin mismatch')
    report = _audit_transitive_quarantine(session, policy=trust.policy,
        attestations=trust.attestations, review_at=trust.review_at, caps=trust.caps, structured=True)
    if (report.get('schema') != 'aco-transitive-quarantine-v1'
            or any(report.get(k) != pin[k] for k in ('project','checkpoint','cursor','as_of','resume_token'))
            or report.get('policy_revision') != trust.policy.revision
            or report.get('review_at') != trust.review_at
            or report.get('closure_authentication_evaluated') is not True
            or any(report.get(k) is not False for k in ('truth_verified','action_authorized','journal_write_authorized'))):
        raise Conflict('trust audit mismatch')
    remaining = trust.caps.visits

    def tick():
        nonlocal remaining
        if not remaining:
            raise LimitExceeded('exchange trust visit budget exceeded')
        remaining -= 1
        checkpoint()

    claims, evidence = {}, {}
    for c in report['claims']:
        tick(); claims[c['id']] = c['disposition']
    for e in report['evidence']:
        tick(); evidence[e['id']] = e['closure_authenticated'] is True
    entries = {}
    for level in ('immediate','working','retrieved'):
        for e in context[level]:
            tick()
            ident, kind = e['id'], e['kind']
            if ident in entries:
                raise Conflict('duplicate context entry')
            entries[ident] = e
            if (kind == 'hypothesis' or
                    (kind == 'fact' and claims.get(ident) != 'closure_review_candidate') or
                    (kind == 'evidence' and not evidence.get(ident, False))):
                raise Conflict('strict context refused: ' + level)
    for e in entries.values():
        for ref in e['evidence']:
            tick()
            if ref not in entries or entries[ref]['kind'] != 'evidence' or not evidence.get(ref, False):
                raise Conflict('strict context evidence closure refused')
    session.describe()
    return dict(schema='aco-exchange-trust-v1', policy_revision=trust.policy.revision,
                review_at=trust.review_at, truth_verified=False)

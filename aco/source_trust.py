"""Opt-in detached source authentication using host-provisioned HMAC keys."""
import hmac
import re
from dataclasses import dataclass, field

from .anti_loop import _prefix
from .bounded import LimitExceeded, _read
from .claim_support import SupportCaps
from .graph_checks import checkpoint
from .journal import Conflict, canonical, instant
from .sdk import CognitiveSession


def _label(value):
    if type(value) is not str or not value.strip() or len(value) > 256:
        raise ValueError('bounded nonempty identity required')
    value.encode('utf-8')


@dataclass(frozen=True)
class SourceKey:
    key_id: str
    source: str
    secret: bytes = field(repr=False)
    valid_from: str
    valid_until: str
    revoked: bool = False

    def __post_init__(self):
        _label(self.key_id); _label(self.source)
        if type(self.secret) is not bytes or len(self.secret) != 32:
            raise ValueError('32-byte host secret required')
        if instant(self.valid_from) >= instant(self.valid_until) or type(self.revoked) is not bool:
            raise ValueError('invalid key validity or revocation')


@dataclass(frozen=True)
class TrustPolicy:
    project: str
    source_epoch: str
    revision: str
    keys: tuple

    def __post_init__(self):
        for value in (self.project, self.source_epoch, self.revision):
            _label(value)
        if type(self.keys) is not tuple or any(type(k) is not SourceKey for k in self.keys):
            raise ValueError('explicit immutable source keys required')
        if len({k.key_id for k in self.keys}) != len(self.keys):
            raise ValueError('duplicate key ID')


@dataclass(frozen=True)
class Attestation:
    evidence_id: str
    key_id: str
    issued_at: str
    mac: str = field(repr=False)

    def __post_init__(self):
        _label(self.evidence_id); _label(self.key_id)
        instant(self.issued_at)
        if type(self.mac) is not str or re.fullmatch('[0-9a-f]{64}', self.mac) is None:
            raise ValueError('canonical HMAC-SHA256 required')


def _message(policy, proof, attestation):
    return canonical(['aco-source-attestation-v1', policy.project, policy.source_epoch,
                      attestation.key_id, attestation.issued_at, proof]).encode('ascii')


def audit_source_trust(session, *, policy, attestations, review_at, caps):
    """Authenticate latest evidence on one pin; no truth or action decisions.

    Host supplies a current policy and trusted review time, never journal data.
    Revoked keys are rejected even when reviewing an earlier snapshot. HMAC
    authenticates possession of a shared key, not independent authorship.
    """
    return _audit_source_trust(session, policy=policy, attestations=attestations,
        review_at=review_at, caps=caps)


def _audit_source_trust(session, *, policy, attestations, review_at, caps, snapshot=None, structured=False):
    if (type(session) is not CognitiveSession or type(policy) is not TrustPolicy
            or type(caps) is not SupportCaps or type(attestations) is not tuple):
        raise ValueError('explicit session, policy, attestations and caps required')
    pin = session.describe()
    if (policy.project, policy.source_epoch) != (pin['project'], session.source_epoch):
        raise Conflict('source trust policy scope mismatch')
    if instant(review_at) < instant(session.as_of):
        raise ValueError('review time precedes snapshot')
    if len(policy.keys) > caps.rows or len(attestations) > caps.rows:
        raise LimitExceeded('source trust record budget exceeded')
    remaining = caps.visits

    def tick():
        nonlocal remaining
        if remaining == 0:
            raise LimitExceeded('source trust visit budget exceeded')
        remaining -= 1
        checkpoint()

    keys, supplied = {}, {}
    for key in policy.keys:
        tick(); keys[key.key_id] = key
    for att in attestations:
        tick()
        if type(att) is not Attestation or att.evidence_id in supplied:
            raise Conflict('invalid or duplicate attestation')
        supplied[att.evidence_id] = att
    if snapshot is None:
        meta, history = _read(session.journal, min(128, caps.rows), caps.rows,
                              caps.row_bytes, caps.input_bytes)
    else:
        meta, history, state, latest = snapshot
    if len(history) != meta['cursor'] or any(meta[k] != pin[k] for k in meta):
        raise Conflict('source trust snapshot mismatch')
    for _ in history:
        tick()
    if snapshot is None:
        state, latest = _prefix(meta, history, session.as_of)
    active = {e['id'] for e in state['current']}
    proofs = {e['id']: e for e in latest.values() if e['kind'] == 'evidence'}
    if set(supplied) - set(proofs):
        raise Conflict('attestation outside latest visible evidence')
    results = []
    for ident, proof in sorted(proofs.items()):
        tick()
        att = supplied.get(ident)
        key = keys.get(att.key_id) if att is not None else None
        if ident not in active:
            status = 'unavailable'
        elif att is None:
            status = 'unsigned'
        elif key is None:
            status = 'unknown_key'
        elif key.source != proof['source']:
            status = 'source_mismatch'
        elif key.revoked:
            status = 'revoked_key'
        elif not (key.valid_from <= proof['at'] <= att.issued_at <= session.as_of
                  and key.valid_from <= review_at < key.valid_until):
            status = 'outside_validity'
        else:
            expected = hmac.digest(key.secret, _message(policy, proof, att), 'sha256').hex()
            status = 'authenticated' if hmac.compare_digest(expected, att.mac) else 'invalid_mac'
        results.append(dict(id=ident, source=proof['source'], status=status,
                            key_id=att.key_id if att else None, truth_verified=False))
    report = dict(schema='aco-source-trust-v1', **meta, as_of=session.as_of,
        resume_token=session.token, policy_revision=policy.revision, review_at=review_at,
        evidence=results, truth_verified=False, action_authorized=False,
        journal_write_authorized=False)
    payload = canonical(report).encode('ascii')
    if len(payload) > caps.output_bytes:
        raise LimitExceeded('source trust output budget exceeded')
    session.describe()
    return report if structured else payload

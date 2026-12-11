"""Opt-in exact structured evidence review, not semantic truth inference."""
from dataclasses import dataclass

from .anti_loop import _prefix
from .bounded import LimitExceeded, _positive, _read
from .contradictions import PREFIX, _claim
from .graph_checks import checkpoint
from .journal import Conflict, canonical
from .sdk import CognitiveSession


@dataclass(frozen=True)
class SupportCaps:
    rows: int
    row_bytes: int
    input_bytes: int
    visits: int
    output_bytes: int

    def __post_init__(self):
        for name in ('rows', 'row_bytes', 'input_bytes', 'visits', 'output_bytes'):
            _positive(name, getattr(self, name))


def _coordinate(literal):
    return tuple(literal[k] for k in ('scope', 'subject', 'predicate'))


def _declaration(proof, project):
    content = proof['value']['content']
    if type(content) is not dict or content.get('schema') != 'aco-evidence-assertion-v1':
        return None
    if set(content) != {'schema', 'project', 'claim'} or content['project'] != project:
        raise Conflict('invalid structured evidence declaration')
    return _claim(dict(kind='fact', key='claim:declaration', value=content['claim'], id=proof['id']))


def audit_claim_support(session, *, caps):
    """Review exact, direct declarations on one pinned journal snapshot.

    Unstructured evidence is not interpreted. A matching declaration is a
    self-reported assertion, not an authenticated or independently true fact.
    Nothing is committed or authorized; existing retrieval is unchanged.
    """
    return _audit_claim_support(session, caps=caps)


def _audit_claim_support(session, *, caps, snapshot=None, structured=False):
    if type(session) is not CognitiveSession or type(caps) is not SupportCaps:
        raise ValueError('explicit session and support caps required')
    pin = session.describe()
    journal, at = session.journal, session.as_of
    if snapshot is None:
        meta, history = _read(journal, min(128, caps.rows), caps.rows, caps.row_bytes, caps.input_bytes)
    else:
        meta, history, state, latest = snapshot
    if len(history) != meta['cursor'] or any(meta[k] != pin[k] for k in meta):
        raise Conflict('support snapshot mismatch')
    remaining = caps.visits

    def tick():
        nonlocal remaining
        if remaining == 0:
            raise LimitExceeded('support visit budget exceeded')
        remaining -= 1
        checkpoint()

    if snapshot is None:
        state, latest = _prefix(meta, history, at)
    active = {e['id']: e for e in state['current']}
    claims, values = [], {}
    for key, e in sorted(latest.items()):
        tick()
        if not key.startswith(PREFIX):
            continue
        v = _claim(e)
        claims.append((e, v))
        if e['expires'] is None or e['expires'] > at:
            values.setdefault(_coordinate(v), set()).add(canonical(v['value']))
    results = []
    for e, v in claims:
        tick()
        matches, contrary, other = [], [], []
        unavailable = e['id'] not in active
        # Only direct declarations can match. The full evidence closure must
        # remain active, including dependencies that are not declarations.
        pending, seen = list(e['evidence']), set()
        while pending:
            tick()
            ident = pending.pop()
            if ident in seen:
                continue
            seen.add(ident)
            proof = active.get(ident)
            if proof is None or proof['kind'] != 'evidence':
                unavailable = True
                continue
            pending.extend(proof['evidence'])
        for ident in e['evidence']:
            tick()
            proof = active.get(ident)
            if proof is None or proof['kind'] != 'evidence':
                continue
            declared = _declaration(proof, journal.project)
            if declared is None or _coordinate(declared) != _coordinate(v):
                other.append(ident)
            elif canonical(declared['value']) == canonical(v['value']):
                matches.append(ident)
            else:
                contrary.append(ident)
        if unavailable:
            status = 'unavailable'
        elif len(values.get(_coordinate(v), ())) > 1:
            status = 'disputed_claim'
        elif contrary:
            status = 'contrary_declaration'
        elif matches:
            status = 'exact_declaration'
        else:
            status = 'no_exact_declaration'
        results.append(dict(id=e['id'], kind=e['kind'], status=status,
            matching_ids=matches, contrary_ids=contrary, other_ids=other,
            truth_verified=False))
    report = dict(schema='aco-claim-support-v1', **meta, as_of=at,
        resume_token=session.token, claims=results, truth_verified=False,
        action_authorized=False, journal_write_authorized=False)
    payload = canonical(report).encode('ascii')
    if len(payload) > caps.output_bytes:
        raise LimitExceeded('support output budget exceeded')
    session.describe()
    return report if structured else payload

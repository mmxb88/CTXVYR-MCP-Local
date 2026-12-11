"""Read-only exact-value disagreement projection; never decides truth."""
from .graph_checks import checkpoint as _graph_checkpoint
from .journal import Conflict, canonical, instant

PREFIX = 'claim:'
FIELDS = frozenset(('scope', 'subject', 'predicate', 'value'))


def _claim(event):
    v = event['value']
    if (event['kind'] not in ('fact', 'hypothesis')
            or not event['key'][len(PREFIX):].strip()
            or not isinstance(v, dict) or set(v) != FIELDS
            or any(not isinstance(v[k], str) or not v[k].strip()
                   for k in ('scope', 'subject', 'predicate'))
            or type(v['value']) not in (str, int, bool)):
        raise Conflict('malformed structured claim: ' + event['id'])
    return v


def project_contradictions(journal, *, as_of):
    """Compare current assertions of explicitly single-valued predicates.

    The caller defines exact scope/subject/predicate semantics. Distinct
    canonical scalar values disagree; no fuzzy matching or truth inference.
    All output is derived from one committed snapshot; no journal mutation.
    """
    now = instant(as_of)
    state = journal.recover(as_of=as_of)
    latest = {}
    for event in state['history']:
        _graph_checkpoint()
        if instant(event['at']) <= now:
            latest[event['key']] = event
    active = {e['id']: e for e in state['current']}

    def proof_closure(event):
        seen = set()
        pending = list(event['evidence'])
        while pending:
            _graph_checkpoint()
            ident = pending.pop()
            if ident in seen:
                continue
            proof = active.get(ident)
            if proof is None or proof['kind'] != 'evidence':
                return None
            seen.add(ident)
            pending.extend(proof['evidence'])
        return sorted(seen)

    groups = {}
    excluded = []
    for key, event in sorted(latest.items()):
        _graph_checkpoint()
        if not key.startswith(PREFIX):
            continue
        v = _claim(event)
        if event['expires'] is not None and instant(event['expires']) <= now:
            excluded.append({'id': event['id'], 'reason': 'expired'})
            continue
        proofs = proof_closure(event)
        if (event['id'] not in active or proofs is None
                or (event['kind'] == 'fact' and not proofs)):
            excluded.append({'id': event['id'], 'reason': 'evidence_unavailable'})
            continue
        coordinate = (v['scope'], v['subject'], v['predicate'])
        alternatives = groups.setdefault(coordinate, {})
        bucket = alternatives.setdefault(canonical(v['value']),
                                         {'value': v['value'], 'claims': []})
        bucket['claims'].append({'id': event['id'], 'key': key,
                                 'kind': event['kind'], 'source': event['source'],
                                 'evidence_ids': proofs})

    disagreements = []
    for coordinate, alternatives in sorted(groups.items()):
        _graph_checkpoint()
        if len(alternatives) < 2:
            continue
        buckets = [alternatives[k] for k in sorted(alternatives)]
        fact_values = sum(any(c['kind'] == 'fact' for c in b['claims'])
                          for b in buckets)
        if fact_values >= 2:
            category = 'fact_conflict'
        elif fact_values == 1:
            category = 'hypothesis_review'
        else:
            category = 'hypothesis_disagreement'
        disagreements.append({'scope': coordinate[0], 'subject': coordinate[1],
                              'predicate': coordinate[2], 'category': category,
                              'alternatives': buckets, 'resolution': 'unresolved'})
    return {'schema': 'aco-contradictions-v1', 'project': state['project'],
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'],
            'as_of': as_of, 'disagreements': disagreements, 'excluded': excluded}

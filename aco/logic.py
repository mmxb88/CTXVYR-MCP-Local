"""L12-A: audit explicit ground implications, not natural-language truth."""
from collections import defaultdict, deque
from dataclasses import dataclass

from .anti_loop import _prefix
from .bounded import LimitExceeded, _positive, _read
from .contradictions import _claim
from .graph_checks import checkpoint
from .journal import Conflict, canonical, digest, instant
from .logic_reviews import ReviewPolicy, plan_reviews

RULE = 'logic:rule:'
DERIVE = 'logic:derive:'


@dataclass(frozen=True)
class LogicCaps:
    rows: int
    row_bytes: int
    input_bytes: int
    visits: int
    output_bytes: int

    def __post_init__(self):
        for name in ('rows', 'row_bytes', 'input_bytes', 'visits', 'output_bytes'):
            _positive(name, getattr(self, name))


def _literal(v):
    if (type(v) is not dict or set(v) != {'scope', 'subject', 'predicate', 'value'}
            or any(type(v[k]) is not str or not v[k].strip()
                   for k in ('scope', 'subject', 'predicate'))
            or type(v['value']) not in (str, int, bool)):
        raise Conflict('invalid logic literal')
    return canonical(v)


def audit_logic(journal, *, as_of, caps, propagate=False, review_policy=None):
    """Check ground rules and immutable premise IDs in one bounded snapshot.

    Rules are caller-declared constraints, not learned truths. The result is
    diagnostic only: even matched rules cannot establish factual soundness.
    Historical reads are bounded, not incremental. No physical quota claim.
    """
    instant(as_of)
    if type(propagate) is not bool:
        raise ValueError('propagate must be boolean')
    if review_policy is not None and (type(review_policy) is not ReviewPolicy or not propagate):
        raise ValueError('explicit propagation and review policy required')
    if type(caps) is not LogicCaps:
        raise ValueError('explicit logic caps required')
    if journal._db.in_transaction:
        raise Conflict('independent logic snapshot required')
    pin, history = _read(journal, min(128, caps.rows), caps.rows,
                         caps.row_bytes, caps.input_bytes)
    if len(history) != pin['cursor']:
        raise Conflict('journal sequence gap')
    remaining = caps.visits

    def tick():
        nonlocal remaining
        if remaining == 0:
            raise LimitExceeded('logic visit budget exceeded')
        remaining -= 1
        checkpoint()

    state, latest = _prefix(pin, history, as_of)
    active = {e['id']: e for e in state['current']}
    facts, rules, derived, issues = {}, {}, {}, []
    values = defaultdict(lambda: defaultdict(list))

    def note(ident, reason):
        issues.append({'id': ident, 'reason': reason})

    def supported(e):
        pending, seen = list(e['evidence']), set()
        while pending:
            tick()
            ref = pending.pop()
            if ref in seen:
                continue
            p = active.get(ref)
            if p is None or p['kind'] != 'evidence':
                return False
            seen.add(ref)
            pending.extend(p['evidence'])
        return True

    def add_value(ident, v):
        values[(v['scope'], v['subject'], v['predicate'])][canonical(v['value'])].append(ident)

    for key, e in sorted(latest.items()):
        tick()
        ident, v = e['id'], e['value']
        if e['kind'] in ('objective', 'constraint') and (ident not in active or not supported(e)):
            note(ident, 'critical_unavailable')
        if key.startswith('claim:'):
            v = _claim(e)
            if e['kind'] == 'fact' and ident in active and supported(e):
                facts[ident] = _literal(v)
                add_value(ident, v)
        elif key.startswith(RULE):
            if (e['kind'] != 'constraint' or not key[len(RULE):].strip()
                    or type(v) is not dict or set(v) != {'if', 'then'}
                    or type(v['if']) is not list or not v['if']):
                raise Conflict('malformed logic rule: ' + ident)
            args = []
            for arg in v['if']:
                tick()
                args.append(_literal(arg))
            if len(set(args)) != len(args):
                raise Conflict('duplicate rule antecedent')
            conclusion = _literal(v['then'])
            if ident in active and supported(e):
                rules[ident] = (sorted(args), conclusion)
        elif key.startswith(DERIVE):
            if (e['kind'] != 'decision' or not key[len(DERIVE):].strip()
                    or type(v) is not dict or set(v) != {'rule', 'premises', 'conclusion'}
                    or type(v['rule']) is not str or not v['rule'].strip()
                    or type(v['premises']) is not list or not v['premises']
                    or any(type(p) is not str or not p.strip() for p in v['premises'])
                    or len(set(v['premises'])) != len(v['premises'])):
                raise Conflict('malformed derivation: ' + ident)
            lit = _literal(v['conclusion'])
            if ident in active and supported(e):
                derived[ident] = (v, lit)
            else:
                note(ident, 'derivation_unavailable')

    # A contradictory base coordinate cannot provide an unambiguous premise.
    disputed = {i for group in values.values() if len(group) > 1
                for ids in group.values() for i in ids}
    known = {i: v for i, v in facts.items() if i not in disputed}
    waiting, users = {}, defaultdict(list)
    for ident, (v, _) in sorted(derived.items()):
        tick()
        waiting[ident] = 0
        for p in v['premises']:
            tick()
            if p in derived:
                waiting[ident] += 1
                users[p].append(ident)
    queue = deque(i for i in waiting if waiting[i] == 0)
    matched, processed = [], set()
    while queue:
        tick()
        ident = queue.popleft()
        processed.add(ident)
        v, lit = derived[ident]
        rule = rules.get(v['rule'])
        premises = []
        for p in v['premises']:
            tick()
            premises.append(known.get(p))
        if rule is None:
            note(ident, 'rule_unavailable')
        elif any(p is None for p in premises):
            note(ident, 'premise_unavailable_or_disputed')
        elif (sorted(premises), lit) != rule:
            note(ident, 'rule_mismatch')
        else:
            known[ident] = lit
            matched.append(ident)
            add_value(ident, v['conclusion'])
        for child in users[ident]:
            tick()
            waiting[child] -= 1
            if waiting[child] == 0:
                queue.append(child)
    for ident in sorted(set(derived) - processed):
        tick()
        note(ident, 'cycle_or_cycle_dependency')
    disagreements = []
    for coordinate, group in sorted(values.items()):
        tick()
        if len(group) > 1:
            disagreements.append({'coordinate': list(coordinate),
                'alternatives': [{'canonical_value': v, 'ids': sorted(ids)}
                                 for v, ids in sorted(group.items())]})
    result = dict(schema='aco-logic-audit-v1', **pin, as_of=as_of,
        matched_rules=sorted(matched), issues=sorted(issues, key=lambda r: (r['id'], r['reason'])),
        disagreements=disagreements, status='review_required' if issues or disagreements else 'no_detected_issue',
        truth_verified=False, action_authorized=False)
    if propagate:
        result.update(_propagate(pin, matched, users, disagreements, tick))
    if review_policy is not None:
        result.update(plan_reviews(pin, history, active, as_of, result['conflict_reviews'], review_policy, tick))
    payload = canonical(result).encode('ascii')
    if len(payload) > caps.output_bytes:
        raise LimitExceeded('logic output budget exceeded')
    return payload


def _propagate(pin, matched, users, disagreements, tick):
    """Conservative quarantine; never resolve a conflict by choosing a side.

    Follow only previously matched derivations, with one traversal per
    disagreement coordinate. All traversals share the original visit budget.
    Stable review IDs are advisory deduplication keys, not persisted receipts.
    """
    eligible = set(matched)
    quarantined, reviews = set(), []
    for disagreement in disagreements:
        tick()
        roots = set()
        for alternative in disagreement['alternatives']:
            tick()
            for ident in alternative['ids']:
                tick()
                roots.add(ident)
        seen = set(roots)
        pending = deque(sorted(roots))
        while pending:
            tick()
            ident = pending.popleft()
            for child in users.get(ident, ()):
                tick()
                if child in eligible and child not in seen:
                    seen.add(child)
                    pending.append(child)
        affected = sorted(seen & eligible)
        quarantined.update(affected)
        review = dict(disagreement=disagreement, affected=affected)
        review['review_id'] = digest(dict(project=pin['project'], **review))
        reviews.append(review)
    return dict(schema='aco-logic-audit-v2', syntactic_matches=sorted(eligible),
        matched_rules=sorted(eligible - quarantined), quarantined=sorted(quarantined),
        conflict_reviews=reviews, review_receipts_persisted=False)

"""Deterministic, byte-budgeted context; no model or external actions."""
from .graph_checks import checkpoint as _graph_checkpoint
from .journal import Conflict, canonical, instant


class BudgetExceeded(ValueError):
    def __init__(self, budget, required):
        self.budget = budget
        self.required = required
        super().__init__(f'critical context requires {required} bytes; budget={budget}')


CRITICAL = frozenset(('objective', 'constraint'))
ORDER = {'objective': 0, 'constraint': 1, 'decision': 2, 'fact': 3,
         'hypothesis': 4, 'artifact': 5, 'evidence': 6}


def build_context(journal, *, as_of, budget_bytes):
    """Return canonical ASCII JSON bytes; never a partial critical context.

    Budget counts the entire returned envelope, not model tokens. The journal
    remains unchanged. Selection operates on one committed recovery snapshot.
    """
    if type(budget_bytes) is not int or budget_bytes < 0:
        raise ValueError('budget_bytes must be a nonnegative integer')
    now = instant(as_of)
    state = journal.recover(as_of=as_of)
    latest = {}
    for e in state['history']:
        _graph_checkpoint()
        if instant(e['at']) <= now:
            latest[e['key']] = e
    active = {e['id']: e for e in state['current']}
    # Expired critical revisions must not silently disappear or fall back.
    for e in latest.values():
        _graph_checkpoint()
        if e['kind'] in CRITICAL and e['id'] not in active:
            raise Conflict('critical entry unavailable: ' + e['id'])

    def order(ident):
        e = active[ident]
        return ORDER[e['kind']], e['key'], ident

    def closure(ident):
        found = set()
        pending = [ident]
        while pending:
            _graph_checkpoint()
            ref = pending.pop()
            if ref in found:
                continue
            e = active.get(ref)
            if e is None:
                return None
            found.add(ref)
            for dep in e['evidence']:
                _graph_checkpoint()
                if dep not in active or active[dep]['kind'] != 'evidence':
                    return None
                pending.append(dep)
        return found

    critical = set()
    optional = []
    # Exclusions are explicit counts, not an unbounded list of omitted IDs.
    unsupported = set(state['unsupported_fact_ids'])
    for ident in sorted(active, key=order):
        _graph_checkpoint()
        dependencies = closure(ident)
        if active[ident]['kind'] in CRITICAL:
            if dependencies is None:
                raise Conflict('critical evidence unavailable: ' + ident)
            critical.update(dependencies)
        elif dependencies is None:
            unsupported.add(ident)
        else:
            optional.append((ident, dependencies))

    eligible = {ident for ident, _ in optional} | critical
    # Fixed-width decimal counters are unnecessary: every candidate is encoded
    # in full and checked; greedy selection need not maximize utilization.
    def encode(selected):
        return canonical({
            'schema': 'aco-context-v1', 'project': state['project'],
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'],
            'as_of': as_of, 'entries': [active[i] for i in sorted(selected, key=order)],
            'omitted_count': len(eligible - selected),
            'unsupported_count': len(unsupported),
        }).encode('ascii')

    selected = set(critical)
    payload = encode(selected)
    if len(payload) > budget_bytes:
        raise BudgetExceeded(budget_bytes, len(payload))
    for ident, dependencies in optional:
        _graph_checkpoint()
        if ident in selected:
            continue
        candidate = selected | dependencies
        encoded = encode(candidate)
        if len(encoded) <= budget_bytes:
            selected, payload = candidate, encoded
    return payload

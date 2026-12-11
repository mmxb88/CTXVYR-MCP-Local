"""Read-only task projection from one L01 snapshot; no action authorization."""
import heapq

from .graph_checks import checkpoint as _graph_checkpoint
from .journal import Conflict, instant

PREFIX = 'task:'
FIELDS = frozenset(('objective', 'critical_ids', 'status', 'depends_on', 'pins'))
STATUSES = frozenset(('pending', 'in_progress', 'blocked', 'complete'))


def _strings(value):
    return (isinstance(value, list)
            and all(isinstance(s, str) and s.strip() for s in value)
            and value == sorted(set(value)))


def _task(e):
    v = e['value']
    if (e['kind'] != 'decision' or not e['key'][len(PREFIX):].strip()
            or not isinstance(v, dict) or set(v) != FIELDS):
        raise Conflict('malformed task: ' + e['id'])
    if (not isinstance(v['objective'], str) or not v['objective'].strip()
            or not isinstance(v['status'], str) or v['status'] not in STATUSES
            or not _strings(v['critical_ids']) or not _strings(v['depends_on'])
            or v['objective'] not in v['critical_ids']
            or not all(k.startswith(PREFIX) and k[len(PREFIX):].strip()
                       for k in v['depends_on'])
            or not isinstance(v['pins'], dict)
            or not all(isinstance(i, str) and i.strip() for i in v['pins'].values())):
        raise Conflict('invalid task fields: ' + e['id'])
    if v['status'] == 'complete':
        if not e['evidence'] or set(v['pins']) != set(v['depends_on']):
            raise Conflict('completion requires evidence and dependency pins: ' + e['id'])
    elif v['pins']:
        raise Conflict('dependency pins reserved for completion: ' + e['id'])
    return v


def project_progress(journal, *, as_of):
    """Return deterministic declared/effective states, never run or grant actions.

    All critical revisions are pinned conservatively. A completion depends on
    current evidence and the exact completed revisions of its prerequisites.
    Expired tasks remain visible. A malformed or cyclic graph fails closed.
    """
    now = instant(as_of)
    state = journal.recover(as_of=as_of)
    latest = {}
    for e in state['history']:
        _graph_checkpoint()
        if instant(e['at']) <= now:
            latest[e['key']] = e
    active = {e['id']: e for e in state['current']}

    def supported(e):
        seen = set()
        pending = list(e['evidence'])
        while pending:
            _graph_checkpoint()
            ident = pending.pop()
            if ident in seen:
                continue
            proof = active.get(ident)
            if proof is None or proof['kind'] != 'evidence':
                return False
            seen.add(ident)
            pending.extend(proof['evidence'])
        return True

    critical = [e for e in latest.values() if e['kind'] in ('objective', 'constraint')]
    for e in critical:
        _graph_checkpoint()
        if e['id'] not in active or not supported(e):
            raise Conflict('critical entry unavailable: ' + e['id'])
    critical_ids = sorted(e['id'] for e in critical)
    objectives = {e['id'] for e in critical if e['kind'] == 'objective'}
    tasks = {k: e for k, e in latest.items() if k.startswith(PREFIX)}
    values = {k: _task(e) for k, e in sorted(tasks.items())}

    # Kahn traversal: missing dependencies remain explicit blockers; existing
    # cycles, including self-dependencies, reject the entire projection.
    outgoing = {k: [] for k in tasks}
    degree = dict.fromkeys(tasks, 0)
    for k, v in values.items():
        _graph_checkpoint()
        for dep in v['depends_on']:
            _graph_checkpoint()
            if dep in tasks:
                degree[k] += 1
                outgoing[dep].append(k)
    queue = [k for k in tasks if degree[k] == 0]
    heapq.heapify(queue)
    results = {}
    while queue:
        _graph_checkpoint()
        k = heapq.heappop(queue)
        e, v = tasks[k], values[k]
        declared = v['status']
        review = []
        blocked = []
        if e['id'] not in active:
            review.append('task_expired')
        if v['objective'] not in objectives or v['critical_ids'] != critical_ids:
            review.append('critical_revision_changed')
        if not supported(e):
            review.append('evidence_unavailable')
        for dep in v['depends_on']:
            _graph_checkpoint()
            if dep not in results:
                blocked.append('dependency_missing:' + dep)
            elif results[dep]['effective'] != 'complete':
                blocked.append('dependency_incomplete:' + dep)
            if declared == 'complete' and (dep not in tasks or v['pins'][dep] != tasks[dep]['id']):
                review.append('dependency_revision_changed:' + dep)
        if declared == 'complete' and blocked:
            review.extend(blocked)
        if review:
            effective = 'review_required'
        elif blocked or declared == 'blocked':
            effective = 'blocked'
        else:
            effective = declared
        if declared == 'blocked':
            blocked.append('declared_blocked')
        results[k] = {'key': k, 'id': e['id'], 'objective': v['objective'],
                      'declared': declared, 'effective': effective,
                      'reasons': sorted(set(review + blocked)),
                      'ready_for_review': effective == 'pending'}
        for child in outgoing[k]:
            _graph_checkpoint()
            degree[child] -= 1
            if degree[child] == 0:
                heapq.heappush(queue, child)
    if len(results) != len(tasks):
        raise Conflict('cyclic task dependencies')
    return {'schema': 'aco-progress-v1', 'project': state['project'],
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'],
            'as_of': as_of, 'critical_ids': critical_ids,
            'tasks': [results[k] for k in sorted(results)]}

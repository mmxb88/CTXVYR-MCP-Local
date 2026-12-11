"""Advisory loop diagnostics over immutable attempt receipts and L03 states."""
from .graph_checks import checkpoint as _graph_checkpoint
from .journal import Conflict, digest, instant
from .progress import project_progress

PREFIX = 'attempt:'
FIELDS = frozenset(('task', 'ordinal', 'action'))


class _Snapshot:
    def __init__(self, state, at):
        self.state, self.at = state, at

    def recover(self, *, as_of):
        if as_of != self.at:
            raise Conflict('snapshot time mismatch')
        return self.state


def _prefix(state, history, at):
    """Replay L01 time visibility for a committed event prefix, not a checkpoint."""
    now = instant(at)
    latest = {}
    for e in history:
        _graph_checkpoint()
        if instant(e['at']) <= now:
            latest[e['key']] = e
    current = {e['id']: e for e in latest.values()
               if e['expires'] is None or instant(e['expires']) > now}
    active, unsupported = [], []
    for e in sorted(current.values(), key=lambda x: x['key']):
        _graph_checkpoint()
        if e['kind'] == 'fact' and not all(
                ref in current and current[ref]['kind'] == 'evidence'
                for ref in e['evidence']):
            unsupported.append(e['id'])
        else:
            active.append(e)
    return {'project': state['project'], 'checkpoint': None, 'cursor': len(history),
            'history': history, 'current': active, 'unsupported_fact_ids': unsupported}, latest


def _receipt(e):
    v = e['value']
    if (e['kind'] != 'decision' or e['version'] != 1 or e['supersedes'] is not None
            or e['expires'] is not None or e['evidence'] or not isinstance(v, dict)
            or set(v) != FIELDS or not isinstance(v['task'], str)
            or not v['task'].startswith('task:') or not v['task'][5:].strip()
            or type(v['ordinal']) is not int or v['ordinal'] < 1
            or not isinstance(v['action'], str) or not v['action'].strip()
            or e['key'] != PREFIX + digest(v['task']) + ':' + str(v['ordinal'])):
        raise Conflict('malformed attempt receipt: ' + e['id'])
    return v


def _scope(task, latest):
    seen, pending = set(), [task]
    while pending:
        _graph_checkpoint()
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        if key in latest:
            pending.extend(latest[key]['value']['depends_on'])
    return seen


def _cycle(actions, max_period):
    for p in range(1, min(max_period, len(actions) // 2) + 1):
        _graph_checkpoint()
        if actions[-p:] == actions[-2*p:-p]:
            return p
    return None


def diagnose_loops(journal, *, as_of, max_attempts, max_stagnant,
                   max_cycle_period, max_receipts):
    """One committed snapshot; advisory only. Limits have no production defaults."""
    for name, value in (('max_attempts', max_attempts), ('max_stagnant', max_stagnant),
                        ('max_cycle_period', max_cycle_period), ('max_receipts', max_receipts)):
        if type(value) is not int or value < 1:
            raise ValueError('positive integer required: ' + name)
    now = instant(as_of)
    state = journal.recover(as_of=as_of)
    history = state['history']
    records = [(i, e) for i, e in enumerate(history)
               if e['key'].startswith(PREFIX) and instant(e['at']) <= now]
    if len(records) > max_receipts:
        raise Conflict('attempt receipt budget exceeded')
    current = project_progress(_Snapshot(state, as_of), as_of=as_of)
    tracks = {}
    for i, e in records:
        _graph_checkpoint()
        v = _receipt(e)
        key, at = v['task'], e['at']
        old = tracks.get(key)
        if v['ordinal'] != (old['count'] + 1 if old else 1):
            raise Conflict('non-contiguous attempt ordinal: ' + e['id'])
        if old and instant(at) < instant(old['at']):
            raise Conflict('attempt clock regressed: ' + e['id'])
        prefix, latest = _prefix(state, history[:i], at)
        projection = project_progress(_Snapshot(prefix, at), as_of=at)
        rows = {r['key']: r for r in projection['tasks']}
        if key not in rows:
            raise Conflict('attempt task absent at receipt: ' + e['id'])
        scope = old['scope'] if old else _scope(key, latest)
        complete = {k for k in scope if k in rows and rows[k]['effective'] == 'complete'}
        if old is None:
            old = {'count': 0, 'stagnant': 0, 'scope': scope, 'seen': set(complete),
                   'previous': set(complete), 'actions': [], 'credits': 0, 'at': at}
            tracks[key] = old
        # Only a strict improvement without loss and with a never-observed
        # completion earns credit. A recovered completion cannot reset the limit.
        credit = old['previous'] < complete and bool(complete - old['seen'])
        old['count'] += 1
        old['at'] = at
        old['seen'].update(complete)
        old['previous'] = complete
        if credit:
            old['credits'] += 1
            old['stagnant'] = 0
            old['actions'].clear()
        else:
            old['stagnant'] += 1
            old['actions'].append(v['action'])
    items = []
    for row in current['tasks']:
        _graph_checkpoint()
        key = row['key']
        t = tracks.get(key, {'count': 0, 'stagnant': 0, 'credits': 0, 'actions': []})
        period = _cycle(t['actions'], max_cycle_period)
        signals = []
        if t['count'] >= max_attempts:
            signals.append('attempt_limit_reached')
        if t['stagnant'] >= max_stagnant:
            signals.append('stagnation_limit_reached')
        if period is not None:
            signals.append('repeated_action' if period == 1 else 'action_cycle')
        status = ('task_complete' if row['effective'] == 'complete' else
                  'task_unavailable' if row['effective'] in ('blocked', 'review_required') else
                  'review_required' if signals else 'no_loop_signal')
        items.append({'task': key, 'effective': row['effective'], 'status': status,
                      'attempts_recorded': t['count'], 'stagnant_attempts': t['stagnant'],
                      'structural_progress_credits': t['credits'], 'cycle_period': period,
                      'signals': signals})
    return {'schema': 'aco-anti-loop-v1', 'project': state['project'],
            'checkpoint': state['checkpoint'], 'cursor': state['cursor'], 'as_of': as_of,
            'limits': {'max_attempts': max_attempts, 'max_stagnant': max_stagnant,
                       'max_cycle_period': max_cycle_period, 'max_receipts': max_receipts},
            'items': items, 'action_authorized': False}

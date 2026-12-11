"""L11-C3: budgeted task context from matching compact and lexical snapshots."""
import json

from .bounded import _positive
from .chunked import SliceCaps
from .chunked_unified import ChunkedUnified
from .context import BudgetExceeded, CRITICAL
from .disk_index import find
from .graph_checks import checkpoint
from .incremental import _source
from .journal import Conflict, canonical, instant, nonempty
from .progress import project_progress
from .anti_loop import _Snapshot
from .relevance import _pin


def compose(engine, index_path, journal, *, job, source_epoch, as_of, task_key,
            query, limit, current_caps, search_caps, retrieval_caps, budget_bytes):
    """Mandatory critical/task closure, then optional ranked roots with proofs.

    Requires a complete trusted compact staging job and matching disk index.
    Materializes compact state, not history; output is advisory and task-scoped.
    A serialized cooperating caller is required. No model or action executor.
    """
    instant(as_of)
    nonempty(job)
    nonempty(task_key)
    _positive('budget_bytes', budget_bytes)
    if not isinstance(engine, ChunkedUnified) or type(current_caps) is not SliceCaps:
        raise ValueError('explicit staging engine and caps required')
    if journal._db.in_transaction:
        raise Conflict('independent source snapshot required')
    source = _source(journal, source_epoch)
    pin = _pin(journal)
    key = (journal.project, job)
    state = engine.current._job(*key)
    if state is None or state[:6] != (canonical(source), as_of, *pin) or state[6] != pin[2]:
        raise Conflict('missing, stale or incomplete compact job')
    snapshot = engine._snapshot(key, state, current_caps, journal=journal)
    active = {e['id']: e for e in snapshot['current']}
    latest = {e['key']: e for e in snapshot['history']}
    progress = project_progress(_Snapshot(snapshot, as_of), as_of=as_of)
    tasks = {r['key']: r for r in progress['tasks']}

    def closure(roots):
        seen, pending = set(), list(roots)
        while pending:
            checkpoint()
            ident = pending.pop()
            if ident in seen:
                continue
            e = active.get(ident)
            if e is None:
                raise Conflict('required entry unavailable: ' + ident)
            seen.add(ident)
            for ref in e['evidence']:
                if ref not in active or active[ref]['kind'] != 'evidence':
                    raise Conflict('required proof unavailable: ' + ref)
                pending.append(ref)
        return seen

    immediate = closure(e['id'] for e in latest.values() if e['kind'] in CRITICAL)
    scope, pending = set(), [task_key]
    while pending:
        checkpoint()
        k = pending.pop()
        if k in scope:
            continue
        if k not in tasks:
            raise Conflict('required task missing: ' + k)
        scope.add(k)
        pending.extend(latest[k]['value']['depends_on'])
    mandatory = closure(tasks[k]['id'] for k in scope) - immediate
    ranked = json.loads(find(index_path, journal, source_epoch=source_epoch,
        as_of=as_of, query=query, limit=limit, caps=search_caps,
        retrieval_caps=retrieval_caps))
    if (ranked['project'], ranked['checkpoint'], ranked['cursor'], ranked['as_of']) != (journal.project, pin[1], pin[2], as_of):
        raise Conflict('lexical and compact pins differ')
    for e in ranked['entries']:
        checkpoint()
        if active.get(e['id']) != e:
            raise Conflict('lexical and compact entries differ')

    def entries(ids):
        return sorted((active[i] for i in ids), key=lambda e: (e['key'], e['id']))

    envelope = dict(schema='aco-hierarchy-v1', project=journal.project,
        checkpoint=pin[1], cursor=pin[2], as_of=as_of, task=task_key,
        complete_context=False, action_authorized=False,
        immediate=entries(immediate), working=entries(mandatory),
        retrieved=[], tasks=[tasks[k] for k in sorted(scope)],
        selected_matches=[], omitted_matches=len(ranked['matches']),
        search_truncated=ranked['truncated'], unavailable_candidates=ranked['unavailable'],
        history=dict(checkpoint=pin[1], cursor=pin[2], materialized=False))
    payload = _budgeted_selection(envelope, active, ranked['matches'],
        lambda match: closure([latest[match['key']]['id']]) - immediate - mandatory,
        budget_bytes)
    checkpoint()
    if _source(journal, source_epoch) != source or _pin(journal) != pin or engine.current._job(*key) != state:
        raise Conflict('snapshot changed during composition')
    return payload


def _budgeted_selection(envelope, active, matches, dependencies, budget):
    """Count exact canonical ASCII lengths before admitting optional entries.

    Only the two initially empty arrays and omitted integer change. Ordering
    changes array contents, not byte length. Never encode a rejected envelope.
    """
    size = len(canonical(envelope))
    if size > budget:
        raise BudgetExceeded(budget, size)
    optional, selected = set(), []
    for match in matches:
        checkpoint()
        added = dependencies(match) - optional
        delta = 0
        for ident in added:
            checkpoint()
            delta += len(canonical(active[ident])) + 1
        if added and not optional:
            delta -= 1  # first array element has no preceding comma
        delta += len(canonical(match)) + bool(selected)
        omitted = len(matches) - len(selected)
        delta += len(str(omitted - 1)) - len(str(omitted))
        if size + delta <= budget:
            optional.update(added)
            selected.append(match)
            size += delta
    envelope = dict(envelope, retrieved=sorted((active[i] for i in optional),
        key=lambda e: (e['key'], e['id'])), selected_matches=selected,
        omitted_matches=len(matches)-len(selected))
    payload = canonical(envelope).encode('ascii')
    if len(payload) != size or len(payload) > budget:
        raise Conflict('canonical budget accounting mismatch')
    return payload

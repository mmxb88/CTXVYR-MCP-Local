"""Bounded opt-in lexical index for a pinned journal; no semantic claims."""
import json
import re
import unicodedata
from dataclasses import dataclass
from types import MappingProxyType

from .bounded import LimitExceeded, _positive
from .graph_checks import checkpoint
from .incremental import _source
from .journal import Conflict, canonical, instant, nonempty
from .retrieval import RetrievalCaps, retrieve


@dataclass(frozen=True)
class IndexCaps:
    rows: int
    row_bytes: int
    input_bytes: int
    postings: int

    def __post_init__(self):
        for name in ('rows', 'row_bytes', 'input_bytes', 'postings'):
            _positive(name, getattr(self, name))


@dataclass(frozen=True)
class SearchCaps:
    query_bytes: int
    query_terms: int
    posting_visits: int
    candidates: int
    output_bytes: int

    def __post_init__(self):
        for name in ('query_bytes', 'query_terms', 'posting_visits', 'candidates', 'output_bytes'):
            _positive(name, getattr(self, name))


def _terms(text):
    return set(re.findall(r'[^\W_]+', unicodedata.normalize('NFKC', text).casefold()))


def _pin(journal):
    db = journal._db
    row = db.execute('SELECT ordinal,id,cursor FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
    ordinal, cp, cursor = row or (0, None, 0)
    anchor = db.execute('SELECT sha256 FROM events WHERE seq=?', (cursor,)).fetchone() if cursor else None
    if cursor and anchor is None:
        raise Conflict('checkpoint cursor missing')
    return ordinal, cp, cursor, anchor[0] if anchor else None


@dataclass(frozen=True)
class LexicalIndex:
    project: str
    source: tuple
    as_of: str
    pin: tuple
    postings: object
    decoded_rows: int
    input_bytes: int


def build_index(journal, *, source_epoch, as_of, caps):
    """Build once per checkpoint/time; keep only latest visible nonexpired roots.

    Full bounded scan at construction; no source writes or persistence. The
    trusted append-only source and caller-managed epoch follow L09-B.
    """
    instant(as_of)
    if type(caps) is not IndexCaps:
        raise ValueError('explicit index caps required')
    db = journal._db
    if db.in_transaction:
        raise Conflict('index requires independent snapshot')
    source = tuple(_source(journal, source_epoch))
    latest, rows, total = {}, 0, 0
    db.execute('BEGIN')
    try:
        pin = _pin(journal)
        while rows < pin[2]:
            checkpoint()
            meta = db.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq=?', (rows+1,)).fetchone()
            if meta is None:
                raise Conflict('gap in journal')
            seq, cost = meta
            if rows >= caps.rows or cost > caps.row_bytes or total + cost > caps.input_bytes:
                raise LimitExceeded('index read budget exceeded')
            actual, e = journal._decode(db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?', (seq,)).fetchone())
            if actual != seq:
                raise Conflict('index sequence mismatch')
            if e['at'] <= as_of:
                latest[e['key']] = e
            rows += 1
            total += cost
        postings, count = {}, 0
        for key, e in sorted(latest.items()):
            checkpoint()
            if e['kind'] == 'evidence' or (e['expires'] is not None and e['expires'] <= as_of):
                continue
            kt = _terms(key)
            # Index decoded string values, not JSON escapes. Field names and
            # numbers also participate; the score is lexical, not semantic.
            vt = _terms(json.dumps(e['value'], ensure_ascii=False, sort_keys=True))
            for term in sorted(kt | vt):
                checkpoint()
                count += 1
                if count > caps.postings:
                    raise LimitExceeded('index postings budget exceeded')
                postings.setdefault(term, []).append((key, 2*int(term in kt)+int(term in vt)))
        result = LexicalIndex(journal.project, source, as_of, pin,
            MappingProxyType({k: tuple(v) for k,v in postings.items()}), rows, total)
        if tuple(_source(journal, source_epoch)) != source:
            raise Conflict('index source changed')
        db.execute('COMMIT')
        return result
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise


def search(journal, index, *, source_epoch, as_of, query, limit, caps, retrieval_caps):
    """Rank exact normalized terms, then verify all candidates with L11-A.

    A capped candidate set is rejected, never silently truncated. Top-k is
    selected from supported candidates only; dependencies are included intact.
    Results are advisory and describe the pinned snapshot, not present truth.
    """
    instant(as_of)
    _positive('limit', limit)
    if type(index) is not LexicalIndex or type(caps) is not SearchCaps or type(retrieval_caps) is not RetrievalCaps:
        raise ValueError('explicit index and caps required')
    nonempty(query)
    if len(query.encode('utf-8')) > caps.query_bytes:
        raise LimitExceeded('query bytes exceeded')
    terms = sorted(_terms(query))
    if not terms:
        raise ValueError('query has no lexical terms')
    if len(terms) > caps.query_terms:
        raise LimitExceeded('query terms exceeded')
    if journal._db.in_transaction:
        raise Conflict('search requires independent snapshot')
    source = tuple(_source(journal, source_epoch))
    if (journal.project, source, as_of, _pin(journal)) != (index.project, index.source, index.as_of, index.pin):
        raise Conflict('stale or foreign index; rebuild')
    scores, visits = {}, 0
    for term in terms:
        for key, weight in index.postings.get(term, ()):
            checkpoint()
            visits += 1
            if visits > caps.posting_visits:
                raise LimitExceeded('posting visits exceeded')
            if key not in scores and len(scores) >= caps.candidates:
                raise LimitExceeded('candidate budget exceeded')
            scores[key] = scores.get(key, 0)+weight
    verified = json.loads(retrieve(journal, keys=sorted(scores), as_of=as_of, caps=retrieval_caps))
    if (verified['checkpoint'], verified['cursor']) != index.pin[1:3] or _pin(journal) != index.pin or tuple(_source(journal, source_epoch)) != source:
        raise Conflict('journal changed during search; rebuild')
    available = {s['key'] for s in verified['statuses'] if s['status'] == 'available'}
    ranked = sorted(available, key=lambda k: (-scores[k], k))
    selected = ranked[:limit]
    by_id = {e['id']:e for e in verified['entries']}
    roots = {e['key']:e for e in verified['entries'] if e['key'] in selected}
    closure, todo = {}, [roots[k] for k in selected]
    while todo:
        checkpoint()
        e = todo.pop()
        if e['id'] not in closure:
            closure[e['id']] = e
            todo.extend(by_id[r] for r in e['evidence'])
    payload = canonical(dict(schema='aco-lexical-v1', project=index.project, as_of=as_of,
        checkpoint=index.pin[1], cursor=index.pin[2], complete_context=False,
        action_authorized=False, matches=[dict(key=k,score=scores[k]) for k in selected],
        candidates=len(scores), unavailable=len(scores)-len(available),
        truncated=len(ranked)>limit, posting_visits=visits,
        decoded_rows=verified['decoded_rows'], input_bytes=verified['input_bytes'],
        entries=sorted(closure.values(), key=lambda e:(e['key'],e['id'])))).encode('ascii')
    if len(payload) > caps.output_bytes:
        raise LimitExceeded('search output budget exceeded')
    return payload

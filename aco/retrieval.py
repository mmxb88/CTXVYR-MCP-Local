"""Selective exact-key retrieval; advisory, not a complete agent context."""
from dataclasses import dataclass

from .journal import Conflict, canonical, instant, nonempty
from .bounded import LimitExceeded, _positive
from .graph_checks import checkpoint


@dataclass(frozen=True)
class RetrievalCaps:
    keys: int
    rows: int
    row_bytes: int
    input_bytes: int
    output_bytes: int

    def __post_init__(self):
        for name in ('keys', 'rows', 'row_bytes', 'input_bytes', 'output_bytes'):
            _positive(name, getattr(self, name))


def retrieve(journal, *, keys, as_of, caps):
    """Resolve exact keys and current transitive proofs in one read transaction.

    Uses the existing unique indexes. Caps bound decoded rows and serialized
    bytes, not SQLite VM work, Python heap or the complete historical integrity.
    Source must be the trusted append-only Journal. No authorization is issued.
    """
    instant(as_of)
    if type(caps) is not RetrievalCaps or type(keys) not in (list, tuple):
        raise ValueError('explicit caps and key sequence required')
    if len(keys) > caps.keys:
        raise LimitExceeded('too many requested keys')
    for key in keys:
        nonempty(key)
        if len(key.encode('utf-8')) > caps.row_bytes:
            raise LimitExceeded('requested key too large')
    requested = sorted(set(keys))
    db = journal._db
    if db.in_transaction:
        raise Conflict('retrieval requires an independent snapshot')
    rows = size = 0
    by_id, by_key = {}, {}
    db.execute('BEGIN')
    try:
        cp = db.execute('SELECT id,cursor FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
        cp, cursor = cp or (None, 0)
        if cursor and not db.execute('SELECT 1 FROM events WHERE seq=?', (cursor,)).fetchone():
            raise Conflict('checkpoint cursor missing')

        def read(meta):
            nonlocal rows, size
            if meta is None:
                return None
            seq, cost = meta
            if rows >= caps.rows or cost > caps.row_bytes or size + cost > caps.input_bytes:
                raise LimitExceeded('retrieval read budget exceeded')
            checkpoint()
            raw = db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?', (seq,)).fetchone()
            actual, e = journal._decode(raw)
            if actual != seq:
                raise Conflict('retrieval sequence mismatch')
            rows += 1
            size += cost
            by_id[e['id']] = (seq, e)
            return seq, e

        fields = 'seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB))'

        def latest(key):
            if key not in by_key:
                ceiling = 9223372036854775807
                while ceiling > 0:
                    checkpoint()
                    found = read(db.execute('SELECT '+fields+' FROM events WHERE business_key=? AND version<=? AND seq<=? ORDER BY version DESC LIMIT 1', (key, ceiling, cursor)).fetchone())
                    if found is None or found[1]['at'] <= as_of:
                        by_key[key] = found
                        break
                    ceiling = found[1]['version'] - 1
                else:
                    by_key[key] = None
            return by_key[key]

        def proof(ref, before):
            found = by_id.get(ref)
            if found is None:
                found = read(db.execute('SELECT '+fields+' FROM events WHERE id=? AND seq<=?', (ref, cursor)).fetchone())
            if found is None:
                return None
            seq, e = found
            if seq >= before or e['kind'] != 'evidence' or e['at'] > as_of:
                return None
            if latest(e['key']) != found or (e['expires'] is not None and e['expires'] <= as_of):
                return None
            return found

        selected, statuses = {}, []
        for key in requested:
            checkpoint()
            found = latest(key)
            if found is None:
                status = 'missing'
            elif found[1]['expires'] is not None and found[1]['expires'] <= as_of:
                status = 'expired'
            else:
                closure, pending = {}, [found]
                status = 'available'
                while pending:
                    checkpoint()
                    seq, e = pending.pop()
                    if e['id'] in closure:
                        continue
                    closure[e['id']] = e
                    for ref in e['evidence']:
                        dep = proof(ref, seq)
                        if dep is None:
                            status = 'unsupported'
                            break
                        pending.append(dep)
                    if status != 'available':
                        break
                if status == 'available':
                    selected.update(closure)
            statuses.append({'key': key, 'status': status})
        payload = canonical(dict(schema='aco-retrieval-v1', project=journal.project,
            checkpoint=cp, cursor=cursor, as_of=as_of, complete_context=False,
            action_authorized=False, statuses=statuses,
            entries=sorted(selected.values(), key=lambda e: (e['key'], e['id'])),
            decoded_rows=rows, input_bytes=size)).encode('ascii')
        if len(payload) > caps.output_bytes:
            raise LimitExceeded('retrieval output budget exceeded')
        db.execute('COMMIT')
        return payload
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise

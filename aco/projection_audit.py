"""Explicit bounded completeness audit of a historical compact projection."""
from dataclasses import dataclass

from .bounded import LimitExceeded, _positive
from .chunked import ChunkedProjection, SliceCaps
from .graph_checks import checkpoint
from .incremental import _source
from .journal import Conflict, canonical


@dataclass(frozen=True)
class AuditCaps:
    rows: int
    row_bytes: int
    input_bytes: int

    def __post_init__(self):
        for k in ('rows', 'row_bytes', 'input_bytes'):
            _positive(k, getattr(self, k))


def audit_projection(projection, journal, *, job, source_epoch, caps, state_caps):
    """Verify all visible keys at the job's historical pin, or return no report.

    Stream source rows once; keep only the bounded compact state. The source is
    trusted append-only. No cached certification, repair, or action authority.
    """
    if (type(projection) is not ChunkedProjection or type(caps) is not AuditCaps
            or type(state_caps) is not SliceCaps):
        raise ValueError('explicit projection and audit caps required')
    db, src = projection.db, journal._db
    if db is src or db.in_transaction or src.in_transaction:
        raise Conflict('independent audit transactions required')
    key = (journal.project, job)
    identity = canonical(_source(journal, source_epoch))
    db.execute('BEGIN')
    try:
        src.execute('BEGIN')
        state = projection._job(*key)
        if state is None or state[0] != identity or state[4] != state[6]:
            raise Conflict('missing, foreign or incomplete projection')
        _, at, _, cp, target, _, _, _, _, _ = state
        if target > caps.rows:
            raise LimitExceeded('audit source row budget exceeded')
        compact = projection._compact(key, state, state_caps.state_entries,
                                      state_caps.state_bytes, src)
        versions = {e['key']: e['version'] for e in compact}
        total = visible = 0
        for seq in range(1, target+1):
            checkpoint()
            meta = src.execute('SELECT length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+'
                'length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq=?',
                (seq,)).fetchone()
            if meta is None or type(meta[0]) is not int or meta[0] <= 0:
                raise Conflict('missing or invalid audit source row')
            if meta[0] > caps.row_bytes or meta[0] > caps.input_bytes-total:
                raise LimitExceeded('audit source byte budget exceeded')
            row = src.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?',
                              (seq,)).fetchone()
            actual, event = journal._decode(row)
            if actual != seq:
                raise Conflict('audit sequence mismatch')
            total += meta[0]
            if event['at'] <= at:
                visible += 1
                if versions.get(event['key'], 0) < event['version']:
                    raise Conflict('projection omits visible key or revision')
        if canonical(_source(journal, source_epoch)) != identity:
            raise Conflict('audit source changed')
        checkpoint()
        src.execute('COMMIT')
        db.execute('COMMIT')
        return dict(project=key[0], job=job, checkpoint=cp, cursor=target,
                    as_of=at, decoded_rows=target, input_bytes=total,
                    visible_rows=visible, projected_keys=len(versions),
                    complete_projection=True, historical=True,
                    truth_verified=False, action_authorized=False)
    except BaseException:
        if src.in_transaction:
            src.execute('ROLLBACK')
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise

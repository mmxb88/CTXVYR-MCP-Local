"""L10-B: call-local verified event memo, behind the unchanged L10-A meter."""
from copy import deepcopy
from dataclasses import dataclass

from .bounded import LimitExceeded, _positive
from .journal import Conflict
from .resources import advance_with_resources


@dataclass(frozen=True)
class MemoCaps:
    rows: int
    input_bytes: int

    def __post_init__(self):
        _positive('memo rows', self.rows)
        _positive('memo input bytes', self.input_bytes)


class _SharedJournal:
    """A private adapter for one serialized call and one trusted source.

    A hit requires equality of the entire SQLite row, not just its digest.
    Children receive independent mutable objects. No entry survives the call.
    Input bytes are a proxy, not a bound on Python heap usage.
    """
    def __init__(self, journal, caps):
        self._journal = journal
        self._db = journal._db
        self.project = journal.project
        self.caps = caps
        self._memo = {}
        self.rows = self.input_bytes = self.hits = 0

    def _decode(self, row):
        seq = row[0]
        if seq in self._memo:
            original, event = self._memo[seq]
            if original != row:
                raise Conflict('source row changed during shared decode')
            self.hits += 1
            return seq, deepcopy(event)
        size = sum(len(row[i].encode('utf-8')) for i in (1, 2, 4, 5))
        if self.rows >= self.caps.rows or size > self.caps.input_bytes - self.input_bytes:
            raise LimitExceeded('shared decode memo budget exceeded')
        verified_seq, event = self._journal._decode(row)
        if verified_seq != seq:
            raise Conflict('unexpected decoded sequence')
        self._memo[seq] = (tuple(row), deepcopy(event))
        self.rows += 1
        self.input_bytes += size
        return seq, event


@dataclass(frozen=True)
class SharedDecodeResult:
    report: bytes
    pressure: str
    logical_rows: int
    logical_bytes: int
    unique_decodes: int
    unique_input_bytes: int
    memo_hits: int


def advance_shared(engine, journal, *, memo_caps, policy, pressure,
                   projection_limits, loop_limits, context_bytes, report_bytes,
                   max_attempts_per_issue, max_proposals):
    """Reuse verified decoding, retaining L10-A limits on all logical visits.

    Cache limits are explicit and can only add refusals. No retry, no change
    to publication semantics or source reads. Caller serializes engine access.
    """
    if type(memo_caps) is not MemoCaps:
        raise ValueError('explicit memo caps required')
    shared = _SharedJournal(journal, memo_caps)
    result = advance_with_resources(engine, shared, policy=policy, pressure=pressure,
        projection_limits=projection_limits, loop_limits=loop_limits,
        context_bytes=context_bytes, report_bytes=report_bytes,
        max_attempts_per_issue=max_attempts_per_issue, max_proposals=max_proposals)
    return SharedDecodeResult(result.report, result.pressure, result.decoded_rows,
        result.decoded_bytes, shared.rows, shared.input_bytes, shared.hits)

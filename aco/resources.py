"""Opt-in L10-A admission and aggregate decoder accounting for L09-D.

Limits apply to admitted decoder input, not actual disk, CPU or RSS. Pressure
is a caller observation, not a measurement or permission to act.
"""
from dataclasses import dataclass, fields

from .bounded import LimitExceeded, _positive
from .unified import PROJECTION_KEYS, LOOP_EXTRA


@dataclass(frozen=True)
class Caps:
    decoded_rows: int
    decoded_bytes: int
    page_size: int
    max_delta_rows: int
    max_row_bytes: int
    max_delta_bytes: int
    max_state_bytes: int
    max_entries: int
    max_replay_visits: int
    max_projection_entries: int
    report_bytes: int

    def __post_init__(self):
        for f in fields(self):
            _positive(f.name, getattr(self, f.name))


@dataclass(frozen=True)
class Policy:
    normal: Caps
    constrained: Caps

    def __post_init__(self):
        if type(self.normal) is not Caps or type(self.constrained) is not Caps:
            raise ValueError('explicit caps required')
        if any(getattr(self.constrained, f.name) > getattr(self.normal, f.name)
               for f in fields(Caps)):
            raise ValueError('constrained caps cannot exceed normal caps')

    def select(self, pressure):
        if pressure == 'normal':
            return self.normal
        if pressure == 'constrained':
            return self.constrained
        if pressure == 'critical':
            raise LimitExceeded('critical pressure; admission refused')
        raise ValueError('unknown pressure')


class _MeteredJournal:
    """Narrow adapter for the sealed L09-D source interface; no monkeypatch."""
    def __init__(self, journal, caps):
        self._journal = journal
        self._db = journal._db
        self.project = journal.project
        self.caps = caps
        self.rows = self.bytes = 0

    def _decode(self, row):
        # Same four text fields as L07; SQLite database uses UTF-8 in L01.
        # The row is already fetched by the child. Do not count this as I/O.
        size = sum(len(row[i].encode('utf-8')) for i in (1, 2, 4, 5))
        if self.rows >= self.caps.decoded_rows or size > self.caps.decoded_bytes - self.bytes:
            raise LimitExceeded('aggregate decoder budget exceeded')
        self.rows += 1
        self.bytes += size
        return self._journal._decode(row)


@dataclass(frozen=True)
class ResourceResult:
    report: bytes
    pressure: str
    decoded_rows: int
    decoded_bytes: int


def advance_with_resources(engine, journal, *, policy, pressure,
                           projection_limits, loop_limits, context_bytes,
                           report_bytes, max_attempts_per_issue, max_proposals):
    """Publish via L09-D only after shared decoder admission succeeds.

    A child cache may advance before a later rejection, just as in L09-D.
    Budgets are per call; no automatic retry, no cross-call resource quota.
    The caller must serialize access to the engine and supply pressure.
    """
    if type(policy) is not Policy:
        raise ValueError('explicit policy required')
    caps = policy.select(pressure)
    if type(projection_limits) is not dict or set(projection_limits) != PROJECTION_KEYS:
        raise ValueError('invalid projection limits')
    if type(loop_limits) is not dict or set(loop_limits) != LOOP_EXTRA:
        raise ValueError('invalid loop limits')
    p, l = dict(projection_limits), dict(loop_limits)
    for k in p.keys() - {'source_epoch', 'as_of'}:
        _positive(k, p[k])
        p[k] = min(p[k], getattr(caps, k))
    for k in l:
        _positive(k, l[k])
        if k in ('max_replay_visits', 'max_projection_entries'):
            l[k] = min(l[k], getattr(caps, k))
    _positive('report_bytes', report_bytes)
    # Never reduce logical thresholds or context selection budget silently.
    metered = _MeteredJournal(journal, caps)
    report = engine.advance(metered, projection_limits=p, loop_limits=l,
        context_bytes=context_bytes, report_bytes=min(report_bytes, caps.report_bytes),
        max_attempts_per_issue=max_attempts_per_issue, max_proposals=max_proposals)
    return ResourceResult(report, pressure, metered.rows, metered.bytes)

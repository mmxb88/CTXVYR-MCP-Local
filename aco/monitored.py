"""Opt-in cooperative pressure cancellation for pinned chunked diagnostics."""
from dataclasses import replace
from threading import Lock

from .bounded import _positive
from .chunked import SliceCaps
from .chunked_unified import ChunkedUnified
from .graph_checks import graph_scope
from .journal import Conflict
from .pressure import PressureGate


class _Suspend(Exception):
    pass


class _Monitor:
    def __init__(self, gate, reader, clock):
        self.gate, self.reader, self.clock = gate, reader, clock
        self.admitted = self.observe()

    def observe(self):
        try:
            sample, now = self.reader(), self.clock()
        except (OSError, ValueError, AttributeError, NotImplementedError):
            sample, now = None, None
        return self.gate.observe(sample, now)

    def check(self):
        level = self.observe()
        if level == 'critical' or (self.admitted == 'normal' and level == 'constrained'):
            raise _Suspend('pressure deteriorated or observation invalid')


class _GuardedJournal:
    def __init__(self, journal, check):
        self._db, self.project = journal._db, journal.project
        self.journal, self.check = journal, check

    def _decode(self, row):
        self.check()
        value = self.journal._decode(row)
        self.check()
        return value


class _Child:
    def __init__(self, child, check):
        self.child, self.check = child, check

    def __getattr__(self, name):
        return getattr(self.child, name)

    def step(self, *args, **kwargs):
        self.check()
        value = self.child.step(*args, **kwargs)
        self.check()
        return value


class MonitoredUnified(ChunkedUnified):
    """Serialized opt-in caller; pressure checks at cooperative boundaries only.

    A suspended call returns no report. A child transaction interrupted during
    decoding rolls back; earlier commits survive. Work between checks, including
    SQL, graph projections and serialization, is not preempted or time bounded.
    Separate child pins may diverge if the journal changes between their creation.
    """
    def __init__(self, root, *, mode):
        super().__init__(root, mode=mode)
        self._lock = Lock()
        self._monitor = None
        self.current = _Child(self.current, self._check)
        self.loops = _Child(self.loops, self._check)

    def _check(self):
        if self._monitor is None:
            raise Conflict('no active pressure monitor')
        self._monitor.check()

    def _snapshot(self, *args, **kwargs):
        self._check()
        result = super()._snapshot(*args, **kwargs)
        self._check()
        return result

    def step(self, journal, *, gate, reader, clock, constrained_rows,
             constrained_bytes, graph_interval=None, **opts):
        if type(gate) is not PressureGate:
            raise ValueError('explicit gate required')
        if graph_interval is not None:
            _positive('graph_interval', graph_interval)
        _positive('constrained_rows', constrained_rows)
        _positive('constrained_bytes', constrained_bytes)
        for key in ('current_caps', 'loop_caps'):
            if type(opts[key]) is not SliceCaps:
                raise ValueError('explicit slice caps required')
        if not self._lock.acquire(blocking=False):
            raise Conflict('monitor call already active')
        try:
            monitor = self._monitor = _Monitor(gate, reader, clock)
            if monitor.admitted == 'critical':
                return dict(pressure=gate.level, suspended=True, result=None)
            if monitor.admitted == 'constrained':
                for key in ('current_caps', 'loop_caps'):
                    caps = opts[key]
                    opts[key] = replace(caps, rows=min(caps.rows, constrained_rows),
                                        input_bytes=min(caps.input_bytes, constrained_bytes))
            try:
                with graph_scope(self._check, graph_interval):
                    result = super().step(_GuardedJournal(journal, self._check), **opts)
                    self._check()
            except _Suspend:
                return dict(pressure=gate.level, suspended=True, result=None)
            return dict(pressure=gate.level, suspended=False, result=result)
        finally:
            self._monitor = None
            self._lock.release()

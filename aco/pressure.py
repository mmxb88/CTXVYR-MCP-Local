"""Opt-in passive PSI admission for L10-C4; no system changes or hard quota."""
import re
import time
from dataclasses import dataclass, replace
from pathlib import Path

from .bounded import _positive
from .chunked import SliceCaps


def boot_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _some(path):
    with path.open('rb') as f:
        raw = f.read(1025)
    if len(raw) > 1024 or not raw.endswith(b'\n'):
        raise ValueError('invalid PSI size')
    lines = [line for line in raw.splitlines() if line.startswith(b'some ')]
    if len(lines) != 1:
        raise ValueError('missing or duplicate some')
    match = re.fullmatch(rb'some avg10=(\d{1,3})\.(\d{2}) avg60=\d{1,3}\.\d{2} avg300=\d{1,3}\.\d{2} total=\d+', lines[0])
    if not match:
        raise ValueError('invalid PSI format')
    value = 100 * int(match[1]) + int(match[2])
    if not 0 <= value <= 10000:
        raise ValueError('PSI outside range')
    return value


@dataclass(frozen=True)
class Sample:
    start: int
    end: int
    cpu: int
    memory: int


def sample_psi(root, *, clock=boot_ns):
    """root is explicit: /proc/pressure or one trusted cgroup directory."""
    root = Path(root)
    start = clock()
    suffix = '.pressure' if root != Path('/proc/pressure') else ''
    cpu, memory = (_some(root / (name + suffix)) for name in ('cpu', 'memory'))
    return Sample(start, clock(), cpu, memory)


@dataclass(frozen=True)
class PressurePolicy:
    low: int
    moderate: int
    critical: int
    confirmations: int
    max_age_ns: int
    max_span_ns: int

    def __post_init__(self):
        if any(type(v) is not int for v in vars(self).values()) or not 0 <= self.low < self.moderate < self.critical <= 10000:
            raise ValueError('invalid PSI thresholds')
        for name in ('confirmations', 'max_age_ns', 'max_span_ns'):
            _positive(name, getattr(self, name))


class PressureGate:
    """Serialized caller, in-memory hysteresis; restart begins suspended."""
    def __init__(self, policy):
        if type(policy) is not PressurePolicy:
            raise ValueError('explicit policy required')
        self.policy = policy
        self.level, self.count, self.last_end, self.last_now = 'critical', 0, -1, -1

    def observe(self, sample, now):
        p = self.policy
        valid_now = type(now) is int and now >= 0 and now >= self.last_now
        if valid_now:
            self.last_now = now
        valid = (valid_now and type(sample) is Sample and
                 all(type(v) is int for v in vars(sample).values()) and
                 0 <= sample.start <= sample.end <= now and sample.start > self.last_end and
                 now - sample.start <= p.max_age_ns and sample.end - sample.start <= p.max_span_ns and
                 all(0 <= v <= 10000 for v in (sample.cpu, sample.memory)))
        if not valid:
            self.level, self.count = 'critical', 0
            return self.level
        self.last_end = sample.end
        value = max(sample.cpu, sample.memory)
        if value >= p.critical:
            self.level, self.count = 'critical', 0
        elif value >= p.moderate:
            if self.level != 'critical':
                self.level = 'constrained'
            self.count = 0
        elif value <= p.low and self.level != 'normal':
            self.count += 1
            if self.count >= p.confirmations:
                self.level = 'constrained' if self.level == 'critical' else 'normal'
                self.count = 0
        else:
            self.count = 0
        return self.level


def adaptive_step(engine, journal, *, gate, reader, clock, constrained_rows,
                  constrained_bytes, **opts):
    """One admission, no retries; state and logical limits remain unchanged."""
    if type(gate) is not PressureGate:
        raise ValueError('explicit gate required')
    for name, v in (('constrained_rows', constrained_rows), ('constrained_bytes', constrained_bytes)):
        _positive(name, v)
    for key in ('current_caps', 'loop_caps'):
        if type(opts[key]) is not SliceCaps:
            raise ValueError('explicit slice caps required')
    try:
        observation, now = reader(), clock()
    except (OSError, ValueError, AttributeError, NotImplementedError):
        observation, now = None, None
    level = gate.observe(observation, now)
    if level == 'critical':
        return dict(pressure=level, suspended=True, result=None)
    if level == 'constrained':
        for key in ('current_caps', 'loop_caps'):
            caps = opts[key]
            opts[key] = replace(caps, rows=min(caps.rows, constrained_rows),
                                input_bytes=min(caps.input_bytes, constrained_bytes))
    result = engine.step(journal, **opts)
    return dict(pressure=level, suspended=False, result=result)

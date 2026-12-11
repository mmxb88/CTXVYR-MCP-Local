"""Opt-in cooperative graph checkpoints scoped to one synchronous call."""
from contextlib import contextmanager
from contextvars import ContextVar

_active = ContextVar('aco_graph_checkpoint', default=None)


@contextmanager
def graph_scope(check, interval):
    if interval is not None and (type(interval) is not int or interval < 1):
        raise ValueError('graph_interval must be a positive integer or None')
    remaining = interval

    def tick():
        nonlocal remaining
        remaining -= 1
        if remaining == 0:
            remaining = interval
            # A trusted observation callback must not recursively poll itself.
            token = _active.set(None)
            try:
                check()
            finally:
                _active.reset(token)

    token = _active.set(tick if interval is not None else None)
    try:
        yield
    finally:
        _active.reset(token)


def checkpoint():
    tick = _active.get()
    if tick is not None:
        tick()

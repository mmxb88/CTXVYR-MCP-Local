"""Structural checks for trusted lexical caches; not cryptographic authentication."""
import json

from .journal import Conflict, canonical, _digest_body


def checked_object(body, sha, fields):
    try:
        if type(body) is not str or type(sha) is not str:
            raise ValueError('text required')
        value = json.loads(body)
        if (type(value) is not dict or set(value) != fields or
                canonical(value) != body or _digest_body(body) != sha):
            raise ValueError('invalid cache object')
        return value
    except (ValueError, TypeError, RecursionError) as exc:
        raise Conflict('cache metadata integrity mismatch') from exc


def checked_pin(pin):
    if type(pin) is not list or len(pin) != 4:
        raise Conflict('invalid cache pin')
    ordinal, cp, cursor, anchor = pin
    if (type(ordinal) is not int or ordinal < 0 or
            type(cursor) is not int or cursor < 0 or
            (ordinal == 0 and (cp is not None or cursor != 0)) or
            (ordinal > 0 and (type(cp) is not str or not cp.strip())) or
            (cursor == 0 and anchor is not None) or
            (cursor > 0 and (type(anchor) is not str or len(anchor) != 64 or
                              any(c not in '0123456789abcdef' for c in anchor)))):
        raise Conflict('invalid cache pin')
    return tuple(pin)

"""L20-B1: bounded private JSON input; not a complete trust provider.

POSIX only. The host must choose a trusted parent directory (including its
ancestors) and manage atomic replacement. No client-controlled path is allowed.
"""
import json
import os
import stat


class PolicyFileError(ValueError):
    """Uniform refusal; never include paths, key material or raw JSON."""


def _reject(*_):
    raise PolicyFileError('private policy refused')


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def _snapshot(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _private(info, uid, max_bytes):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
            or info.st_mode & 0o077 or info.st_nlink != 1
            or not 0 < info.st_size <= max_bytes):
        _reject()


def read_private_json(path, *, max_bytes):
    """Read a fresh owner-only regular file, with explicit byte limit.

    Reject unsupported OS, leaf symlinks, links, special files, malformed
    UTF-8/JSON and duplicate keys. The caller must validate the policy schema,
    revisions, freshness, revocations and key semantics separately.
    """
    if (type(max_bytes) is not int or not 0 < max_bytes <= 4 * 1024 * 1024
            or os.name != 'posix' or not hasattr(os, 'geteuid')
            or any(not hasattr(os, flag) for flag in
                   ('O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC'))):
        _reject()
    fd = None
    try:
        if not os.path.isabs(path):
            _reject()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        before = os.fstat(fd)
        _private(before, os.geteuid(), max_bytes)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(max_bytes + 1)
        after = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        if (len(raw) != before.st_size or len(raw) > max_bytes
                or _snapshot(before) != _snapshot(after)
                or _snapshot(before) != _snapshot(current)):
            _reject()
        result = json.loads(raw.decode('utf-8', 'strict'), object_pairs_hook=_unique,
                            parse_constant=_reject, parse_float=_reject)
        if type(result) is not dict:
            _reject()
        # JSON permits escaped unpaired surrogates; reject them everywhere.
        pending = [result]
        while pending:
            value = pending.pop()
            if type(value) is str:
                value.encode('utf-8', 'strict')
            elif type(value) is dict:
                pending.extend(value.keys())
                pending.extend(value.values())
            elif type(value) is list:
                pending.extend(value)
        return result
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        raise PolicyFileError('private policy refused') from None
    finally:
        if fd is not None:
            os.close(fd)

"""L20-B3: local monotonic trust state, under a trusted POSIX host.

Not a hardware monotonic counter: restoring both policy and state can defeat
it. Explicit provisioning only; normal admission never creates missing state.
"""
import hashlib
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

from .exchange_trust import ExchangeTrust
from .journal import canonical, digest, instant
from .private_policy_file import PolicyFileError, read_private_json
from .source_trust import _label


def _refuse():
    raise PolicyFileError('trust state refused')


def _revision(value):
    if type(value) is not str or re.fullmatch(r'r[1-9][0-9]{0,17}', value) is None:
        _refuse()
    return int(value[1:])


def _hex(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _key_record(key):
    return dict(fingerprint=hashlib.sha256(key.secret).hexdigest(),
                identity=digest([key.source, key.valid_from, key.valid_until]),
                retired=key.revoked)


class TrustGuard:
    """One dedicated, owner-only state directory per project and source epoch.

    All callers must cooperate with the directory lock. Trusted ancestry,
    atomic policy publication and reliable host time are prerequisites.
    """
    def __init__(self, directory, *, project, source_epoch, max_bytes, max_keys):
        try:
            _label(project); _label(source_epoch)
            if (not os.path.isabs(directory) or type(max_bytes) is not int or
                    not 0 < max_bytes <= 4 * 1024 * 1024 or
                    type(max_keys) is not int or not 0 < max_keys <= 100000):
                _refuse()
            self.directory = Path(directory)
            self.path = self.directory / 'state.json'
            self.scope = (project, source_epoch)
            self.max_bytes, self.max_keys = max_bytes, max_keys
        except (ValueError, TypeError, OSError, OverflowError):
            raise PolicyFileError('trust state refused') from None

    @contextmanager
    def _locked(self):
        fd = None
        try:
            if (os.name != 'posix' or fcntl is None or not hasattr(os, 'geteuid') or
                    any(not hasattr(os, name) for name in ('O_DIRECTORY','O_NOFOLLOW','O_CLOEXEC'))):
                _refuse()
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                _refuse()
            # Nonblocking contention refuses; no unbounded wait in admission.
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            current = os.stat(self.directory, follow_symlinks=False)
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                _refuse()
            yield fd
        except (ValueError, TypeError, OSError, OverflowError, RecursionError):
            raise PolicyFileError('trust state refused') from None
        finally:
            if fd is not None:
                os.close(fd)

    def _load(self):
        s = read_private_json(self.path, max_bytes=self.max_bytes)
        if (set(s) != {'schema','project','source_epoch','revision','snapshot','review_at','keys'} or
                s['schema'] != 'aco-trust-state-v1' or (s['project'],s['source_epoch']) != self.scope or
                not _hex(s['snapshot']) or type(s['keys']) is not dict or len(s['keys']) > self.max_keys):
            _refuse()
        _revision(s['revision']); instant(s['review_at'])
        fingerprints = set()
        for key_id, record in s['keys'].items():
            _label(key_id)
            if (type(record) is not dict or set(record) != {'fingerprint','identity','retired'} or
                    not _hex(record['fingerprint']) or not _hex(record['identity']) or
                    type(record['retired']) is not bool or record['fingerprint'] in fingerprints):
                _refuse()
            fingerprints.add(record['fingerprint'])
        return s

    def _candidate(self, trust, previous):
        if type(trust) is not ExchangeTrust:
            _refuse()
        p = trust.policy
        if (p.project, p.source_epoch) != self.scope:
            _refuse()
        rev = _revision(p.revision)
        review = instant(trust.review_at)
        if len(p.keys) > self.max_keys or len(trust.attestations) > trust.caps.rows:
            _refuse()
        keys = {k.key_id: _key_record(k) for k in p.keys}
        if len({k['fingerprint'] for k in keys.values()}) != len(keys):
            _refuse()
        # Bind the entire decoded snapshot, not the review clock or host caps.
        snapshot = digest([keys, sorted([[a.evidence_id, a.key_id, a.issued_at, a.mac]
                                         for a in trust.attestations])])
        history = dict(keys)
        if previous is not None:
            old_rev = _revision(previous['revision'])
            if rev < old_rev or review < instant(previous['review_at']):
                _refuse()
            if rev == old_rev and snapshot != previous['snapshot']:
                _refuse()
            for key_id, old in previous['keys'].items():
                new = keys.get(key_id)
                if new is None:
                    history[key_id] = dict(old, retired=True)
                elif (old['identity'] != new['identity'] or old['fingerprint'] != new['fingerprint'] or
                      (old['retired'] and not new['retired'])):
                    _refuse()
        if (len(history) > self.max_keys or
                len({k['fingerprint'] for k in history.values()}) != len(history)):
            _refuse()
        return dict(schema='aco-trust-state-v1', project=p.project, source_epoch=p.source_epoch,
                    revision=p.revision, snapshot=snapshot, review_at=trust.review_at, keys=history)

    def _store(self, state, dirfd):
        raw = canonical(state).encode('ascii')
        if len(raw) > self.max_bytes:
            _refuse()
        fd, name = tempfile.mkstemp(prefix='.state-', dir=self.directory)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(Path(name).name, self.path.name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
            os.fsync(dirfd)
        finally:
            try:
                os.unlink(Path(name).name, dir_fd=dirfd)
            except FileNotFoundError:
                pass

    def initialize(self, trust):
        """Explicit host provisioning; never call automatically after failure."""
        with self._locked() as fd:
            try:
                os.stat(self.path.name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                _refuse()
            self._store(self._candidate(trust, None), fd)

    def admit(self, trust):
        """Persist the trust state before returning the supplied native object."""
        with self._locked() as fd:
            previous = self._load()
            state = self._candidate(trust, previous)
            # Even an identical retry must sync the directory: the preceding
            # call could have replaced the file but failed its directory sync.
            if state != previous:
                self._store(state, fd)
            else:
                os.fsync(fd)
            return trust

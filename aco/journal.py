"""Append-only project journal. No model, network, or action executor."""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Conflict(ValueError):
    pass


KINDS = frozenset(('objective', 'constraint', 'fact', 'hypothesis', 'evidence', 'artifact', 'decision'))
FIELDS = frozenset(('id', 'key', 'kind', 'version', 'at', 'source', 'value', 'supersedes', 'expires', 'evidence'))


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return _digest_body(canonical(value))


def _digest_body(body):
    """Hash an already canonical ASCII representation; callers verify it first."""
    return hashlib.sha256(body.encode('ascii')).hexdigest()


def instant(s):
    if not isinstance(s, str) or not s.endswith('Z'):
        raise ValueError('UTC timestamp required')
    dt = datetime.fromisoformat(s[:-1] + '+00:00')
    if dt.tzinfo != timezone.utc or dt.isoformat(timespec='microseconds').replace('+00:00', 'Z') != s:
        raise ValueError('canonical UTC timestamp required: six fractional digits')
    return dt


def nonempty(s):
    if not isinstance(s, str) or not s.strip():
        raise ValueError('nonempty string required')
    return s


def normalize(raw):
    if not isinstance(raw, dict) or set(raw) != FIELDS:
        raise ValueError('invalid event fields')
    return _validate_event(json.loads(canonical(raw)))


def _validate_event(e):
    for field in ('id', 'key', 'source'):
        nonempty(e[field])
    if e['kind'] not in KINDS or type(e['version']) is not int or e['version'] < 1:
        raise ValueError('invalid kind or version')
    at = instant(e['at'])
    if e['expires'] is not None and instant(e['expires']) <= at:
        raise ValueError('expiry must follow creation')
    if e['supersedes'] is not None:
        nonempty(e['supersedes'])
    refs = e['evidence']
    if not isinstance(refs, list) or any(not isinstance(r, str) or not r.strip() for r in refs):
        raise ValueError('invalid evidence references')
    if refs != sorted(set(refs)):
        raise ValueError('evidence references must be unique and sorted')
    if e['kind'] == 'fact' and not refs:
        raise ValueError('fact without evidence; submit as hypothesis')
    if e['kind'] == 'evidence':
        v = e['value']
        if not isinstance(v, dict) or set(v) != {'content', 'sha256'} or digest(v['content']) != v['sha256']:
            raise ValueError('invalid evidence digest')
    return e


def _decode_body(body, sha):
    # JSON decoding already produces plain JSON types. Canonical equality
    # rejects duplicate keys, noncanonical numbers/escapes and whitespace.
    e = json.loads(body)
    if type(e) is not dict or set(e) != FIELDS:
        raise ValueError('invalid event fields')
    _validate_event(e)
    if canonical(e) != body or _digest_body(body) != sha:
        raise Conflict('event integrity mismatch')
    return e


class Journal:
    def __init__(self, root, project):
        self.project = nonempty(project)
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        path = root / (hashlib.sha256(project.encode('utf-8')).hexdigest() + '.sqlite3')
        self._db = sqlite3.connect(path, isolation_level=None, timeout=5)
        try:
            self._db.execute('PRAGMA foreign_keys=ON')
            self._db.execute('PRAGMA journal_mode=DELETE')
            self._db.execute('PRAGMA synchronous=FULL')
            self._db.execute('BEGIN IMMEDIATE')
            self._db.execute('CREATE TABLE IF NOT EXISTS meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), project TEXT NOT NULL, schema_version INTEGER NOT NULL)')
            self._db.execute('INSERT OR IGNORE INTO meta VALUES (1, ?, 1)', (project,))
            if self._db.execute('SELECT project,schema_version FROM meta WHERE singleton=1').fetchone() != (project, 1):
                raise Conflict('project or schema mismatch')
            self._db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, business_key TEXT NOT NULL, version INTEGER NOT NULL, body TEXT NOT NULL, sha256 TEXT NOT NULL, UNIQUE(business_key,version))')
            self._db.execute('CREATE TABLE IF NOT EXISTS checkpoints (ordinal INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, cursor INTEGER NOT NULL CHECK(cursor>=0), request TEXT NOT NULL)')
            self._db.execute('COMMIT')
        except BaseException:
            if self._db.in_transaction:
                self._db.execute('ROLLBACK')
            self._db.close()
            raise

    @classmethod
    def open_readonly(cls, root, project):
        """Open an existing trusted source without schema creation or writes."""
        obj = cls.__new__(cls)
        obj.project = nonempty(project)
        path = (Path(root) / (hashlib.sha256(project.encode('utf-8')).hexdigest()
                             + '.sqlite3')).resolve(strict=True)
        obj._db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True,
                                  isolation_level=None, timeout=5)
        try:
            obj._db.execute('PRAGMA query_only=ON')
            if obj._db.execute('SELECT project,schema_version FROM meta WHERE singleton=1').fetchone() != (project, 1):
                raise Conflict('project or schema mismatch')
            obj._db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events LIMIT 0')
            obj._db.execute('SELECT ordinal,id,cursor,request FROM checkpoints LIMIT 0')
        except BaseException:
            obj._db.close()
            raise
        return obj

    def close(self):
        self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _decode(self, row):
        seq, ident, key, version, body, sha = row
        e = _decode_body(body, sha)
        if (e['id'], e['key'], e['version']) != (ident, key, version):
            raise Conflict('event integrity mismatch')
        return seq, e

    def _lookup(self, ident):
        row = self._db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE id=?', (ident,)).fetchone()
        return self._decode(row) if row else None

    def _append(self, e):
        existing = self._lookup(e['id'])
        if existing:
            if existing[1] != e or canonical(existing[1]) != canonical(e):
                raise Conflict('event ID reused with different content')
            return existing[0]
        row = self._db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE business_key=? ORDER BY version DESC LIMIT 1', (e['key'],)).fetchone()
        previous = self._decode(row)[1] if row else None
        if previous is None:
            if e['version'] != 1 or e['supersedes'] is not None:
                raise Conflict('invalid first revision')
        elif (e['version'] != previous['version'] + 1 or e['supersedes'] != previous['id'] or instant(e['at']) < instant(previous['at']) or (e['kind'] != previous['kind'] and {e['kind'], previous['kind']} != {'fact', 'hypothesis'})):
            raise Conflict('invalid revision lineage')
        for ref in e['evidence']:
            found = self._lookup(ref)
            if not found or found[1]['kind'] != 'evidence':
                raise Conflict('evidence missing in this project')
            proof = found[1]
            if instant(proof['at']) > instant(e['at']) or (proof['expires'] is not None and instant(proof['expires']) <= instant(e['at'])):
                raise Conflict('evidence not valid at assertion time')
            latest = self._db.execute('SELECT MAX(version) FROM events WHERE business_key=?', (proof['key'],)).fetchone()[0]
            if latest != proof['version']:
                raise Conflict('evidence superseded')
        body = canonical(e)
        cur = self._db.execute('INSERT INTO events(id,business_key,version,body,sha256) VALUES (?,?,?,?,?)', (e['id'], e['key'], e['version'], body, _digest_body(body)))
        return cur.lastrowid

    def commit(self, checkpoint, events):
        """Publish a batch and a checkpoint together; retry exact requests safely."""
        nonempty(checkpoint)
        batch = [normalize(e) for e in events]
        request = canonical(batch)
        self._db.execute('BEGIN IMMEDIATE')
        try:
            existing = self._db.execute('SELECT cursor,request FROM checkpoints WHERE id=?', (checkpoint,)).fetchone()
            if existing:
                if existing[1] != request:
                    raise Conflict('checkpoint ID reused with different request')
                self._db.execute('COMMIT')
                return existing[0]
            for e in batch:
                self._append(e)
            cursor = self._db.execute('SELECT COALESCE(MAX(seq),0) FROM events').fetchone()[0]
            self._db.execute('INSERT INTO checkpoints(id,cursor,request) VALUES (?,?,?)', (checkpoint, cursor, request))
            self._db.execute('COMMIT')
            return cursor
        except BaseException:
            if self._db.in_transaction:
                self._db.execute('ROLLBACK')
            raise

    def recover(self, *, as_of):
        """Return last committed checkpoint and time-filtered current entries."""
        now = instant(as_of)
        self._db.execute('BEGIN')
        try:
            cp = self._db.execute('SELECT id,cursor FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
            rows = [] if cp is None else self._db.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq<=? ORDER BY seq', (cp[1],)).fetchall()
            if cp and (rows[-1][0] if rows else 0) != cp[1]:
                raise Conflict('checkpoint cursor missing')
            history = [self._decode(r)[1] for r in rows]
            latest = {}
            for e in history:
                if instant(e['at']) <= now:
                    latest[e['key']] = e
            current = {e['id']: e for e in latest.values() if e['expires'] is None or instant(e['expires']) > now}
            active = []
            unsupported = []
            for e in sorted(current.values(), key=lambda x: x['key']):
                if e['kind'] == 'fact' and not all(ref in current and current[ref]['kind'] == 'evidence' for ref in e['evidence']):
                    unsupported.append(e['id'])
                else:
                    active.append(e)
            result = {'project': self.project, 'checkpoint': cp[0] if cp else None, 'cursor': cp[1] if cp else 0, 'history': history, 'current': active, 'unsupported_fact_ids': unsupported}
            self._db.execute('COMMIT')
            return result
        except BaseException:
            if self._db.in_transaction:
                self._db.execute('ROLLBACK')
            raise

"""Persistent lexical snapshots (L11-C1); trusted local cache, not authority."""
import sqlite3
from pathlib import Path
from types import MappingProxyType

from .bounded import LimitExceeded, _positive
from .cache_checks import checked_object, checked_pin
from .graph_checks import checkpoint
from .incremental import _source
from .journal import Conflict, canonical, digest, instant
from .relevance import LexicalIndex, _pin, _terms


def _identity(journal, epoch, at):
    instant(at)
    if journal._db.in_transaction:
        raise Conflict('independent source snapshot required')
    return journal.project, tuple(_source(journal, epoch)), at, _pin(journal)


def _open(path, journal, epoch):
    source = Path(_source(journal, epoch)[0])
    path = Path(path).resolve()
    if path == source or (path.exists() and path.samefile(source)):
        raise Conflict('cache must be separate from journal')
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS lexical_cache_v1 (project TEXT PRIMARY KEY, body TEXT NOT NULL, sha TEXT NOT NULL)')
        return db
    except BaseException:
        db.close()
        raise


def _encode(index, max_postings):
    count = 0
    postings = {}
    for term, pairs in index.postings.items():
        checkpoint()
        if type(term) is not str or _terms(term) != {term} or not pairs:
            raise Conflict('invalid lexical term')
        checked = []
        previous = None
        for key, weight in pairs:
            checkpoint()
            count += 1
            if count > max_postings:
                raise LimitExceeded('cache postings exceeded')
            if type(key) is not str or not key.strip() or type(weight) is not int or weight not in (1, 2, 3) or (previous is not None and previous >= key):
                raise Conflict('invalid lexical posting')
            checked.append([key, weight])
            previous = key
        postings[term] = checked
    for n in (index.decoded_rows, index.input_bytes):
        if type(n) is not int or n < 0:
            raise Conflict('invalid index counters')
    return dict(schema='aco-lexical-cache-v1', project=index.project,
                source=list(index.source), as_of=index.as_of, pin=list(index.pin),
                postings=postings, decoded_rows=index.decoded_rows, input_bytes=index.input_bytes)


def save_index(path, journal, index, *, source_epoch, max_bytes, max_postings):
    """Replace a project's cache atomically; stale input cannot replace it."""
    _positive('max_bytes', max_bytes)
    _positive('max_postings', max_postings)
    if type(index) is not LexicalIndex:
        raise ValueError('lexical index required')
    identity = _identity(journal, source_epoch, index.as_of)
    if identity != (index.project, index.source, index.as_of, index.pin):
        raise Conflict('stale or foreign index')
    data = _encode(index, max_postings)
    body = canonical(data)
    if len(body) > max_bytes:
        raise LimitExceeded('cache bytes exceeded')
    db = _open(path, journal, source_epoch)
    try:
        db.execute('BEGIN IMMEDIATE')
        db.execute('INSERT INTO lexical_cache_v1 VALUES (?,?,?) ON CONFLICT(project) DO UPDATE SET body=excluded.body,sha=excluded.sha', (index.project, body, digest(data)))
        checkpoint()
        if _identity(journal, source_epoch, index.as_of) != identity:
            raise Conflict('source changed before cache commit')
        db.execute('COMMIT')
    finally:
        db.close()


def load_index(path, journal, *, source_epoch, as_of, max_bytes, max_postings):
    """Load without decoding source events; require exact source/time/pin."""
    _positive('max_bytes', max_bytes)
    _positive('max_postings', max_postings)
    identity = _identity(journal, source_epoch, as_of)
    db = _open(path, journal, source_epoch)
    try:
        db.execute('BEGIN')
        meta = db.execute('SELECT length(CAST(body AS BLOB)),length(sha) FROM lexical_cache_v1 WHERE project=?', (journal.project,)).fetchone()
        if meta is None:
            raise Conflict('no cached index')
        if meta[0] > max_bytes:
            raise LimitExceeded('cache bytes exceeded')
        if meta[1] != 64:
            raise Conflict('invalid cache digest')
        body, sha = db.execute('SELECT body,sha FROM lexical_cache_v1 WHERE project=?', (journal.project,)).fetchone()
        data = checked_object(body, sha, {'schema','project','source','as_of','pin',
                                         'postings','decoded_rows','input_bytes'})
        pin = checked_pin(data['pin'])
        if (data['schema'] != 'aco-lexical-cache-v1' or
                (data['project'], canonical(data['source']), data['as_of'], pin) !=
                (identity[0], canonical(identity[1]), identity[2], identity[3])):
            raise Conflict('stale or foreign index')
        if type(data['postings']) is not dict:
            raise Conflict('invalid cached postings')
        checked, count = {}, 0
        for term, pairs in data['postings'].items():
            checkpoint()
            if type(pairs) is not list:
                raise Conflict('invalid cached posting list')
            count += len(pairs)
            if count > max_postings:
                raise LimitExceeded('cache postings exceeded')
            if any(type(p) is not list or len(p) != 2 for p in pairs):
                raise Conflict('invalid cached posting pair')
            checked[term] = tuple(tuple(p) for p in pairs)
        index = LexicalIndex(identity[0], identity[1], as_of, identity[3],
            MappingProxyType(checked), data['decoded_rows'], data['input_bytes'])
        if _encode(index, max_postings) != data:
            raise Conflict('cache structure mismatch')
        checkpoint()
        if _identity(journal, source_epoch, as_of) != identity:
            raise Conflict('source changed during cache load')
        db.execute('COMMIT')
        return index
    finally:
        db.close()

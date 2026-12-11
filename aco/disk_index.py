"""Incremental on-disk lexical postings at a fixed observation time.

Trusted separate cache; not an authority or a full-history integrity proof.
Changing time or source epoch requires a fresh cache. No implicit rebuild.
"""
import json
import sqlite3
from pathlib import Path

from .bounded import LimitExceeded, _positive
from .cache_checks import checked_object, checked_pin
from .graph_checks import checkpoint
from .incremental import _source
from .journal import Conflict, canonical, digest, instant
from .relevance import IndexCaps, LexicalIndex, _pin, _terms, search


def _connect(path, source):
    path, original = Path(path).resolve(), Path(source[0])
    if path == original or (path.exists() and path.samefile(original)):
        raise Conflict('cache must be separate from journal')
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS disk_meta_v1 (project TEXT PRIMARY KEY, body TEXT NOT NULL, sha TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS disk_post_v1 (project TEXT, term TEXT, key TEXT, weight INTEGER NOT NULL CHECK(weight BETWEEN 1 AND 3), PRIMARY KEY(project,term,key))')
        db.execute('CREATE INDEX IF NOT EXISTS disk_post_key_v1 ON disk_post_v1(project,key)')
        return db
    except BaseException:
        db.close()
        raise


def _state(db, project, source, at):
    row = db.execute('SELECT body,sha FROM disk_meta_v1 WHERE project=?', (project,)).fetchone()
    if row is None:
        if db.execute('SELECT 1 FROM disk_post_v1 WHERE project=? LIMIT 1', (project,)).fetchone():
            raise Conflict('orphaned disk postings; use fresh cache')
        return dict(project=project, source=source, at=at, pin=[0,None,0,None], postings=0)
    body, sha = row
    state = checked_object(body, sha, {'project','source','at','pin','postings'})
    checked_pin(state['pin'])
    if (state['project'],canonical(state['source']),state['at']) != (project,canonical(source),at):
        raise Conflict('source or time mismatch; use fresh cache')
    if type(state['postings']) is not int or state['postings'] < 0:
        raise Conflict('invalid posting count')
    if bool(state['postings']) != bool(db.execute('SELECT 1 FROM disk_post_v1 WHERE project=? LIMIT 1', (project,)).fetchone()):
        raise Conflict('posting presence disagrees with metadata')
    return state


def advance(path, journal, *, source_epoch, as_of, caps, max_postings):
    """Atomically index the delta to the latest checkpoint, or roll back.

    caps.postings limits inserted postings per call; max_postings limits total
    live postings for this project. No full index materialization or scan.
    Future events ignored at this fixed time; expirations cannot revive roots.
    """
    instant(as_of)
    _positive('max_postings',max_postings)
    if type(caps) is not IndexCaps:
        raise ValueError('explicit delta caps required')
    src = journal._db
    if src.in_transaction:
        raise Conflict('independent source snapshot required')
    source, project = _source(journal, source_epoch), journal.project
    db = _connect(path,source)
    try:
        db.execute('BEGIN IMMEDIATE')
        state = _state(db,project,source,as_of)
        ordinal, cp, cursor, anchor = state['pin']
        count = state['postings']
        if count > max_postings:
            raise LimitExceeded('stored postings exceed budget')
        src.execute('BEGIN')
        try:
            target = _pin(journal)
            if target[0] < ordinal or target[2] < cursor:
                raise Conflict('source regressed')
            if ordinal and not src.execute('SELECT 1 FROM checkpoints WHERE ordinal=? AND id=? AND cursor=?',(ordinal,cp,cursor)).fetchone():
                raise Conflict('previous checkpoint missing')
            if cursor and not src.execute('SELECT 1 FROM events WHERE seq=? AND sha256=?',(cursor,anchor)).fetchone():
                raise Conflict('previous anchor missing')
            rows = total = writes = 0
            while cursor < target[2]:
                checkpoint()
                meta = src.execute('SELECT seq,length(CAST(id AS BLOB))+length(CAST(business_key AS BLOB))+length(CAST(body AS BLOB))+length(CAST(sha256 AS BLOB)) FROM events WHERE seq=?',(cursor+1,)).fetchone()
                if meta is None:
                    raise Conflict('gap in journal')
                seq,cost = meta
                if rows >= caps.rows or cost > caps.row_bytes or total+cost > caps.input_bytes:
                    raise LimitExceeded('delta read budget exceeded')
                actual,e = journal._decode(src.execute('SELECT seq,id,business_key,version,body,sha256 FROM events WHERE seq=?',(seq,)).fetchone())
                if actual != seq:
                    raise Conflict('delta sequence mismatch')
                if e['at'] <= as_of:
                    key = e['key']
                    count -= db.execute('DELETE FROM disk_post_v1 WHERE project=? AND key=?',(project,key)).rowcount
                    if count < 0:
                        raise Conflict('posting count mismatch')
                    if e['kind'] != 'evidence' and (e['expires'] is None or e['expires'] > as_of):
                        kt = _terms(key)
                        vt = _terms(json.dumps(e['value'],ensure_ascii=False,sort_keys=True))
                        for term in sorted(kt|vt):
                            checkpoint()
                            if writes >= caps.postings or count >= max_postings:
                                raise LimitExceeded('posting budget exceeded')
                            db.execute('INSERT INTO disk_post_v1 VALUES (?,?,?,?)',(project,term,key,2*int(term in kt)+int(term in vt)))
                            writes += 1
                            count += 1
                cursor,rows,total = seq,rows+1,total+cost
            state.update(pin=list(target),postings=count)
            db.execute('INSERT INTO disk_meta_v1 VALUES (?,?,?) ON CONFLICT(project) DO UPDATE SET body=excluded.body,sha=excluded.sha',(project,canonical(state),digest(state)))
            checkpoint()
            if _source(journal,source_epoch) != source:
                raise Conflict('source changed')
            db.execute('COMMIT')
            src.execute('COMMIT')
            return dict(pin=target,decoded_rows=rows,input_bytes=total,postings=count,inserted_postings=writes)
        finally:
            if src.in_transaction:
                src.execute('ROLLBACK')
    finally:
        db.close()


class _DiskPostings:
    def __init__(self, db, project):
        self.db,self.project = db,project

    def get(self, term, default):
        for key, weight in self.db.execute('SELECT key,weight FROM disk_post_v1 WHERE project=? AND term=? ORDER BY key',(self.project,term)):
            if type(key) is not str or not key.strip() or type(weight) is not int or weight not in (1,2,3):
                raise Conflict('invalid disk posting')
            yield key, weight


def find(path, journal, *, source_epoch, as_of, query, limit, caps, retrieval_caps):
    """Stream matching postings only; L11-B verifies roots and proof closure."""
    instant(as_of)
    if journal._db.in_transaction:
        raise Conflict('independent source snapshot required')
    source,project = _source(journal,source_epoch),journal.project
    db = _connect(path,source)
    try:
        db.execute('BEGIN')
        if not db.execute('SELECT 1 FROM disk_meta_v1 WHERE project=?',(project,)).fetchone():
            raise Conflict('no disk index')
        state = _state(db,project,source,as_of)
        index = LexicalIndex(project,tuple(source),as_of,tuple(state['pin']),_DiskPostings(db,project),0,0)
        result = search(journal,index,source_epoch=source_epoch,as_of=as_of,query=query,limit=limit,caps=caps,retrieval_caps=retrieval_caps)
        db.execute('COMMIT')
        return result
    finally:
        db.close()

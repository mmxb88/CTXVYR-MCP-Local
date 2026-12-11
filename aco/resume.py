"""Opt-in persistent exact-snapshot report cache; trusted local storage only."""
import json
import sqlite3
from .journal import canonical, digest, instant, Conflict
from .bounded import _positive, LimitExceeded
from .stability import assess_stability


def identity(journal):
    row = journal._db.execute('SELECT id,cursor FROM checkpoints ORDER BY ordinal DESC LIMIT 1').fetchone()
    return [journal.project, *(row or (None, 0))]


class ResumeCache:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('CREATE TABLE IF NOT EXISTS resume_v1 (project TEXT PRIMARY KEY, key TEXT NOT NULL, payload TEXT NOT NULL, checksum TEXT NOT NULL)')

    def close(self):
        self.db.close()

    def assess(self, journal, *, cache_bytes, **options):
        """Reuse only identical committed identity, clock and policy.

        Cache is advisory, not a proof against malicious local writers.
        Changed identity or time requires full L08 recomputation.
        """
        _positive('cache_bytes', cache_bytes)
        instant(options['as_of'])
        _positive('report_bytes', options['report_bytes'])
        before = identity(journal)
        key = digest(['aco-resume-v1', before, options])
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT key,length(CAST(payload AS BLOB)) FROM resume_v1 WHERE project=?', (journal.project,)).fetchone()
            if row and row[0] == key:
                if row[1] > min(cache_bytes, options['report_bytes']):
                    raise LimitExceeded('cached report exceeds budget')
                payload, checksum = self.db.execute('SELECT payload,checksum FROM resume_v1 WHERE project=?', (journal.project,)).fetchone()
                report = json.loads(payload)
                if canonical(report) != payload or digest(report) != checksum:
                    raise Conflict('cache integrity mismatch')
                if [report['project'], report['checkpoint'], report['cursor']] != before or report['as_of'] != options['as_of'] or report['action_authorized'] is not False or report['truth_verified'] is not False:
                    raise Conflict('cache identity or advisory flags mismatch')
            else:
                raw = assess_stability(journal, **options)
                if len(raw) > cache_bytes:
                    raise LimitExceeded('report exceeds cache budget')
                payload = raw.decode('ascii')
                report = json.loads(payload)
                if [report['project'], report['checkpoint'], report['cursor']] != before:
                    raise Conflict('assessment identity changed')
                self.db.execute('INSERT INTO resume_v1 VALUES (?,?,?,?) ON CONFLICT(project) DO UPDATE SET key=excluded.key,payload=excluded.payload,checksum=excluded.checksum', (journal.project, key, payload, digest(report)))
            if identity(journal) != before:
                raise Conflict('journal advanced during cache operation')
            self.db.execute('COMMIT')
            return payload.encode('ascii')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

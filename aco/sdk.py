"""L13-A: provider-neutral, read-only SDK over a pinned cognitive session."""
import json
from dataclasses import dataclass, field

from .bounded import LimitExceeded, _positive
from .graph_checks import checkpoint
from .hierarchy import compose
from .incremental import _source
from .journal import Conflict, Journal, canonical, digest, instant
from .logic import audit_logic
from .relevance import _pin
from .retrieval import retrieve
from .stability import assess_stability


@dataclass(frozen=True)
class CognitiveSession:
    """Trusted serialized host owns the Journal and optional staging engines.

    A session describes one committed source identity and observation time.
    The resume token is an equality check, not authentication or permission.
    No model calls, journal writes, or automatic correction are performed.
    """
    journal: Journal = field(repr=False)
    source_epoch: str
    as_of: str
    expected_token: str | None = field(default=None, repr=False)
    _identity: tuple = field(init=False, repr=False)
    token: str = field(init=False)

    def __post_init__(self):
        if type(self.journal) is not Journal:
            raise ValueError('explicit Journal required')
        instant(self.as_of)
        identity = self._observe()
        token = digest(['aco-sdk-session-v1', identity, self.as_of])
        if self.expected_token is not None and self.expected_token != token:
            raise Conflict('resume token does not match committed source')
        object.__setattr__(self, '_identity', identity)
        object.__setattr__(self, 'token', token)
        self._check()

    def _observe(self):
        if self.journal._db.in_transaction:
            raise Conflict('independent SDK snapshot required')
        return (self.journal.project, tuple(_source(self.journal, self.source_epoch)),
                _pin(self.journal))

    def _check(self):
        checkpoint()
        if self._observe() != self._identity:
            raise Conflict('SDK session is stale; open a new session')

    def _meta(self):
        return dict(project=self._identity[0], checkpoint=self._identity[2][1],
                    cursor=self._identity[2][2], as_of=self.as_of)

    def describe(self):
        self._check()
        return dict(schema='aco-sdk-session-v1', **self._meta(), resume_token=self.token,
                    action_authorized=False, truth_verified=False)

    def _read(self, operation, schemas, **options):
        self._check()
        raw = operation(self.journal, as_of=self.as_of, **options)
        try:
            if type(raw) is not bytes:
                raise ValueError('report must be bytes')
            result = json.loads(raw)
            if type(result) is not dict or canonical(result).encode('ascii') != raw:
                raise ValueError('report must be a canonical object')
        except (ValueError, RecursionError) as exc:
            raise Conflict('invalid SDK child report') from exc
        if (result.get('schema') not in schemas
                or any(result.get(k) != v or k not in result for k,v in self._meta().items())
                or result.get('action_authorized') is not False
                or result.get('truth_verified', False) is not False):
            raise Conflict('SDK child report identity or advisory flags mismatch')
        self._check()
        return raw

    def lookup(self, *, keys, caps):
        return self._read(retrieve, ('aco-retrieval-v1',), keys=keys, caps=caps)

    def audit(self, *, caps, review_policy=None):
        return self._read(audit_logic, ('aco-logic-audit-v2','aco-logic-audit-v3'),
                          caps=caps, propagate=True, review_policy=review_policy)

    def assess(self, *, context_bytes, report_bytes, loop_limits,
               max_attempts_per_issue, max_proposals):
        return self._read(assess_stability, ('aco-stability-v1',),
            context_bytes=context_bytes, report_bytes=report_bytes, loop_limits=loop_limits,
            max_attempts_per_issue=max_attempts_per_issue, max_proposals=max_proposals)

    def context(self, engine, index_path, *, job, task_key, query, limit,
                current_caps, search_caps, retrieval_caps, budget_bytes):
        def read(journal, **options):
            return compose(engine, index_path, journal, **options)
        return self._read(read, ('aco-hierarchy-v1',), job=job, task_key=task_key,
            source_epoch=self.source_epoch, query=query, limit=limit, current_caps=current_caps,
            search_caps=search_caps, retrieval_caps=retrieval_caps, budget_bytes=budget_bytes)

    def inspect(self, *, stability_options, logic_caps, review_policy=None, output_bytes):
        """Combine complete advisory diagnostics on the same pin, or raise.

        Child budgets apply separately. No aggregate work/RAM guarantee.
        A clean result is not proof of truth or authorization to act.
        """
        _positive('output_bytes', output_bytes)
        stability = json.loads(self.assess(**stability_options))
        logic = json.loads(self.audit(caps=logic_caps, review_policy=review_policy))
        clean = (stability['status'] == 'no_detected_signal' and
                 logic['status'] == 'no_detected_issue')
        payload = canonical(dict(schema='aco-sdk-inspection-v1', **self._meta(),
            resume_token=self.token, stability=stability, logic=logic,
            status='no_detected_issue' if clean else 'review_required',
            action_authorized=False, truth_verified=False)).encode('ascii')
        if len(payload) > output_bytes:
            raise LimitExceeded('SDK inspection exceeds output budget')
        self._check()
        return payload

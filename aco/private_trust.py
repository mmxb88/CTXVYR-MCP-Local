"""L20-B2: strict decoding of a host-owned private trust snapshot.

Not a revision guard. A caller must supply trusted scope, review time, caps,
and a trusted parent directory. No client fields or policy-selected budgets.
"""
import re

from .claim_support import SupportCaps
from .exchange_trust import ExchangeTrust
from .private_policy_file import PolicyFileError, read_private_json
from .source_trust import Attestation, SourceKey, TrustPolicy


def _fields(value, names):
    if type(value) is not dict or set(value) != set(names.split()):
        raise ValueError('invalid fields')
    return value


def _secret(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ValueError('invalid secret')
    return bytes.fromhex(value)


def load_exchange_trust(path, *, project, source_epoch, review_at, caps, max_bytes):
    """Load one atomic snapshot; never return partially decoded trust.

    Revision monotonicity and durable revocation history are not enforced here.
    The host owns this file, all keys and review time. Read on each invocation.
    """
    try:
        if type(caps) is not SupportCaps:
            raise ValueError('explicit host caps required')
        raw = _fields(read_private_json(path, max_bytes=max_bytes),
                      'schema project source_epoch revision keys attestations')
        if (raw['schema'] != 'aco-private-trust-v1' or
                (raw['project'], raw['source_epoch']) != (project, source_epoch)):
            raise ValueError('scope mismatch')
        # Validate trusted host scope independently of equality (e.g. bool/int).
        if type(project) is not str or type(source_epoch) is not str:
            raise ValueError('invalid scope')
        for name in ('keys', 'attestations'):
            if type(raw[name]) is not list or len(raw[name]) > caps.rows:
                raise ValueError('record budget')
        keys = []
        for item in raw['keys']:
            record = _fields(item, 'key_id source secret_hex valid_from valid_until revoked')
            keys.append(SourceKey(key_id=record['key_id'], source=record['source'],
                secret=_secret(record['secret_hex']), valid_from=record['valid_from'],
                valid_until=record['valid_until'], revoked=record['revoked']))
        policy = TrustPolicy(project, source_epoch, raw['revision'], tuple(keys))
        attestations, seen = [], set()
        for item in raw['attestations']:
            att = Attestation(**_fields(item, 'evidence_id key_id issued_at mac'))
            if att.evidence_id in seen:
                raise ValueError('duplicate evidence attestation')
            seen.add(att.evidence_id)
            attestations.append(att)
        return ExchangeTrust(policy, tuple(attestations), review_at, caps)
    except (ValueError, TypeError, OSError, OverflowError, RecursionError):
        raise PolicyFileError('private policy refused') from None

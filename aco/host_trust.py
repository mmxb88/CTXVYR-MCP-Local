"""L20-B4: local CLI-owned trust provider, never selected by MCP clients."""
from datetime import datetime, timezone
from pathlib import Path

from .claim_support import SupportCaps
from .journal import instant
from .private_policy_file import PolicyFileError
from .private_trust import load_exchange_trust
from .trust_guard import TrustGuard

# Host ceilings, aligned with existing CLI audit limits. Not policy inputs.
SUPPORT = SupportCaps(2048, 65536, 4194304, 20000, 131072)
MAX_POLICY_BYTES = 4194304
MAX_STATE_BYTES = 4194304
MAX_HISTORY_KEYS = 8192


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


class HostTrust:
    """One session, fresh private policy and durable guard per lookup.

    The CLI host owns the paths, clock and caps. No client controls or fallback.
    All ancestors and writers must be trusted; no cross-host rollback claim.
    """
    def __init__(self, session, *, policy_path, state_directory):
        self.session = session
        self.policy_path = Path(policy_path)
        directory = Path(state_directory)
        if not self.policy_path.is_absolute() or not directory.is_absolute():
            raise PolicyFileError('private policy refused')
        self.guard = TrustGuard(directory, project=session.journal.project,
            source_epoch=session.source_epoch, max_bytes=MAX_STATE_BYTES,
            max_keys=MAX_HISTORY_KEYS)

    def _load(self):
        self.session.describe()
        now = _utc_now()
        if instant(now) < instant(self.session.as_of):
            raise PolicyFileError('private policy refused')
        trust = load_exchange_trust(self.policy_path,
            project=self.session.journal.project, source_epoch=self.session.source_epoch,
            review_at=now, caps=SUPPORT, max_bytes=MAX_POLICY_BYTES)
        self.session.describe()
        return trust

    def initialize(self):
        """Explicit trusted-host provisioning only; never used by serve()."""
        self.guard.initialize(self._load())
        self.session.describe()

    def __call__(self):
        trust = self.guard.admit(self._load())
        self.session.describe()
        return trust

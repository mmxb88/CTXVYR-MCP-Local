"""Local, bounded MCP entry point; never creates a source journal."""
import argparse
from contextlib import ExitStack
import sqlite3
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from .config import FIELDS, MAX_CONFIG_BYTES, checked, load
from .host_trust import HostTrust
from .journal import Journal, canonical, instant
from .logic import LogicCaps
from .mcp_stdio import StdioServer, WireCaps
from .retrieval import RetrievalCaps
from .sdk import CognitiveSession


def _synthetic_quickstart(root):
    """Prepare a disposable read-only session without using any real user data."""
    project = 'ctxvyr-synthetic-quickstart'
    journal_root = root / 'journal'
    with Journal(journal_root, project) as journal:
        journal.commit('synthetic-quickstart-v1', [
            dict(id='sample-1', key='example', kind='constraint', version=1,
                 at='2026-01-01T00:00:00.000000Z', source='synthetic-quickstart',
                 value='Fictional quickstart data only; configure a local journal for real use.',
                 supersedes=None, expires=None, evidence=[]),
        ])
    return journal_root, project


def main(argv=None):
    parser = argparse.ArgumentParser(prog='ctxvyr')
    parser.add_argument('--version', action='version',
                        version='%(prog)s ' + version('ctxvyr'))
    subs = parser.add_subparsers(dest='command', required=True)
    mcp = subs.add_parser('mcp', help='serve a configured local project or a disposable synthetic quickstart')
    mcp.add_argument('--strict', action='store_true', help='require local strict trust admission')
    provision = subs.add_parser('trust-init', help='explicitly provision a new local trust state')
    for command in (mcp, provision):
        command.add_argument('--config', type=Path)
        command.add_argument('--trust-policy', type=Path, required=command is provision)
        command.add_argument('--trust-state', type=Path, required=command is provision)
    config = subs.add_parser('config', help='print a local session configuration')
    for command in (mcp, config, provision):
        for field in sorted(FIELDS):
            command.add_argument('--' + field.replace('_', '-'), required=command is config)
    args = parser.parse_args(argv)
    try:
        fields = {key: getattr(args, key) for key in FIELDS}
        if args.command == 'config':
            raw = canonical(checked(dict(schema='aco-local-v1', **fields)))
            if len(raw) + 1 > MAX_CONFIG_BYTES:
                raise ValueError('configuration too large')
            print(raw)
            return 0
        strict = args.command == 'trust-init' or args.strict
        if strict:
            if args.trust_policy is None or args.trust_state is None:
                raise ValueError('both trust paths required')
        elif args.trust_policy is not None or args.trust_state is not None:
            raise ValueError('explicit strict mode required')
        if args.config is not None:
            if any(value is not None for value in fields.values()):
                raise ValueError('configuration and explicit flags are mutually exclusive')
            for key, value in load(args.config).items():
                if key in FIELDS:
                    setattr(args, key, value)
        quickstart = (args.command == 'mcp' and args.config is None
                      and not strict and all(value is None for value in fields.values()))
        if args.config is None and not quickstart and any(value is None for value in fields.values()):
            raise ValueError('all session fields required')
        with ExitStack() as stack:
            if quickstart:
                temporary = stack.enter_context(TemporaryDirectory(prefix='ctxvyr-synthetic-'))
                args.root, args.project = _synthetic_quickstart(Path(temporary))
                args.source_epoch = 'synthetic-quickstart-v1'
                args.as_of = '2026-01-02T00:00:00.000000Z'
            instant(args.as_of)
            journal = stack.enter_context(Journal.open_readonly(args.root, args.project))
            session = CognitiveSession(journal, args.source_epoch, args.as_of)
            provider = None
            if strict:
                provider = HostTrust(session, policy_path=args.trust_policy,
                                     state_directory=args.trust_state)
                if args.command == 'trust-init':
                    provider.initialize()
                    return 0
                # Refuse startup before any protocol bytes if trust is unavailable.
                # Every later lookup independently reloads and admits fresh trust.
                provider()
            server = StdioServer(session, wire=WireCaps(16384, 262144, 256),
                retrieval=RetrievalCaps(32, 256, 65536, 2097152, 131072),
                logic=LogicCaps(2048, 65536, 4194304, 20000, 131072),
                stability_options=dict(context_bytes=131072, report_bytes=131072,
                    loop_limits=dict(page_size=32, max_rows=2048, max_row_bytes=65536,
                        max_total_bytes=4194304, max_replay_visits=20000,
                        max_projection_entries=4096, max_attempts=10, max_stagnant=3,
                        max_cycle_period=3, max_receipts=64),
                    max_attempts_per_issue=3, max_proposals=8),
                inspection_bytes=131072, trust_provider=provider)
            server.serve(sys.stdin.buffer, sys.stdout.buffer)
        return 0
    except (ValueError, OSError, sqlite3.Error, RecursionError):
        print('aco: local session refused', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    raise SystemExit(main())

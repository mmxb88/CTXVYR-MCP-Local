"""Minimal handshake-era MCP stdio adapter over one host-owned read SDK session."""
import json
import math
import sqlite3
from copy import deepcopy
from dataclasses import dataclass

from .bounded import LimitExceeded, _positive
from .journal import Conflict, canonical, instant
from .exchange_trust import ExchangeTrust, admit
from .logic import LogicCaps
from .logic_reviews import ReviewPolicy
from .retrieval import RetrievalCaps
from .sdk import CognitiveSession

HANDSHAKE = ('2025-11-25', '2025-06-18')
MODERN = '2026-07-28'
PROTOCOL = 'io.modelcontextprotocol/protocolVersion'
CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities'
CLIENT = 'io.modelcontextprotocol/clientInfo'
SERVER = 'io.modelcontextprotocol/serverInfo'
IDENTITY = {'name': 'ctxvyr', 'version': '0.1.0a6.post4'}
INSTRUCTIONS = (
    'Read-only advisory context. Start with describe, then call lookup with '
    '{"keys":["example"]} for the built-in fictional sample. Use audit or inspect '
    'where available for diagnostics, never as proof of truth or authority.'
)
_COMMON = dict(
    schema={'type': 'string'}, project={'type': 'string'},
    checkpoint={'type': 'string'}, cursor={'type': 'integer', 'minimum': 0},
    as_of={'type': 'string'}, action_authorized={'const': False},
)
_OUTPUT_FIELDS = {
    'describe': {'schema': {'const':'aco-sdk-session-v1'}, 'resume_token': {'type':'string'},
                 'truth_verified': {'const':False}},
    'lookup': {'schema': {'const':'aco-retrieval-v1'}, 'entries': {'type':'array', 'items':{'type':'object'}},
               'statuses': {'type':'array','items':{'type':'object'}}},
    'audit': {'schema': {'enum':['aco-logic-audit-v2','aco-logic-audit-v3']}, 'status': {'type':'string'}},
    'inspect': {'schema': {'const':'aco-sdk-inspection-v1'}, 'status': {'type':'string'},
                'resume_token': {'type':'string'}, 'logic': {'type':'object'}, 'stability': {'type':'object'}},
}
def _output_schema(name):
    props = {**_COMMON, **_OUTPUT_FIELDS[name]}
    return {'type':'object','properties':props, 'required':list(props)}

def _version_error(ident):
    return dict(jsonrpc='2.0', id=ident, error=dict(
        code=-32022, message='Unsupported protocol version', data={'supported':[MODERN,*HANDSHAKE]}))

def _modern_reply(reply):
    # Stamp response identity without echoing untrusted metadata.
    body = reply.get('result', reply.get('error'))
    if body is not None:
        if 'result' in reply:
            body['_meta'] = {SERVER: dict(IDENTITY)}
            body['resultType'] = 'complete'
        else:
            extra = body.setdefault('data', {})
            extra['_meta'] = {SERVER: dict(IDENTITY)}
    return reply



@dataclass(frozen=True)
class WireCaps:
    request_bytes: int
    response_bytes: int
    messages: int

    def __post_init__(self):
        for k in ('request_bytes', 'response_bytes', 'messages'):
            _positive(k, getattr(self, k))
        if self.response_bytes < 256:
            raise ValueError('response budget too small for errors')


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate JSON member')
        result[k] = v
    return result


def _bad_constant(_):
    raise ValueError('nonfinite JSON number')


def _valid_json_values(value):
    """Reject nonfinite numbers and lone surrogates, including ignored fields."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            item.encode('utf-8', errors='strict')
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError('nonfinite JSON number')
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def _error(ident, code, message):
    return dict(jsonrpc='2.0', id=ident, error=dict(code=code, message=message))


def _result(ident, value):
    return dict(jsonrpc='2.0', id=ident, result=value)


def _tool_result(value, failed=False):
    result = dict(content=[dict(type='text', text=canonical(value))], isError=failed)
    if not failed:
        result['structuredContent'] = value
    return result


class StdioServer:
    """Single connection, one project/session; all engine limits host-owned.

    No paths, project, time, rules, writes or credentials accepted from client.
    Local stdio only; no concurrency, remote transport or OAuth.
    """
    def __init__(self, session, *, wire, retrieval, logic, stability_options,
                 inspection_bytes, review_policy=None, trust_provider=None):
        if type(session) is not CognitiveSession or type(wire) is not WireCaps:
            raise ValueError('explicit session and wire caps required')
        if type(retrieval) is not RetrievalCaps or type(logic) is not LogicCaps:
            raise ValueError('explicit engine caps required')
        if review_policy is not None and type(review_policy) is not ReviewPolicy:
            raise ValueError('invalid review policy')
        _positive('inspection_bytes', inspection_bytes)
        self.session, self.wire = session, wire
        self.retrieval, self.logic, self.review_policy = retrieval, logic, review_policy
        self.stability_options = deepcopy(stability_options)
        self.inspection_bytes = inspection_bytes
        if trust_provider is not None and not callable(trust_provider):
            raise ValueError('host trust provider must be callable')
        self._trust_provider = trust_provider
        self._last_review = None
        self.phase = 'new'
        self.tools = [dict(name=name, description=description,
            inputSchema=dict(type='object', properties=props, required=list(props),
                             additionalProperties=False),
            outputSchema=deepcopy(_output_schema(name)),
            annotations=dict(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
            for name, description, props in (
                ('describe', 'Describe the pinned advisory cognitive session.', {}),
                ('lookup', 'Retrieve exact knowledge keys and current evidence.',
                 {'keys': dict(type='array', items=dict(type='string', minLength=1),
                               maxItems=retrieval.keys, description='Exact nonblank journal keys, for example example in the synthetic session.')}),
                ('audit', 'Audit explicit rules and contradictions; not truth.', {}),
                ('inspect', 'Combine stability and logic diagnostics; not authorization.', {}))]

        # Raw diagnostic tools may disclose quarantined knowledge. Do not
        # expose them on a strict connection, even via a direct tool call.
        if trust_provider is not None:
            self.tools = [t for t in self.tools if t['name'] in ('describe','lookup')]

    def _strict_lookup(self, value):
        try:
            trust = self._trust_provider()
        except Exception:
            raise Conflict('host trust unavailable') from None
        if type(trust) is not ExchangeTrust:
            raise Conflict('host trust unavailable')
        review = instant(trust.review_at)
        if self._last_review is not None and review < self._last_review:
            raise Conflict('host review time regressed')
        self._last_review = review
        if any(s['status'] != 'available' for s in value['statuses']):
            raise Conflict('strict lookup incomplete')
        context = dict(value, immediate=[], working=[], retrieved=value['entries'])
        value['trust_review'] = admit(self.session, context, trust)
        if len(canonical(value).encode('ascii')) > self.retrieval.output_bytes:
            raise LimitExceeded('strict lookup exceeds output budget')
        self.session.describe()
        return value

    def handle(self, raw):
        if self.phase == 'closed':
            return None
        if len(raw) > self.wire.request_bytes:
            return _error(None, -32600, 'Request too large')
        try:
            obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                             parse_constant=_bad_constant)
            _valid_json_values(obj)
        except (ValueError, UnicodeError, RecursionError):
            return _error(None, -32700, 'Parse error')
        if (type(obj) is not dict or obj.get('jsonrpc') != '2.0' or
                type(obj.get('method')) is not str or not obj['method'] or
                set(obj) - {'jsonrpc', 'method', 'id', 'params'}):
            return _error(None, -32600, 'Invalid request')
        ident = obj.get('id')
        notification = 'id' not in obj
        if not notification and (type(ident) not in (str, int) or
                (type(ident) is str and len(ident) > 64) or
                (type(ident) is int and abs(ident) > 2**53-1)):
            return _error(None, -32600, 'Invalid request ID')
        params = obj.get('params', {})
        method = obj['method']
        if notification:
            if (method == 'notifications/initialized' and self.phase == 'initializing'
                    and type(params) is dict and not set(params) - {'_meta'}
                    and type(params.get('_meta', {})) is dict):
                self.phase = 'ready'
            return None
        if type(params) is not dict or type(params.get('_meta', {})) is not dict:
            return _error(ident, -32602, 'Invalid params')
        meta = params.get('_meta', {})
        wire_version = meta.get(PROTOCOL)
        if method == 'initialize':
            if self.phase == 'modern':
                return _modern_reply(_version_error(ident))
            if self.phase != 'new':
                return _error(ident, -32600, 'Already initialized')
            info = params.get('clientInfo')
            offer = params.get('protocolVersion')
            if (set(params) - {'protocolVersion','clientInfo','capabilities','_meta'}
                or type(offer) is not str or not offer.strip()
                or type(params.get('capabilities')) is not dict or type(info) is not dict
                or any(type(info.get(k)) is not str or not info[k].strip() for k in ('name','version'))):
                return _error(ident, -32602, 'Invalid initialize params')
            self.phase = 'initializing'
            return _result(ident, dict(protocolVersion=offer if offer in HANDSHAKE else HANDSHAKE[0],
                capabilities={'tools': {}}, serverInfo=dict(IDENTITY), instructions=INSTRUCTIONS))
        if method == 'server/discover' or self.phase == 'modern' or PROTOCOL in meta:
            if self.phase not in ('new','modern') or wire_version != MODERN:
                return _modern_reply(_version_error(ident))
            if ((CAPABILITIES in meta and type(meta[CAPABILITIES]) is not dict)
                or (CLIENT in meta and (type(meta[CLIENT]) is not dict
                     or any(type(meta[CLIENT].get(k)) is not str or not meta[CLIENT][k].strip()
                            for k in ('name','version'))))):
                return _modern_reply(_error(ident,-32602,'Invalid request metadata'))
            if method == 'server/discover':
                if set(params) - {'_meta'}:
                    return _modern_reply(_error(ident,-32602,'Invalid discover params'))
                # A discovery probe does not commit the stream; only a normal modern request does.
                return _modern_reply(_result(ident, dict(supportedVersions=[MODERN],
                    capabilities={'tools': {}}, instructions=INSTRUCTIONS,
                    cacheScope='private', ttlMs=0)))
            # Claim this stream only after receiving a valid modern envelope.
            self.phase = 'modern'
            reply = self._read_request(ident, method, params)
            if method == 'tools/list' and 'result' in reply:
                reply['result'].update(cacheScope='private', ttlMs=0)
            return _modern_reply(reply)
        if method == 'ping':
            if set(params) - {'_meta'}:
                return _error(ident, -32602, 'Invalid ping params')
            return _result(ident, {})
        if self.phase != 'ready':
            return _error(ident, -32002, 'Not initialized')
        return self._read_request(ident, method, params)

    def _read_request(self, ident, method, params):
        if method == 'ping':
            return (_error(ident,-32602,'Invalid ping params') if set(params)-{'_meta'}
                    else _result(ident, {}))
        if method == 'tools/list':
            if set(params) - {'_meta'}:
                return _error(ident, -32602, 'Invalid list params')
            return _result(ident, dict(tools=self.tools))
        if method != 'tools/call':
            return _error(ident, -32601, 'Method not found')
        name, args = params.get('name'), params.get('arguments', {})
        if set(params) - {'name','arguments','_meta'} or type(name) is not str or type(args) is not dict:
            return _error(ident, -32602, 'Invalid tool params')
        if name not in {t['name'] for t in self.tools}:
            return _error(ident, -32602, 'Unknown tool')
        if name == 'lookup':
            keys = args.get('keys')
            if set(args) != {'keys'} or type(keys) is not list or len(keys) > self.retrieval.keys or any(type(k) is not str or not k.strip() for k in keys):
                return _error(ident, -32602, 'Invalid lookup keys')
        elif args:
            return _error(ident, -32602, 'Unexpected arguments')
        try:
            if name == 'describe':
                value = self.session.describe()
            elif name == 'lookup':
                value = json.loads(self.session.lookup(keys=keys,caps=self.retrieval))
                if self._trust_provider is not None:
                    value = self._strict_lookup(value)
            elif name == 'audit':
                value = json.loads(self.session.audit(caps=self.logic,review_policy=self.review_policy))
            else:
                value = json.loads(self.session.inspect(stability_options=deepcopy(self.stability_options),
                    logic_caps=self.logic,review_policy=self.review_policy,output_bytes=self.inspection_bytes))
            return _result(ident, _tool_result(value))
        except LimitExceeded:
            return _result(ident, _tool_result({'error':'budget_exceeded'}, True))
        except (Conflict, ValueError, sqlite3.Error, RecursionError):
            return _result(ident, _tool_result({'error':'cognitive_read_refused'}, True))

    def serve(self, reader, writer):
        """Binary streams (e.g. sys.stdin.buffer/stdout.buffer), one line/message.

        Oversized or unterminated input closes the connection without draining
        unbounded input. No logs on stdout. No hard CPU/time or memory guarantee.
        """
        if self.phase == 'closed':
            raise Conflict('stdio session already closed')
        try:
            for _ in range(self.wire.messages):
                raw = reader.readline(self.wire.request_bytes + 1)
                if not raw:
                    return
                if len(raw) > self.wire.request_bytes or not raw.endswith(b'\n'):
                    return
                reply = self.handle(raw)
                if reply is None:
                    continue
                data = canonical(reply).encode('ascii') + b'\n'
                if len(data) > self.wire.response_bytes:
                    # Stop rather than let a failed handshake or partial result escape.
                    data = canonical(_error(reply.get('id'), -32000, 'Response too large')).encode('ascii') + b'\n'
                    if len(data) <= self.wire.response_bytes:
                        self._write_frame(writer, data)
                    return
                self._write_frame(writer, data)
        finally:
            self.phase = 'closed'

    @staticmethod
    def _write_frame(writer, data):
        if writer.write(data) != len(data):
            raise OSError('short stdio write')
        writer.flush()

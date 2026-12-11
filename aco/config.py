"""Explicit bounded local configuration; never creates a journal."""
import json
from pathlib import Path

from .journal import instant

MAX_CONFIG_BYTES = 16384
FIELDS = {'root', 'project', 'source_epoch', 'as_of'}


def checked(data):
    if type(data) is not dict or set(data) != FIELDS | {'schema'}:
        raise ValueError('invalid configuration fields')
    if data['schema'] != 'aco-local-v1':
        raise ValueError('unsupported configuration schema')
    for key in FIELDS:
        value = data[key]
        if type(value) is not str or not value.strip() or '\x00' in value:
            raise ValueError('invalid configuration field: ' + key)
        value.encode('utf-8')
    if not Path(data['root']).is_absolute():
        raise ValueError('configuration root must be absolute')
    instant(data['as_of'])
    return dict(data)


def unique(pairs):
    data = {}
    for k, v in pairs:
        if k in data:
            raise ValueError('duplicate configuration member')
        data[k] = v
    return data


def load(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError('regular configuration file required')
    with path.open('rb') as f:
        raw = f.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError('configuration too large')
    return checked(json.loads(raw.decode('utf-8'), object_pairs_hook=unique))

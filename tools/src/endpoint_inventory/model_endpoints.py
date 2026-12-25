"""K02 Explicit model configuration inventory. Store origins only; no network I/O."""
import ipaddress
import json
import re
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from security_policies.provider_catalog import BASE_VARS, PROVIDER_HOSTS
from .component_inventory import read_text, unique_object


def origin(value):
    if not isinstance(value, str) or re.search(r'[\s\x00-\x1f\\]', value):
        raise ValueError('invalid endpoint')
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or parts.username is not None or not parts.hostname:
        raise ValueError('invalid origin')
    host = parts.hostname.lower().removesuffix('.')
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
        raise ValueError('unsupported host')
    port = parts.port
    if port == 0 or parts.netloc.endswith(':'):
        raise ValueError('invalid port')
    return host, f"{parts.scheme}-{port or (443 if parts.scheme == 'https' else 80)}"


def collect(specs):
    for spec in specs:
        client, filename = spec.split('=', 1)
        path = Path(filename)
        text = read_text(path)
        config = tomllib.loads(text) if path.suffix.lower() == '.toml' else json.loads(text, object_pairs_hook=unique_object)
        if not isinstance(config, dict):
            raise ValueError('invalid configuration')
        providers = config.get('model_providers', {})
        if not isinstance(providers, dict):
            raise ValueError('invalid providers')
        found = False
        for section in (config, config.get('env', {}), *providers.values()):
            if not isinstance(section, dict):
                raise ValueError('invalid section')
            for key, value in section.items():
                if key in BASE_VARS or key == 'base_url':
                    host, version = origin(value)
                    found = True
                    yield dict(client=client, name=host, version=version, kind='endpoint', source='config')
        if not found:
            raise ValueError('no explicit model endpoint')


def describe(key):
    host, version = key.removeprefix('endpoint:').split('@')
    if not re.fullmatch(r'https?-[0-9]{1,5}', version):
        return host, '导入记录，协议未确认'
    scheme, port = version.split('-')
    address = f'{scheme}://{host}:{port}'
    if host in PROVIDER_HOSTS:
        return address, '已知服务商域名'
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if host == 'localhost' or (ip and ip.is_loopback):
        return address, '本机回环'
    if ip and ip.is_private:
        return address, '非公网地址'
    return address, '归属待核'

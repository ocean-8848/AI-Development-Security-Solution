"""K02 Explicit local Skill directories and MCP definitions, checked by K03 offline."""
import json
import os
import re
import stat
import tomllib
from pathlib import Path

from inspection_runtime.data_types import Report
from inspection_runtime.state_store import canonical, sha
from inspection_runtime.tool_links import MissingTool
from security_policies.package_reference import package_name, package_of
from .other_tools import components
from .snapshot_inventory import label


LIMIT = 1024 * 1024


def read_text(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError('not a regular file')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('not a regular file')
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('component metadata too large')
    return data.decode('utf-8')


def record(client, kind, name, version, report, config=None):
    return dict(client=client, kind=kind, name=name, source='local', version=version, config=config,
                controls=sorted({c for f in report.findings for c in re.findall(r'\b[A-Z]{3}-[0-9]{2}\b', f.control)}),
                scan=report.verdict.name, rules=sorted({f.rule for f in report.findings}))


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError('duplicate JSON keys')
    return obj


def identity(name, config):
    """(name, version) of an MCP server: the package and its version, the same on every computer. Without a package: the name of the server
    and a digest of what it starts or calls. Keys, headers and the environment belong to one computer, so they are not in it."""
    if (package := package_of(config)) and package[1]:
        eco, pkg, version = package
        return label(package_name(eco, pkg), sha(pkg)), version or 'unpinned'
    return label(name, sha(name)), sha(canonical({k: config[k] for k in ('command', 'args', 'url', 'httpUrl', 'type') if k in config}))


def _skills(client, root):
    for folder in sorted(root.iterdir()):
        try:
            manifest = folder / 'SKILL.md'
            if not folder.exists():
                raise ValueError('broken-link')
            if not folder.is_dir() or not (manifest.exists() or manifest.is_symlink()):
                continue
            # A link to a directory is a usual way to share one Skill between clients. What counts is the directory behind it
            # Rules only, for every Skill on every computer. The columns that show it say so
            report = components().by_rules(components().scan_path(folder.resolve(), 'skill', llm='off'))
            yield record(client, 'skill', label(folder.name, sha(folder.name)), report.digest, report), None
        except MissingTool:  # not a problem of this item: nothing can be scanned
            raise
        except (OSError, ValueError, RuntimeError) as e:
            yield None, _problem(client, 'skill', folder.name, e)


def _servers(client, servers):
    for name, config in servers.items():
        try:
            if not isinstance(config, dict) or not any(isinstance(config.get(k), str) and config[k].strip()
                                                       for k in ('url', 'httpUrl', 'command')):
                raise ValueError('invalid-definition')
            if not isinstance(config.get('args', []), list) or any(
                    not isinstance(config.get(k, {}), dict) for k in ('env', 'headers', 'http_headers')):
                raise ValueError('invalid-parameters')
            findings = components().scan_mcp_servers({name: config}, 'mcp')
            setup = sha(canonical(config))
            yield record(client, 'mcp', *identity(name, config), Report(name, 'mcp', setup, findings), config=setup), None
        except (ValueError, TypeError) as e:
            yield None, _problem(client, 'mcp', name, e)


def _problem(client, kind, name, e):
    reason = str(e) if re.fullmatch(r'[a-z-]{1,40}', str(e)) else type(e).__name__  # a message can hold a path
    return dict(client=client, kind=kind, item=label(name, sha(name)), reason=reason)


def collect(skill_dirs, mcp_files):
    """(assets, problems). A directory or file that somebody named and that cannot be read is an error of the call;
    one item in it that cannot be read is a problem of that item."""
    found = []
    for spec in skill_dirs:
        client, directory = spec.split('=', 1)
        root = Path(directory)
        if not directory or root.is_symlink():
            raise ValueError('invalid skill root')
        found += _skills(client, root)
    for spec in mcp_files:
        client, filename = spec.split('=', 1)
        path = Path(filename)
        text = read_text(path)
        if path.suffix.lower() == '.toml':
            servers = tomllib.loads(text).get('mcp_servers')
        else:
            data = json.loads(text, object_pairs_hook=unique_object)
            servers = data.get('mcpServers') if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            raise ValueError('missing server map')
        found += _servers(client, servers)
    return [a for a, _ in found if a], [p for _, p in found if p]

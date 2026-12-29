"""K02 Read-only macOS AI client metadata. Never run a discovered executable."""
import json
import os
import plistlib
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from xml.parsers.expat import ExpatError

from . import snapshot_history
from .client_catalog import LOCAL_MARKERS
from .snapshot_inventory import inventory

APPS = ('Claude', 'ChatGPT', 'Codex', 'Cursor', 'Trae', 'Windsurf', 'OpenCode',
        'Ollama', 'WorkBuddy', 'CodeBuddy', 'ZCode', 'OpenClaw')
COMMANDS = {
    'Claude-Code': ('claude', '@anthropic-ai/claude-code'),
    'Codex': ('codex', '@openai/codex'),
    'Gemini-CLI': ('gemini', '@google/gemini-cli'),
    'OpenCode': ('opencode', 'opencode-ai'),
    'OpenClaw': ('openclaw', 'openclaw'),
    'Cursor': ('cursor', None), 'Ollama': ('ollama', None),
    'CodeBuddy': ('codebuddy', None), 'ZCode': ('zcode', None),
}


def metadata(path, parse):
    try:
        if path.is_symlink() or not path.is_file():
            return {}
        with path.open('rb') as stream:
            data = stream.read(1048577)
        if len(data) <= 1048576:
            value = parse(data)
            if isinstance(value, dict):
                return value
    except (OSError, ValueError, ExpatError, plistlib.InvalidFileException, RecursionError, OverflowError):
        pass
    return {}


def cli_version(binary, package):
    if package:
        try:
            parents = Path(binary).resolve(strict=True).parents
        except (OSError, RuntimeError):
            return None
        for root in parents[:3]:
            meta = metadata(root / 'package.json', json.loads)
            if meta.get('name') == package:
                return meta.get('version')
    return None


def collect(home, roots, search_path):
    found = set()

    def add(product, source, version=None):
        if not isinstance(version, str) or not re.fullmatch(r'[0-9][A-Za-z0-9._-]{0,95}', version):
            version = 'unknown'
        found.add((product, source, version))

    for product in APPS:
        for root in roots:
            app = root / (product + '.app')
            if app.is_dir():
                info = metadata(app / 'Contents/Info.plist', plistlib.loads)
                add(product, 'desktop', info.get('CFBundleShortVersionString'))
    for product, (cmd, package) in COMMANDS.items():
        binary = shutil.which(cmd, path=search_path)
        if binary:
            add(product, 'cli', cli_version(binary, package))
    installed = {item[0] for item in found}
    for name, markers in LOCAL_MARKERS.items():
        product = name.replace(' ', '-')
        if product not in installed and any((home / p).exists() for p in markers):
            add(product, 'trace')
    records = [dict(client=name, name=f'{name}-{source}', kind='client', source=source, version=version)
               for name, source, version in sorted(found)]
    return dict(expected=['Mac-local'], snapshots=[dict(device='Mac-local', coverage='partial', assets=records)])


def current():
    if sys.platform != 'darwin':
        raise ValueError('仅支持 macOS')
    home = Path.home()
    return collect(home, [Path('/Applications'), home / 'Applications'], os.environ.get('PATH', os.defpath))


def run(args):
    try:
        raw = current()
        if args.skill_dir or args.mcp_config:
            from .component_inventory import collect as components
            assets, problems = components(args.skill_dir, args.mcp_config)
            raw['snapshots'][0]['assets'].extend(assets)
            raw['snapshots'][0]['problems'] = problems
        if args.model_config:
            from .model_endpoints import collect as endpoints
            raw['snapshots'][0]['assets'].extend(endpoints(args.model_config))
        if args.policy:
            policy = metadata(args.policy, json.loads)
            if not policy or policy.keys() - {'approved', 'denied'}:
                raise ValueError('invalid policy')
            raw.update(policy)
        if args.check_result:
            from .risk_trends import attach
            attach(raw, args.check_result)
        report = inventory(raw)
        batch = snapshot_history.save(raw, datetime.now(timezone.utc).isoformat())
    except (ValueError, OSError, RecursionError, TypeError):
        print('盘点未保存。请检查模型或组件路径、格式、标识、macOS 环境、策略和 ADSS_HOME 设备范围。', file=sys.stderr)
        return 3
    rows = report['observations']
    print(f"批次 {batch} · {len({r['client'] for r in rows})} 类产品或痕迹 · {len(rows)} 条观察 · 部分覆盖")
    for r in rows:
        print(r['status'], r['key'], r['scan'], ','.join(r['rules']))
    if args.skill_dir:
        print('Skill 只用规则检查，没有让大模型判断')
    for x in report['problems']:
        print('没有检查', x['kind'], x['item'], x['reason'])
    if args.console:
        from inspection_runtime import local_page

        from .investigation_view import render
        return local_page.serve(args.port, {'/fleet': render}, '/fleet')
    return 1  # The local adapter does not cover all assets.

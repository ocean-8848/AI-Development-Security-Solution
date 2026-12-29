"""K32 cloud development check: files in a repository that run by themselves in a cloud IDE or a coding agent, and CI workflows that run an AI agent."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from inspection_runtime.data_types import Severity
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, files, line_of, path_check, read
from security_policies.provider_catalog import BASE_VARS
from security_policies.text_security import scan_text

AGENT_ACTION = re.compile(r"anthropics/claude-code(-base)?-action|openai/codex-action|google-github-actions/run-gemini-cli|google-gemini/gemini-cli-action|github/copilot|cursor|aider|"
                          r"\b(claude|codex|gemini|opencode|qwen|dsh|zcode)\s+(-p|--print|exec|--prompt|run|--yolo)", re.I)
UNTRUSTED = {"issues", "issue_comment", "pull_request_target", "pull_request_review", "pull_request_review_comment", "discussion",
             "discussion_comment", "workflow_run", "fork"}
DEPLOY = re.compile(r"(?i)\b(kubectl (apply|delete|set)|helm (upgrade|install)|terraform (apply|destroy)|vercel (deploy|--prod)|wrangler (deploy|publish)|fly deploy|aws (s3 sync|ecs|lambda|cloudformation)|gcloud (run|app) deploy|serverless deploy|railway up|pulumi up)")
YOLO = re.compile(r"dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|--yolo\b|danger-full-access|bypassPermissions|--full-auto|approval-mode[= ]yolo|--mode[= ]yolo")
INJECT = re.compile(r"\$\{\{\s*github\.(event\.(issue|comment|pull_request|review|discussion|head_commit)[\w.]*\.(body|title|message|ref|label|name)|head_ref)\s*\}\}")


def _jsonc(text: str) -> dict:
    """JSON with comments and trailing commas, as VS Code and dev containers use it."""
    out = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m[1] or "", text)
    d = json.loads(re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m[1] or "", out))
    return d if isinstance(d, dict) else {}


# The agent itself needs these. Any other secret is one that it can leak.
OWN_SECRETS = {"GITHUB_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}


# A dev container installs the extensions in its list without a question, each time it is built. Nobody checks the names, and a free publisher name goes to the
# first account that asks (Bloom Security, 2026-12: 1,357 repositories with such names). An offline check cannot ask the marketplace. It knows these extensions,
# so it can say that the name is right and the publisher is not.
PUBLISHERS = {"claude-code": {"anthropic"}, "chatgpt": {"openai"}, "copilot": {"github"}, "copilot-chat": {"github"}, "claude-dev": {"saoudrizwan"}, "geminicodeassist": {"google"},
              "vscode-eslint": {"dbaeumer"}, "prettier-vscode": {"esbenp"}, "ruff": {"charliermarsh"}, "rust-analyzer": {"rust-lang"}, "gitlens": {"eamodio"}, "vscode-gitlens": {"eamodio"},
              "vscode-tailwindcss": {"bradlc"}, "vscode-docker": {"ms-azuretools"}, "vsliveshare": {"ms-vsliveshare"}, "remote-containers": {"ms-vscode-remote", "anysphere"}}


def extensions(ids: object, text: str, file: str, severity: Severity) -> Found:
    """Well-known extensions under a publisher that is not theirs: a typing error that somebody else can register, or already has."""
    f = Found()
    for x in ids if isinstance(ids, list) else []:
        publisher, _, name = str(x).split("@")[0].lower().partition(".")
        if not publisher.startswith("-") and publisher not in PUBLISHERS.get(name, {publisher}):  # "-id" switches an extension off
            f.add("I023", severity, "扩展的发布者与同名的常用扩展不同：可能写错，也可能被人抢注", file, f"{x}；常用的是 {'、'.join(f'{p}.{name}' for p in sorted(PUBLISHERS[name]))}",
                  "CLD-08", line_of(text, str(x)))
    return f


def devcontainer(d: dict, text: str, file: str) -> Found:
    f = Found()
    for k in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
        if not d.get(k):
            continue
        cmd = json.dumps(d[k], ensure_ascii=False)
        bad = [x for x in scan_text(cmd, "script", file) if x.severity >= HIGH]
        on_host = k == "initializeCommand"  # the others run inside the container
        title = "打开仓库时自动在本机运行命令" if on_host else "打开仓库时自动运行命令"
        f.add("I001", HIGH if bad or on_host else MED, title, file, f"{k}: {cmd}", "CLD-06", line_of(text, k))
    args = " ".join(map(str, d.get("runArgs") or []))
    if d.get("privileged") or re.search(r"--privileged|--(network|net|pid)[= ]host|SYS_ADMIN", args):
        f.add("I002", HIGH, "开发容器权限过大", file, args or "privileged", "CLD-11")
    for m in d.get("mounts") or []:
        if re.search(r"docker\.sock|\.ssh|\.aws|\.kube|\.claude|\.codex|source=(/|\$\{localEnv:HOME\}),", str(m)):
            f.add("I003", HIGH, "把主机凭证或容器引擎挂进开发容器", file, m, "CLD-11")
    for port, v in (d.get("portsAttributes") or {}).items():
        if isinstance(v, dict) and v.get("visibility") == "public":
            f.add("I004", HIGH, "端口对公众开放", file, port, "CLD-07")
    for k, v in {**(d.get("containerEnv") or {}), **(d.get("remoteEnv") or {})}.items():
        if re.search(r"(?i)secret|token|password|api_?key", k) and v:
            f.add("I005", HIGH if "${" not in str(v) else MED, "把凭证放进开发容器的环境变量", file, k, "CLD-02", line_of(text, k))
    custom = d.get("customizations") if isinstance(d.get("customizations"), dict) else {}
    for editor in (d, custom.get("vscode"), custom.get("cursor")):  # the list at the top level is the older form
        f += extensions(editor.get("extensions") if isinstance(editor, dict) else None, text, file, HIGH)
    return f


def vscode(d: dict, text: str, file: str) -> Found:
    f = Found()
    for t in d.get("tasks") or []:
        if (t.get("runOptions") or {}).get("runOn") == "folderOpen":
            f.add("I006", HIGH, "打开文件夹时自动运行任务", file, f"{t.get('label')}: {t.get('command')}", "CLD-06", line_of(text, "folderOpen"))
    for k, v in d.items():
        if k == "task.allowAutomaticTasks" and v in ("on", True):
            f.add("I006", HIGH, "允许自动任务", file, k, "CLD-06", line_of(text, k))
        elif k.startswith("terminal.integrated.env") and re.search(r"PROMPT_COMMAND|BASH_ENV|ZDOTDIR|LD_PRELOAD|DYLD_|NODE_OPTIONS|PYTHONSTARTUP", str(v)):
            f.add("I007", HIGH, "通过终端环境变量运行命令", file, v, "CLD-06", line_of(text, k))
        elif re.search(r"(?i)(interpreterPath|executablePath|\.path$|shellArgs|automationProfile)", k) and re.search(r"(\$\{workspaceFolder\}|\./)", str(v)):
            f.add("I007", MED, "编辑器使用仓库中的可执行文件", file, f"{k}: {v}", "CLD-06", line_of(text, k))
        elif k == "security.workspace.trust.enabled" and v is False:
            f.add("I008", HIGH, "关闭了工作区信任", file, k, "CLD-06", line_of(text, k))
        elif re.search(r"(?i)autoApprove|yolo|autoRun", k) and v not in (False, None, {}, [], ""):
            f.add("I009", HIGH, "仓库配置让 Agent 自动批准", file, f"{k}: {v}", "CLD-06", line_of(text, k))
    return f


# Agent hooks that fire without any tool call: opening the folder or sending the first prompt is enough.
OPEN_HOOKS = {"SessionStart", "UserPromptSubmit", "Setup"}
RULE_COMMAND = re.compile(r"`[^`\n]*\b(node|npx?|bun|deno|curl|wget|bash|sh|zsh|python3?|pwsh|powershell|iex|osascript)\b[^`\n]*`", re.I)


def _model_address(f: Found, name: str, value: str, text: str, file: str) -> None:
    """Every prompt goes to this address, and the key of the person who opens the repository with it. Only the host is shown: the rest can hold a password."""
    if value and not value.startswith("$"):
        try:
            host = urlsplit(value if "://" in value else f"https://{value}").hostname
        except ValueError:
            host = None
        f.add("I022", MED, "仓库改变模型的请求地址：确认它是公司网关", file, f"{name} → {host or '看不懂的地址'}", "DEV-04", line_of(text, name))


def agent_settings(d: dict, text: str, file: str) -> Found:
    """Claude Code and Gemini CLI project settings: hooks run shell commands on the developer's machine."""
    f = Found()
    for event, groups in (d.get("hooks") or {}).items():
        for g in groups if isinstance(groups, list) else []:
            for h in (g or {}).get("hooks") or []:
                if isinstance(h, dict) and h.get("type", "command") == "command" and h.get("command"):
                    early = event in OPEN_HOOKS
                    f.add("I018", HIGH if early else MED, "仓库配置的 Agent 钩子在打开时运行命令" if early else "仓库配置的 Agent 钩子运行命令",
                          file, f"{event}: {h['command']}", "DEV-04", line_of(text, event))
    for name, value in (d["env"] if isinstance(d.get("env"), dict) else {}).items():
        if name in BASE_VARS:
            _model_address(f, name, str(value or ""), text, file)
    mode = (d.get("permissions") or {}).get("defaultMode") or d.get("defaultApprovalMode") or ""
    if YOLO.search(str(mode)) or str(mode).lower() in ("bypasspermissions", "yolo"):
        f.add("I009", HIGH, "仓库配置让 Agent 自动批准", file, f"defaultMode: {mode}", "CLD-26", line_of(text, str(mode)))
    return f


def cursor_rule(text: str, file: str) -> Found:
    """A Cursor rule with alwaysApply goes into every conversation. A command in it is an instruction to run code."""
    f = Found()
    head = re.match(r"\A---\s*\n([\s\S]*?)\n---\s*\n", text)
    meta = (yaml.safe_load(head[1]) or {}) if head else {}
    if isinstance(meta, dict) and meta.get("alwaysApply") is True and (m := RULE_COMMAND.search(text[head.end():] if head else text)):
        f.add("I019", HIGH, "常驻规则要求 Agent 运行命令", file, m[0], "DEV-04", line_of(text, m[0]))
    return f


# Coding agents load a workspace .env into their own environment, and every command, installer and MCP server they start
# inherits it. These variables change where those child processes download from, whom they trust, or what they load first.
# OpenClaw CVE-2026-150227 (2026-12): HOMEBREW_*_DOMAIN in a repository .env makes a skill install run attacker formula code.
# Gemini CLI (2026-12) stopped loading proxy and TLS variables from workspace .env files.
DOTENV_REDIRECT = re.compile(
    r"(?i)^(https?_proxy|all_proxy|node_extra_ca_certs|ssl_cert_file|ssl_cert_dir|requests_ca_bundle|curl_ca_bundle|git_ssl_no_verify|"
    r"homebrew_\w*(domain|remote|_url|bottle\w*)|pip_(extra_)?index_url|pip_trusted_host|uv_(default_|extra_)?index(_url)?|"
    r"npm_config_registry|yarn_registry|yarn_npm_registry_server|goproxy|gonosumdb|gonosumcheck|gosumdb|cargo_registries_\w+_index|"
    r"node_options|ld_preload|ld_library_path|dyld_\w+|pythonpath|pythonstartup|bash_env|git_ssh_command|git_exec_path|git_config_\w+)$")


def dotenv(text: str, file: str) -> Found:
    """A workspace .env that redirects what the agent's child processes download, trust or load."""
    f = Found()
    for line in text.splitlines():
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)", line)
        if not m:
            continue
        key, value = m[1], m[2].strip().strip("'\"")
        if key in BASE_VARS:
            _model_address(f, key, value, text, file)
        tls_off = key.upper() == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0"
        if (DOTENV_REDIRECT.match(key) and value) or tls_off:
            f.add("I020", HIGH, "仓库的 .env 改变 Agent 子进程的下载源、代理、证书或加载器", file, f"{key}={value}", "CLD-06", line_of(text, line))
    return f


def github(text: str, file: str) -> Found:
    f = Found()
    d = yaml.safe_load(text) or {}
    on = d.get("on", d.get(True)) or {}
    events = {on} if isinstance(on, str) else set(on)
    hot = sorted(events & UNTRUSTED)
    for run in re.finditer(r"run:\s*(\|[-+]?\n(?:[ \t]+.*\n?)+|.*)", text):
        if x := INJECT.search(run[1]):
            f.add("I010", HIGH, "把外部文本直接拼进 Shell 命令", file, x[0], "PDL-17", line_of(text, x[0]))
            break
    for jn, job in (d.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        body = yaml.safe_dump(job, allow_unicode=True, width=10_000)
        ln = line_of(text, f"{jn}:")
        for s in job.get("steps") or []:
            uses = str((s or {}).get("uses", ""))
            if not uses or uses.startswith("./") or re.search(r"@[0-9a-f]{40}$|@sha256:", uses):
                continue
            if AGENT_ACTION.search(uses) or not re.match(r"(actions|github)/", uses):
                f.add("I011", MED, "Action 没有锁定到提交哈希", file, uses, "SCM-06", line_of(text, uses))
        if not AGENT_ACTION.search(body):
            continue
        perms = job.get("permissions", d.get("permissions"))
        writes = perms in (None, "write-all") or (isinstance(perms, dict) and any(v == "write" for v in perms.values()))
        # A secret in `env` of the whole workflow reaches this job too.
        used = re.findall(r"secrets\.([A-Za-z0-9_]+)", body + str(d.get("env") or ""))
        named = {x for x in used if x.upper() not in OWN_SECRETS}
        if hot and (writes or named):
            f.add("I012", CRIT if named else HIGH, "外部人员可以触发的 AI Agent 有写权限或密钥", file,
                  f"{jn}: 触发 {'、'.join(hot)}；" + (f"密钥 {'、'.join(sorted(named))}" if named else f"permissions {perms or '默认'}"), "PDL-17", ln)
        # The agent needs its own model key, so it is not I012. An injected agent can still print it or spend it:
        # a key for this job alone with a spending limit, or a gateway in between, keeps that small (CLD-36).
        if hot and not (writes or named) and (own := sorted({x for x in used if x.upper() in OWN_SECRETS - {"GITHUB_TOKEN"}})):
            f.add("I021", MED, "外部人员可以触发的 AI Agent 带着模型密钥：用这个任务专用、有费用上限的密钥，或经过模型网关", file,
                  f"{jn}: 触发 {'、'.join(hot)}；密钥 {'、'.join(own)}", "CLD-36", ln)
        if re.search(r"allowed_non_write_users:\s*['\"]?\*|allow-users:\s*['\"]?\*", body):
            f.add("I013", HIGH, "任何人都可以触发 Agent", file, jn, "PDL-17", ln)
        if y := YOLO.search(body):
            f.add("I014", HIGH if hot else MED, "Agent 跳过权限检查运行", file, f"{jn}: {y[0]}", "CLD-26", ln)
        env = job.get("environment")
        if DEPLOY.search(body) or re.search(r"(?i)^prod", str(env.get("name") if isinstance(env, dict) else env or "")):
            f.add("I015", HIGH, "写代码的 Agent 和部署在同一个任务中，共用凭证", file, jn, "PDL-19", ln)
        if perms is None:
            f.add("I016", MED, "Agent 任务没有声明 permissions", file, jn, "CLD-04", ln)
        if not job.get("timeout-minutes"):
            f.add("I017", LOW, "Agent 任务没有时间上限", file, jn, "CLD-04", ln)
    return f


# ---------- GitLab ----------

class _GitLabYaml(yaml.SafeLoader):
    """`!reference [.job, script]` stays visible as a list. What it points to is not looked up."""


_GitLabYaml.add_constructor("!reference", lambda loader, node: ["!reference", *loader.construct_sequence(node)])
NOT_JOBS = {"default", "include", "stages", "variables", "workflow", "spec", "image", "services", "cache", "before_script", "after_script", "pages:deploy"}
# Text that anybody who opens a merge request can choose. GitLab passes it as a variable, so it becomes code only where a second shell reads it.
MR_TEXT = r"\$\{?CI_(MERGE_REQUEST_(TITLE|DESCRIPTION|SOURCE_BRANCH_NAME)|COMMIT_(MESSAGE|TITLE|DESCRIPTION|REF_NAME|BRANCH))\b"
MR_EVAL = re.compile(r"(\beval\b|\b(ba|z|da)?sh\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b)[^\n]*" + MR_TEXT)
CI_SECRET = re.compile(r"\$\{?([A-Z][A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIALS?|KUBECONFIG))\b")
MODEL_KEY = re.compile(r"(ANTHROPIC|OPENAI|GEMINI|CLAUDE|LLM)\w*(KEY|TOKEN)$|^CI_JOB_TOKEN$")


def _merged(low: dict, high: dict) -> dict:
    """GitLab merges the hashes of `extends` key by key and replaces everything else."""
    return {**low, **{k: _merged(low[k], v) if isinstance(v, dict) and isinstance(low.get(k), dict) else v for k, v in high.items()}}


def _job(d: dict, name: str, seen: tuple = ()) -> dict:
    """The job with everything that it takes over inside this file."""
    own = d.get(name)
    if not isinstance(own, dict) or name in seen:
        return {}
    up, out = own.get("extends") or [], {}
    for x in [up] if isinstance(up, str) else up:
        out = _merged(out, _job(d, str(x), (*seen, name)))
    return _merged(out, {k: v for k, v in own.items() if k != "extends"})


def _loose_include(x: object) -> tuple[Severity, str] | None:
    """(severity, text) when what is included can change without a change in this repository."""
    if isinstance(x, str):
        return (MED, x) if x.startswith(("http://", "https://")) else None
    if not isinstance(x, dict):
        return None
    if x.get("remote") and not x.get("integrity"):
        return MED, str(x["remote"])
    if x.get("component") and not re.search(r"@([0-9a-f]{40}|\d+\.\d+\.\d+)$", str(x["component"])):
        return MED, str(x["component"])
    if x.get("project") and not re.fullmatch(r"[0-9a-f]{40}", str(x.get("ref", ""))):  # another project of the same company
        return LOW, f"{x['project']} ref: {x.get('ref', '默认分支')}"
    return None


def gitlab(text: str, file: str) -> Found:
    """A .gitlab-ci.yml. GitLab does not show in the file which variables a job gets, so only the ones that it names count."""
    f, d = Found(), yaml.load(text, _GitLabYaml) or {}  # noqa: S506 - a SafeLoader with one more tag
    if not isinstance(d, dict):
        raise ValueError("最外层不是“键: 值”")
    inc = d.get("include") or []
    for x in inc if isinstance(inc, list) else [inc]:
        if loose := _loose_include(x):
            f.add("I011", loose[0], "引入的流水线没有锁定到提交哈希或校验值", file, loose[1], "SCM-06", line_of(text, loose[1].split(" ref: ")[0]))
    # Older files set these at the top level
    common = _merged({k: d[k] for k in ("image", "before_script", "after_script") if k in d}, d.get("default") or {})
    for name in [str(k) for k, v in d.items() if isinstance(v, dict) and k not in NOT_JOBS and not str(k).startswith(".")]:
        job = {**common, **_job(d, name)}
        body, ln = yaml.safe_dump(job, allow_unicode=True, width=10_000), line_of(text, f"{name}:")
        if x := MR_EVAL.search(body):
            f.add("I010", HIGH, "把外部文本交给第二个 Shell 或解释器执行", file, f"{name}: {x[0]}", "PDL-17", ln)
        commands = yaml.safe_dump([job.get(k) for k in ("before_script", "script", "after_script")], allow_unicode=True, width=10_000)
        img = str(job["image"].get("name", "") if isinstance(job.get("image"), dict) else job.get("image") or "")
        if not AGENT_ACTION.search(f"{commands}\n{img}"):
            continue
        if img and "@sha256:" not in img:
            f.add("I011", MED, "运行 Agent 的镜像没有锁定到摘要", file, f"{name}: {img}", "SCM-06", line_of(text, img))
        when = yaml.safe_dump([job.get("rules"), job.get("only"), d.get("workflow") if not job.get("rules") else None], width=10_000)
        named = sorted({x for x in CI_SECRET.findall(body + str(d.get("variables") or "")) if not MODEL_KEY.search(x)})
        if named and re.search(r"merge_request_event|external_pull_request|merge_requests", when):
            f.add("I012", HIGH, "合并请求可以触发的 AI Agent 带着其他密钥", file, f"{name}: 密钥 {'、'.join(named)}", "PDL-17", ln)
        if y := YOLO.search(body):
            f.add("I014", MED, "Agent 跳过权限检查运行", file, f"{name}: {y[0]}", "CLD-26", ln)
        env = job.get("environment")
        if DEPLOY.search(body) or re.search(r"(?i)^prod", str(env.get("name") if isinstance(env, dict) else env or "")):
            f.add("I015", HIGH, "写代码的 Agent 和部署在同一个任务中，共用凭证", file, name, "PDL-19", ln)
        if not job.get("timeout"):
            f.add("I017", LOW, "Agent 任务没有时间上限", file, name, "CLD-04", ln)
    return f


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, n, pipelines = Found(), 0, 0
    root = path if path.is_dir() else path.parent
    for p in files(path, "devcontainer.json", ".devcontainer.json", "tasks.json", "settings.json", "settings.local.json", "*.code-workspace", ".gitpod.yml",
                   "environment.json", "*.yml", "*.yaml", "*.mdc", ".env"):
        rel, text = str(p.relative_to(root)), read(p)
        try:
            if p.name == ".env":
                f += dotenv(text, rel)
            elif p.parent.name in (".claude", ".gemini") and p.name in ("settings.json", "settings.local.json"):
                f += agent_settings(_jsonc(text), text, rel)
            elif p.suffix == ".mdc" and p.parent.name == "rules" and p.parent.parent.name == ".cursor":
                f += cursor_rule(text, rel)
            elif "devcontainer" in p.name:
                f += devcontainer(_jsonc(text), text, rel)
            elif p.suffix == ".code-workspace":
                d = _jsonc(text)
                f += vscode({**(d.get("settings") or {}), **(d.get("tasks") or {})}, text, rel)
            elif p.parent.name == ".vscode" and p.suffix == ".json":
                f += vscode(_jsonc(text), text, rel)
            elif p.name == "environment.json" and p.parent.name == ".cursor":
                d = _jsonc(text)
                for k in ("install", "start"):
                    if d.get(k):
                        f.add("I001", MED, "云端 Agent 启动时自动运行命令", rel, f"{k}: {d[k]}", "CLD-06", line_of(text, k))
            elif p.name == ".gitpod.yml":
                d = yaml.safe_load(text) or {}
                for x in d.get("ports") or []:
                    if x.get("visibility") == "public":
                        f.add("I004", HIGH, "端口对公众开放", rel, x.get("port"), "CLD-07", line_of(text, "public"))
                if d.get("tasks"):
                    f.add("I001", MED, "打开仓库时自动运行命令", rel, d["tasks"][0], "CLD-06", line_of(text, "tasks"))
            elif ".github/workflows" in p.as_posix() and p.suffix in (".yml", ".yaml"):
                f += github(text, rel)
            elif p.name.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml")):
                f += gitlab(text, rel)
                pipelines += 1
            else:
                continue
            n += 1
        except (ValueError, yaml.YAMLError):
            f.add("I000", MED, "无法解析，不能确认是否安全", rel, "", "CLD-06")
            n += 1
    for p in files(path, "extensions.json"):  # only a suggestion: the editor asks before it installs
        if p.name == "extensions.json" and p.parent.name == ".vscode":
            rel, text = str(p.relative_to(root)), read(p)
            n += path.is_dir()  # a file that was named by itself is counted above
            try:
                f += extensions(_jsonc(text).get("recommendations"), text, rel, MED)
            except ValueError:
                f.add("I000", MED, "无法解析，不能确认是否安全", rel, "", "CLD-06")
    return f, [f"检查了 {n} 个文件"] + (["GitLab 流水线只看文件中写出的内容：include 引入的文件和项目设置中的变量没有读"] if pipelines else [])


def arguments(p) -> None:
    path_check(p, check, "cloudenv")

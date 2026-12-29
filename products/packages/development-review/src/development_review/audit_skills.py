"""K20 the audit Skills of a company in the merge request audit: what they get, what they answer, and how they are asked.

A Skill is a folder with a SKILL.md. Without more, the models of the audit read it as an additional task. When the folder also has an executable file `audit`, that program is
started instead. Both can only add findings: each one needs a quote from the changed lines, a person decides about it, and the fixed rules and the task of the audit itself stay as they are.

Input of the program, JSON on stdin:   {"contract_version": 1, "change": {"project", "base", "head", "files": [{"file", "diff"}]}, "standard": {"version", "sha256", "text"}, "requirement": [{"source", "text"}]}
Output, JSON on stdout:                {"contract_version": 1, "findings": [{"rule", "severity", "title", "file", "quote", "trigger"}]}
The findings leave in the common envelope like all others (inspection_runtime/result_outlet.py)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from inspection_runtime.config_files import mapping_of
from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import HIGH
from inspection_runtime.state_store import sha
from security_policies.redaction import redact_sensitive
from security_policies.text_security import scan_text

CONTRACT, LIMIT, SECONDS = 1, 5_000_000, 600


class SkillFailed(RuntimeError):
    pass


class SkillFinding(BaseModel):
    rule: str = Field(pattern=r"^[A-Za-z][\w.-]{0,40}$")
    severity: Literal["low", "medium", "high", "critical"]
    title: str = Field(min_length=1)
    file: str
    quote: str = Field(min_length=4)
    trigger: str


class SkillAnswer(BaseModel):
    contract_version: Literal[1]
    findings: list[SkillFinding]


@dataclass(frozen=True)
class AuditSkill:
    name: str
    text: str
    sha256: str
    program: Path | None


def load(folder: Path) -> AuditSkill:
    """The operator names the folder. It never comes from the repository that is audited."""
    file = folder / "SKILL.md"
    if not file.is_file():
        raise ValueError(f"审计 Skill 的目录中没有 SKILL.md：{folder}")
    raw = file.read_text("utf-8")
    m = re.match(r"\A---\s*\n([\s\S]*?)\n---\s*\n", raw)
    if not m or not str((about := mapping_of(m[1], file)).get("name") or "").strip():
        raise ValueError(f"{file}：开头要有 name")
    if bad := [x for x in scan_text(raw, "rule", file.name) if x.severity >= HIGH]:
        raise ValueError(f"{file}：没有通过指令文件扫描：{bad[0].rule} {bad[0].title}")
    program = folder / "audit"
    if program.exists() and not os.access(program, os.X_OK):
        raise ValueError(f"{program} 不能执行。加上执行权限，或者删除它，改由模型按 SKILL.md 审计")
    program = program if program.exists() else None
    return AuditSkill(printable(str(about["name"]), 64), raw[m.end():], sha(raw.encode() + (program.read_bytes() if program else b"")), program)


def request(change: dict, std: dict, text: str, requirement: list[dict]) -> str:
    """The same content that a model may see: secrets are taken out."""
    hide = lambda t: redact_sensitive(t)[0]
    return json.dumps({"contract_version": CONTRACT, "change": {**change, "files": [{"file": n, "diff": hide(d)} for n, d in change["files"]]},
                       "standard": {"version": std["source"]["version"], "sha256": std["source"]["sha256"], "text": text},
                       "requirement": [{"source": r["source"], "text": hide(r["text"])} for r in requirement]}, ensure_ascii=False)


def run(skill: AuditSkill, data: str) -> list[SkillFinding]:
    """Start the program in an empty folder, without the variables that hold the tokens of the audit."""
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TMPDIR", "SSL_CERT_FILE")}
    with tempfile.TemporaryDirectory(prefix="audit-skill-") as d:
        try:
            r = subprocess.run([str(skill.program.resolve())], input=data, cwd=d, env={**env, "HOME": d}, capture_output=True, text=True, errors="replace", timeout=SECONDS)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SkillFailed(f"没有运行完：{type(e).__name__}") from e
    if r.returncode:
        raise SkillFailed(f"退出码 {r.returncode}")
    if len(r.stdout) > LIMIT:
        raise SkillFailed("输出过大")
    try:
        return SkillAnswer.model_validate_json(r.stdout).findings
    except ValidationError as e:
        raise SkillFailed(f"输出不符合约定：{printable(str(e.errors()[0]['loc']), 80)} {printable(e.errors()[0]['msg'], 120)}") from e

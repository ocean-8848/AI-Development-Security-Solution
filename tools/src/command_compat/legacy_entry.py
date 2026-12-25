"""Command `adss`: passes a call on to the tool that has the command now, with the same arguments, output and exit code. It decides nothing itself."""
import importlib
import sys

MOVED = {
    "scan": "component-trust scan",
    "model-scan": "component-trust scan-model",
    "install": "component-trust install",
    "status": "component-trust installed",
    "registry": "component-trust registry",
    "gate": "tool-gateway policy",
    "mcphub": "tool-gateway shared-mcp",
    "guard": "content-protection guard",
    "intent": "content-protection intent",
    "rag": "content-protection retrieval",
    "dlp": "content-protection sensitive-data",
    "hook": "coding-agent-hooks",
    "eval": "agent-assessment scanner-accuracy",
    "agent-admit": "agent-assessment admission",
    "redteam": "agent-assessment safety-regression",
    "asset": "ai-asset-registry",
    "people": "reviewer-directory",
    "shadow": "endpoint-inventory",
    "modelgw": "model-gateway",
    "insight": "incident-response violation-cases",
    "siem": "incident-response detection",
    "triage": "incident-response triage",
    "respond": "incident-response containment",
    "secrets": "credential-management",
    "id": "nonhuman-identity agent",
    "offboard": "nonhuman-identity offboarding",
    "sandbox": "execution-isolation sandbox",
    "egress": "execution-isolation egress",
    "verify": "action-verification",
    "baseline": "configuration-checks baseline",
    "aiclient": "configuration-checks client-access",
    "runtime": "configuration-checks runtime",
    "cloud-check": "configuration-checks cloud-development",
    "deploy-check": "configuration-checks deployment",
    "behaviour": "configuration-checks behaviour-drift",
    "workflow-check": "configuration-checks workflow",
    "gateway-check": "configuration-checks model-gateway",
    "code-standard": "development-review coding-standard",
    "pr-gate": "development-review changes",
    "design-review": "development-review design",
    "proto-check": "development-review prototype",
    "audit": "development-review code",
    "mr-audit": "development-review merge-request",
    "decision": "decision-review",
    "label": "content-provenance",
    "phish": "phishing-response",
    "console": "security-dashboard",
}


def _list() -> str:
    width = max(map(len, MOVED))
    return "\n".join(["用法：adss <旧命令> …", "", "adss 只转发到新命令。左边是旧命令，右边是新命令：", *(f"  {old:<{width}}  {new}" for old, new in MOVED.items())])


def main() -> None:
    old = sys.argv[1] if len(sys.argv) > 1 else ""
    if old in ("-h", "--help"):
        print(_list())
        sys.exit(0)
    if old not in MOVED:
        print(f"{_list()}\n\nadss: error: 没有这个旧命令：{old or '（没有写）'}", file=sys.stderr)
        sys.exit(2)
    program, *task = MOVED[old].split(" ")
    sys.argv = [program, *task, *sys.argv[2:]]
    importlib.import_module(f"{program.replace('-', '_')}.cli").main()

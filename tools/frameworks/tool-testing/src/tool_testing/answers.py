"""What several tests hand to a tool or read back from it."""
from inspection_runtime.state_store import Audit

REASONS = {k: "测试：依据写在需求文档第 1 节" for k in ("exposure", "affects_people_or_money", "in_business_process")}  # a no needs one (K01)
KNOWN = {"external": False, "reversible": True, "change": "none", "store": "none"}  # a tool with nothing undeclared: only its base risk counts (K07)


def approvals():
    return [(e["kind"], e["subject"], e["approver"]) for e in Audit().read() if e["event"] == "human_approval"]

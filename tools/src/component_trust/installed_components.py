"""K04 command `installed`: are the Skills on this computer still the ones that were scanned and recorded."""
from __future__ import annotations

from pathlib import Path

from inspection_runtime.data_types import printable
from inspection_runtime.state_store import emit
from . import quarantined_install


def arguments(p) -> None:
    def compare(a) -> int:
        found = quarantined_install.status(Path.cwd())
        for s in found:
            print({"ok": "✅ 已登记", "changed": "⛔ 已变更", "unregistered": "🟡 未登记"}[s["state"]], printable(str(s["path"])))
        names = {state: [s["path"].name for s in found if s["state"] == state] for state in ("changed", "unregistered")}
        emit("component_status", "install", **names)
        return 2 if names["changed"] else 0
    p.set_defaults(fn=compare)

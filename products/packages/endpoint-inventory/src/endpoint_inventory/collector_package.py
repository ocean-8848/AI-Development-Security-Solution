"""K02 Put the collector into one file that MDM can deliver: a Python zip application with this collector and the few shared modules that it uses."""
from __future__ import annotations

import zipfile
from pathlib import Path

import inspection_runtime
import security_policies
from inspection_runtime.state_store import sha
from . import endpoint_collector

PARTS = {inspection_runtime: ("tree_fingerprint",), security_policies: ("client_settings", "package_reference", "provider_catalog", "redaction")}
MAIN = "import sys\nfrom endpoint_inventory.endpoint_collector import main\nsys.exit(main())\n"


def files() -> dict[str, str]:
    out = {"__main__.py": MAIN, "endpoint_inventory/__init__.py": "", "endpoint_inventory/endpoint_collector.py": Path(endpoint_collector.__file__).read_text("utf-8")}
    for package, modules in PARTS.items():
        base = Path(package.__file__).parent
        out[f"{package.__name__}/__init__.py"] = ""
        out |= {f"{package.__name__}/{m}.py": (base / f"{m}.py").read_text("utf-8") for m in modules}
    return out


def build(target: Path) -> str:
    """Write the file and return its SHA-256. The same version gives the same bytes, so MDM can compare them."""
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in sorted(files().items()):
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), text)
    return sha(target.read_bytes())

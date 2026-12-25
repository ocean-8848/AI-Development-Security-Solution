"""P00 and the code name the same commands. This reads the parser that `adss` really starts; handbook/tools/check.mjs only reads the source text."""
import argparse
import re
from pathlib import Path

import pytest

from adss import cli

P00 = Path(__file__).resolve().parents[2] / "handbook/products/P00-overview.md"


class Stop(Exception):
    pass


def test_p00_names_every_command_and_no_other(monkeypatch):
    seen = []

    def grab(self, *_, **__):
        seen.append(self)
        raise Stop

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", grab)
    with pytest.raises(Stop):
        cli.main()
    real = {c for a in seen[0]._actions if isinstance(a, argparse._SubParsersAction) for c in a.choices}

    text = P00.read_text(encoding="utf-8")
    cells = re.findall(r"^\| K\d\d \| .*\| ([^|]+) \|$", text, re.M)
    shared = re.search(r"^### [\d.]+ 公共入口\n(.*?)(?=^##)", text, re.M | re.S)[1]
    cells += re.findall(r"^\| (`[a-z-]+`) \| [^|]+ \|$", shared, re.M)
    assert real == {c for cell in cells for c in re.findall(r"`([a-z-]+)`", cell)}

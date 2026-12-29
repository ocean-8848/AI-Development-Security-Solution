"""K34 decoys: the example of a configuration. Whoever knows this repository knows these values, so a decoy with one of them is refused."""
from pathlib import Path

import yaml


def text() -> str:
    return (Path(__file__).parent / "resources/example.yaml").read_text("utf-8")


def _values(x, name: str = "") -> dict[str, object]:
    """{"paths.notes": "notes", …}. A list is one value."""
    return {k: v for key, one in x.items() for k, v in _values(one, f"{name}.{key}".lstrip(".")).items()} if isinstance(x, dict) else {name: x}


def still_there(look: dict) -> list[str]:
    """The names of the values that nobody changed."""
    plain = lambda v: str(v).casefold()
    example, mine = _values(yaml.safe_load(text())["look"]), _values(look)
    return [k for k, v in example.items() if plain(mine.get(k)) == plain(v)]


def arguments(p) -> None:
    p.set_defaults(fn=run)


def run(a) -> int:
    print(text(), end="")
    return 0

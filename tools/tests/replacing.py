"""Replace a function of a tool in a test, for the tool itself and for the other tools: they take it from api.py, which holds a second name for it."""
import importlib


def replace_everywhere(monkeypatch, module, name: str, value) -> None:
    before = getattr(module, name)
    monkeypatch.setattr(module, name, value)
    api = importlib.import_module(f"{module.__name__.partition('.')[0]}.api")
    names = [n for n in api.__all__ if getattr(api, n) is before]
    assert names, f"no other tool uses {module.__name__}.{name}: monkeypatch.setattr is enough"
    for n in names:
        monkeypatch.setattr(api, n, value)

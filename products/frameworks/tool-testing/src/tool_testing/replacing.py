"""Replace a function of a tool in a test, for the tool itself and for the other tools: they take it from an api module, which holds a second name for it."""
import importlib
import importlib.util

INTERFACES = ("api", "offboarding_api", "company_login_api")


def replace_everywhere(monkeypatch, module, name: str, value) -> None:
    before = getattr(module, name)
    monkeypatch.setattr(module, name, value)
    package = module.__name__.partition(".")[0]
    apis = [importlib.import_module(f"{package}.{x}") for x in INTERFACES if importlib.util.find_spec(f"{package}.{x}")]
    names = [(api, n) for api in apis for n in api.__all__ if getattr(api, n) is before]
    assert names, f"no other tool uses {module.__name__}.{name}: monkeypatch.setattr is enough"
    for api, n in names:
        monkeypatch.setattr(api, n, value)

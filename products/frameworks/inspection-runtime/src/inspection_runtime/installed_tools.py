"""The tools of this project that are installed here, each with the line of its package: `python -m inspection_runtime.installed_tools`."""
from importlib.metadata import distributions


def installed() -> dict[str, str]:
    """program -> what it is for. A tool is a package that needs inspection-runtime and has a program of its own name."""
    out = {}
    for d in distributions():
        if any(r.startswith("inspection-runtime") for r in d.requires or []):
            out |= {e.name: d.metadata["Summary"] or "" for e in d.entry_points if e.group == "console_scripts" and e.value == f"{e.name.replace('-', '_')}.cli:main"}
    return dict(sorted(out.items()))


if __name__ == "__main__":
    for name, about in installed().items():
        print(f"{name:<23}{about}")
    print("下一步：<工具> --help 查看它的子命令")

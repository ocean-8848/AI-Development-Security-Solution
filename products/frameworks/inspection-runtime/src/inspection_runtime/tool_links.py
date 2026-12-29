"""A tool that another one uses only for some of its commands may be missing. Then those commands say which tool it is and how to install it; the others work."""
from __future__ import annotations

from contextlib import contextmanager


class MissingTool(RuntimeError):
    """The message is for the person at the terminal. The command line prints it and ends with exit code 3."""

    def __init__(self, tool: str):
        super().__init__(f"这一步要用工具 {tool}，但它没有安装。在仓库的 products/ 目录运行 uv pip install ./packages/{tool} 安装它，或运行 uv sync 装齐全部工具")
        self.tool = tool


@contextmanager
def optional(tool: str):
    """Around the import of the tool. Only its absence is reported in this way; an error inside the tool stays what it is."""
    try:
        yield
    except ModuleNotFoundError as e:
        if e.name != tool.replace("-", "_"):
            raise
        raise MissingTool(tool) from None


class MissingPackage(RuntimeError):
    """A package of somebody else that only one feature of a shared part needs."""


@contextmanager
def optional_package(name: str):
    """Around the import of a package that the extra of the same shared part installs."""
    try:
        yield
    except ModuleNotFoundError as e:
        if e.name != name.replace("-", "_"):
            raise
        raise MissingPackage(f"这一步要用 Python 包 {name}，但它没有安装。在仓库的 products/ 目录运行 uv pip install '{EXTRAS[name]}' 安装它") from None


EXTRAS = {"confluent-kafka": "./frameworks/inspection-runtime[kafka]"}

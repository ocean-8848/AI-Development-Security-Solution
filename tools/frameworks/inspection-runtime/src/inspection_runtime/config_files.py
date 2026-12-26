"""Files that a person writes: an error names the file, the line when it is known, and what to do. The tools read them through here."""
from __future__ import annotations

import functools
import inspect
from contextlib import contextmanager
from pathlib import Path

import yaml


def where(e: yaml.YAMLError) -> str:
    """`:line:column` of the place where the text cannot be read."""
    mark = getattr(e, "problem_mark", None) or getattr(e, "context_mark", None)
    return f":{mark.line + 1}:{mark.column + 1}" if mark else ""


def broken(e: yaml.YAMLError, file: object) -> str:
    return f"{file}{where(e)}：不是合法的 YAML（{getattr(e, 'problem', None) or type(e).__name__}）。检查这一行和上一行的缩进、引号和括号，改好后重新运行"


@contextmanager
def naming(path: object):
    """Around the reading and checking of one file. An error that names a file already, such as one that this file points to, stays as it is."""
    try:
        yield
    except yaml.YAMLError as e:
        raise _marked(ValueError(broken(e, path))) from e
    except UnicodeDecodeError as e:
        raise _marked(ValueError(f"{path}：不是 UTF-8 文本。另存为 UTF-8 后重新运行")) from e
    except KeyError as e:
        raise _marked(ValueError(f"{path}：缺少字段 {e.args[0] if e.args else ''}。对照 tools/examples/ 中的同类文件补上")) from e
    except (TypeError, AttributeError) as e:
        raise _marked(ValueError(f"{path}：内容的结构不对（{e}）。对照 tools/examples/ 中的同类文件修改")) from e
    except (ValueError, RuntimeError) as e:
        if getattr(e, "names_file", False) or str(path) in str(e):
            raise
        raise _marked(type(e)(f"{path}：{e}")) from e


def _marked(e: Exception) -> Exception:
    e.names_file = True
    return e


def named(load):
    """For a function with an argument `path` that reads and checks this file."""
    where_is = inspect.signature(load)

    @functools.wraps(load)
    def run(*args, **kw):
        path = where_is.bind(*args, **kw).arguments.get("path")
        with naming(path) if path else _nothing():
            return load(*args, **kw)
    return run


@contextmanager
def _nothing():
    yield


def mapping(path: Path | str) -> dict:
    """A YAML file that consists of `key: value`."""
    with naming(path):
        return mapping_of(Path(path).read_text("utf-8"), path)


def mapping_of(text: str, path: Path | str) -> dict:
    """The same for text that is a part of a file."""
    with naming(path):
        d = yaml.safe_load(text)
        if not isinstance(d, dict):
            raise ValueError(f"{path}：{'是空文件' if d is None else '最外层不是“键: 值”'}。对照 tools/examples/ 中的同类文件修改")
        return d

"""Files that a person writes: an error names the file, the line when it is known, and what to do. The tools read them through here.

documents() is for the files of others, such as a repository that is checked: it has limits for a text that is made to stop the reader."""
from __future__ import annotations

import functools
import inspect
import json
from contextlib import contextmanager
from pathlib import Path

import yaml


def where(e: yaml.YAMLError) -> str:
    """`:line:column` of the place where the text cannot be read."""
    mark = getattr(e, "problem_mark", None) or getattr(e, "context_mark", None)
    return f":{mark.line + 1}:{mark.column + 1}" if mark else ""


def broken(e: yaml.YAMLError, file: object) -> str:
    return f"{file}{where(e)}：不是合法的 YAML（{getattr(e, 'problem', None) or type(e) is yaml.YAMLError and str(e) or type(e).__name__}）。检查这一行和上一行的缩进、引号和括号，改好后重新运行"


@contextmanager
def naming(path: object):
    """Around the reading and checking of one file. An error that names a file already, such as one that this file points to, stays as it is."""
    try:
        yield
    except yaml.YAMLError as e:
        raise _marked(ValueError(broken(e, path))) from e
    except json.JSONDecodeError as e:
        raise _marked(ValueError(f"{path}:{e.lineno}:{e.colno}：不是合法的 JSON（{e.msg}）。文件可能只写了一半，请重新取得")) from e
    except UnicodeDecodeError as e:
        raise _marked(ValueError(f"{path}：不是 UTF-8 文本。另存为 UTF-8 后重新运行")) from e
    except UnicodeEncodeError as e:  # half of a surrogate pair, from an escape such as \uD800
        raise _marked(ValueError(f"{path}：含有不能保存的字符 U+{ord(e.object[e.start]):04X}。删除这个字符后重新运行")) from e
    except KeyError as e:
        raise _marked(ValueError(f"{path}：缺少字段 {e.args[0] if e.args else ''}。对照 products/examples/ 中的同类文件补上")) from e
    except (TypeError, AttributeError) as e:
        raise _marked(ValueError(f"{path}：内容的结构不对（{e}）。对照 products/examples/ 中的同类文件修改")) from e
    except (ValueError, RuntimeError) as e:
        if getattr(e, "names_file", False) or str(path) in str(e):
            raise
        said = f"{path}：{e}"
        try:
            named_error = type(e)(said)
        except TypeError:  # a kind of error that is not made from one text
            named_error = ValueError(said) if isinstance(e, ValueError) else RuntimeError(said)
        raise _marked(named_error) from e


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


# ---------- YAML that somebody else wrote ----------

MAX_NODES = 500_000  # after every alias is written out. More than any real manifest has


def _bounded(root: yaml.Node) -> None:
    """Refuse a document whose aliases repeat themselves or grow without end."""
    size: dict[int, int] = {}

    def count(n: yaml.Node) -> int:
        if id(n) in size:
            if not size[id(n)]:
                raise yaml.YAMLError("别名引用了自己")
            return size[id(n)]
        size[id(n)] = 0  # in progress
        parts = [x for pair in n.value for x in pair] if isinstance(n, yaml.MappingNode) else n.value if isinstance(n, yaml.SequenceNode) else ()
        size[id(n)] = total = 1 + sum(map(count, parts)) + (len(n.value) // 100 if isinstance(n, yaml.ScalarNode) else 0)  # a long text that is repeated is large as well
        if total > MAX_NODES:
            raise yaml.YAMLError("别名展开后过大")
        return total
    count(root)


class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """The safe loader, which also reads local tags as plain data: Compose has !reset and !override, GitLab has !reference."""


def _plain(loader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else node.value if node.value not in ("null", "~") else None


_Loader.add_multi_constructor("!", _plain)


def documents(text: str, bounded: bool = True) -> list[dict]:
    """Every document of a text that is a mapping. Depth and expanded size have a limit. `bounded=False` only for a caller that visits a repeated node once."""
    out, loader = [], _Loader(text)
    try:
        while loader.check_node():
            node = loader.get_node()
            if bounded:
                _bounded(node)
            out.append(loader.construct_document(node))
    except RecursionError:
        raise yaml.YAMLError("嵌套过深") from None
    finally:
        loader.dispose()
    return [d for d in out if isinstance(d, dict)]


def _one(text: str) -> object:
    """yaml.safe_load() with the same limits: a short file whose aliases repeat each other would keep a tool busy for ever."""
    loader = yaml.SafeLoader(text)
    try:
        if (node := loader.get_single_node()) is None:
            return None
        _bounded(node)
        return loader.construct_document(node)
    except RecursionError:
        raise yaml.YAMLError("嵌套过深") from None
    finally:
        loader.dispose()


def mapping(path: Path | str) -> dict:
    """A YAML file that consists of `key: value`."""
    with naming(path):
        return mapping_of(Path(path).read_text("utf-8"), path)


def mapping_of(text: str, path: Path | str) -> dict:
    """The same for text that is a part of a file."""
    with naming(path):
        d = _one(text)
        if not isinstance(d, dict):
            raise ValueError(f"{path}：{'是空文件' if d is None else '最外层不是“键: 值”'}。对照 products/examples/ 中的同类文件修改")
        return d

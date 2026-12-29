"""Prints the measured structure: `uv run python tests/architecture/measure.py`. The tests beside it use the same functions."""
import code_map as c

src = c.sources()
graph = c.imports(src)
found = {"简单循环": [" → ".join(x) for x in c.cycles(graph)], "跨模块私有成员": c.private_uses(src), "跨模块业务 SQL": c.foreign_sql(src), "跨模块建表定义": c.foreign_schemas(src)}
print(f"模块 {len(src)}，导入边 {sum(map(len, graph.values()))}")
for title, items in found.items():
    print(f"\n{title}：{len(items)}", *items, sep="\n  ")

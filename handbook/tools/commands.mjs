// The top-level commands of the products: what P00 declares and what the code registers. sync.mjs writes the table in tools/README.md, check.mjs compares the two sets.
// The code is read as text, not run, because this folder needs no Python. A registration that cannot be read is reported, not skipped.
// tools/tests/test_commands.py compares P00 with the parser that really starts, so this reading does not have to be trusted alone.
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const names = cell => [...cell.matchAll(/`([a-z][a-z-]*)`/g)].map(m => m[1]);

/** From P00: components as [number, name, commands] and the shared entries, which belong to no single component, as [command, what it does]. */
export function declared(p00) {
  const visible = p00.replace(/<!--[\s\S]*?-->|^(`{3,}|~{3,})[\s\S]*?^\1/gm, ''), shared = visible.match(/^### [\d.]+ 公共入口\n[\s\S]*?(?=^##)/m)?.[0];
  if (!shared) throw new Error('P00 没有"公共入口"一节');
  return {
    components: [...visible.matchAll(/^\| (K\d\d) \| \[([^\]]+)\].*\| ([^|]+) \|$/gm)].map(m => [m[1], m[2], names(m[3])]),
    shared: [...shared.matchAll(/^\| `([a-z][a-z-]*)` \| ([^|]+) \|$/gm)].map(m => [m[1], m[2].trim()]),
  };
}

/** From the code: command → module, for every module in the table COMMANDS of cli.py. Every use of the parser in register() must be one of the two known forms with a literal name.
 *  `differing`: what the table and the modules do not say in the same way. cli.py loads a module only because the table names it. */
export function registered(src) {
  const commands = new Map(), unreadable = [], differing = [], table = new Map();
  for (const l of (readFileSync(join(src, 'cli.py'), 'utf8').match(/^COMMANDS = \{\n([\s\S]*?)^\}/m)?.[1] ?? '').split('\n').filter(l => l.trim() && !/^\s*#/.test(l))) {
    const m = l.match(/^\s*"([a-z][a-z-]*)": \("(\w+)", ".*"\),$/);
    if (m && table.has(m[1])) differing.push(`cli.py 的 COMMANDS 把 ${m[1]} 写了两次：${table.get(m[1])} 和 ${m[2]}.py，只有后一次起作用`);
    if (m) table.set(m[1], `${m[2]}.py`); else unreadable.push(`cli.py 的 COMMANDS：${l.trim()}`);
  }
  if (!table.size) unreadable.push('cli.py 的 COMMANDS');
  for (const name of new Set([...table.values()].map(f => f.slice(0, -3)))) {
    const file = `${name}.py`, code = existsSync(join(src, file)) ? readFileSync(join(src, file), 'utf8').replace(/^[ \t]*#.*$/gm, '') : '';
    const [, arg, body] = code.match(/^def register\((\w+)[^)]*\)[^\n]*:\n((?:[ \t].*\n|\n)*)/m) ?? [];
    const uses = arg ? [...body.matchAll(new RegExp(`(?<![\\w.])${arg}(?!\\w)`, 'g'))] : [];
    if (!uses.length) unreadable.push(`${file} 的 register`);
    for (const u of uses) {
      const after = body.slice(u.index + arg.length), helper = /(?<![\w.])command\(\s*$/.test(body.slice(0, u.index));
      const c = after.match(helper ? /^,\s*(["'])([a-z][a-z-]*)\1\s*,/ : /^\.add_parser\(\s*(["'])([a-z][a-z-]*)\1\s*[,)]/)?.[2];
      if (c && commands.has(c)) differing.push(`${c} 注册了两次：${commands.get(c)} 和 ${file}`);
      if (c) commands.set(c, file); else unreadable.push(`${file}：${body.slice(u.index, body.indexOf('\n', u.index)).trim()}`);
    }
  }
  // A module with register() that the table does not name is never loaded, unless a module of the table registers it below its own command
  const code = new Map(readdirSync(src).filter(f => f.endsWith('.py')).map(f => [f, readFileSync(join(src, f), 'utf8').replace(/^[ \t]*#.*$/gm, '')])), loaded = new Set(table.values());
  for (const [f, text] of code) {
    if (loaded.has(f) || !/^(?:async )?def register\b|^register\s*=|^from .* import .*\bregister\b/m.test(text)) continue;
    const call = new RegExp(`(?<![\\w.])${f.slice(0, -3)}\\.register\\(`);
    if (![...loaded].some(l => call.test(code.get(l) ?? ''))) differing.push(`${f} 有 register()，但 cli.py 的 COMMANDS 没有写它，它的命令不能运行`);
  }
  for (const [c, f] of table) if (commands.get(c) !== f) differing.push(`cli.py 的 COMMANDS 写明 ${c} 在 ${f} 中，但 ${f} 没有注册它`);
  for (const [c, f] of commands) if (!table.has(c)) differing.push(`${f} 注册了 ${c}，但 cli.py 的 COMMANDS 没有写`);
  return { commands, unreadable, differing };
}

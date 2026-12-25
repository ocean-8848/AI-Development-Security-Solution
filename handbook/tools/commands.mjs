// The top-level commands of the products: what P00 declares and what the code registers. sync.mjs writes the table in tools/README.md, check.mjs compares the two sets.
// The code is read as text, not run, because this folder needs no Python. A registration that cannot be read is reported, not skipped.
// tools/tests/test_commands.py compares P00 with the parser that really starts, so this reading does not have to be trusted alone.
import { readFileSync, existsSync } from 'node:fs';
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

/** From the code: command → module, for every module that cli.py loads. Every use of the parser in register() must be one of the two known forms with a literal name. */
export function registered(src) {
  const commands = new Map(), unreadable = [];
  const modules = [...(readFileSync(join(src, 'cli.py'), 'utf8').match(/^COMPONENTS = \[([\s\S]*?)\]/m)?.[1] ?? '').matchAll(/"(\w+)"/g)].map(m => m[1]);
  if (!modules.length) unreadable.push('cli.py 的 COMPONENTS');
  for (const name of modules) {
    const file = `${name}.py`, code = existsSync(join(src, file)) ? readFileSync(join(src, file), 'utf8').replace(/^[ \t]*#.*$/gm, '') : '';
    const [, arg, body] = code.match(/^def register\((\w+)[^)]*\)[^\n]*:\n((?:[ \t].*\n|\n)*)/m) ?? [];
    const uses = arg ? [...body.matchAll(new RegExp(`(?<![\\w.])${arg}(?!\\w)`, 'g'))] : [];
    if (!uses.length) unreadable.push(`${file} 的 register`);
    for (const u of uses) {
      const after = body.slice(u.index + arg.length), helper = /(?<![\w.])command\(\s*$/.test(body.slice(0, u.index));
      const c = after.match(helper ? /^,\s*(["'])([a-z][a-z-]*)\1\s*,/ : /^\.add_parser\(\s*(["'])([a-z][a-z-]*)\1\s*[,)]/)?.[2];
      if (c) commands.set(c, file); else unreadable.push(`${file}：${body.slice(u.index, body.indexOf('\n', u.index)).trim()}`);
    }
  }
  return { commands, unreadable };
}

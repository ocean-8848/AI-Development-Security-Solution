// The commands of the products: what P00 declares and what the code offers. sync.mjs writes the table in tools/README.md, check.mjs compares the two.
// A command is written as a person types it: the program and, when the program has several tasks, the task, such as `program task`.
// The code is read as text, not run, because this folder needs no Python. An entry that cannot be read is reported, not skipped.
// tools/tests/test_commands.py compares P00 with the parsers that really start, so this reading does not have to be trusted alone.
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const NAME = '[a-z][a-z-]*(?: [a-z][a-z-]*)?', names = cell => [...cell.matchAll(new RegExp(`\`(${NAME})\``, 'g'))].map(m => m[1]);

/** From P00: components as [number, name, commands] and the shared entries, which belong to no single component, as [command, what it does]. */
export function declared(p00) {
  const visible = p00.replace(/<!--[\s\S]*?-->|^(`{3,}|~{3,})[\s\S]*?^\1/gm, ''), shared = visible.match(/^### [\d.]+ 公共入口\n[\s\S]*?(?=^##)/m)?.[0];
  if (!shared) throw new Error('P00 没有"公共入口"一节');
  return {
    components: [...visible.matchAll(/^\| (K\d\d) \| \[([^\]]+)\].*\| ([^|]+) \|$/gm)].map(m => [m[1], m[2], names(m[3])]),
    shared: [...shared.matchAll(new RegExp(`^\\| \`(${NAME})\` \\| ([^|]+) \\|$`, 'gm'))].map(m => [m[1], m[2].trim()]),
  };
}

/** Every Python module below tools/src: path such as component_trust/cli.py → text without comment lines. */
export const modules = src => new Map(readdirSync(src, { recursive: true }).map(f => f.replaceAll('\\', '/')).filter(f => f.endsWith('.py')).sort().map(f => [f, readFileSync(join(src, f), 'utf8').replace(/^[ \t]*#.*$/gm, '')]));
/** The old commands of `adss`, from the table MOVED of the forwarder: [old, new]. */
export const moved = src => {
  const pairs = [...(readFileSync(join(src, 'command_compat/legacy_entry.py'), 'utf8').match(/^MOVED = \{\n([\s\S]*?)^\}/m)?.[1] ?? '').matchAll(/^ +"([a-z-]+)": "([a-z -]+)",$/gm)].map(m => [m[1], m[2]]);
  if (!pairs.length) throw new Error('读不出 command_compat/legacy_entry.py 的 MOVED');
  return pairs;
};

/** The component numbers in the first line of a module. */
export const componentsOf = text => (text.match(/^"""(K\d\d(?: and K\d\d)?)/)?.[1] ?? '').match(/K\d\d/g) ?? [];

/** From the code: command → { file, components } for every entry of a table COMMANDS in tools/src/<package>/cli.py. The program has the name of the package, with hyphens.
 *  `differing`: what the tables, the modules and pyproject.toml do not say in the same way. A tool loads a module only because its table names it. */
export function registered(src) {
  const commands = new Map(), unreadable = [], differing = [], code = modules(src), loaded = new Set();
  const toml = existsSync(join(src, '../pyproject.toml')) ? readFileSync(join(src, '../pyproject.toml'), 'utf8') : '';
  const scripts = new Map([...(toml.match(/^\[project\.scripts\]\n((?:[^[\n].*\n|\n)*)/m)?.[1] ?? '').matchAll(/^([\w-]+) = "([\w.]+):main"$/gm)].map(m => [m[1], m[2]]));
  for (const [file, text] of code) {
    const pkg = file.match(/^(\w+)\/cli\.py$/)?.[1];
    if (!pkg) continue;
    const program = pkg.replaceAll('_', '-'), table = new Set();
    if (scripts.get(program) !== `${pkg}.cli`) differing.push(`${file} 没有对应的入口：在 pyproject.toml 的 [project.scripts] 写 ${program} = "${pkg}.cli:main"`);
    for (const l of (text.match(/^COMMANDS = \{\n([\s\S]*?)^\}/m)?.[1] ?? '').split('\n').filter(l => l.trim())) {
      const m = l.match(/^\s*"([a-z][a-z-]*|)": \("(\w+)", "(.*)"\),$/);
      if (!m) { unreadable.push(`${file} 的 COMMANDS：${l.trim()}`); continue; }
      const c = [program, m[1]].filter(Boolean).join(' '), module = `${pkg}/${m[2]}.py`;
      if (table.has(c)) differing.push(`${file} 的 COMMANDS 把 ${c} 写了两次：${commands.get(c).file} 和 ${module}，只有后一次起作用`);
      table.add(c); loaded.add(module);
      if (!/^def arguments\(/m.test(code.get(module) ?? '')) differing.push(`${file} 的 COMMANDS 写明 ${c} 在 ${module} 中，但那里没有 arguments()`);
      commands.set(c, { file: module, table: file, components: m[3].match(/K\d\d/g) ?? [] });
    }
    if (!table.size) unreadable.push(`${file} 的 COMMANDS`);
  }
  const packed = new Set([...(toml.match(/^\[tool\.hatch\.build\.targets\.wheel\]\npackages = \[([\s\S]*?)\]/m)?.[1] ?? '').matchAll(/"src\/(\w+)"/g)].map(m => m[1])), dirs = new Set([...code.keys()].map(f => f.split('/')[0]));
  for (const d of dirs) if (!packed.has(d)) differing.push(`src/${d} 没有写进 pyproject.toml 的 packages，安装后没有这个包`);
  for (const d of packed) if (!dirs.has(d)) differing.push(`pyproject.toml 的 packages 写了不存在的 src/${d}`);
  for (const [name, target] of scripts) if (!code.has(`${target.replaceAll('.', '/')}.py`)) differing.push(`pyproject.toml 的入口 ${name} 指向不存在的 ${target}`);
  // A module with arguments() that no table names is never loaded, unless a module of a table calls it for a command below its own
  for (const [f, text] of code) {
    if (loaded.has(f) || !/^(?:async )?def arguments\b|^arguments\s*=|^from .* import .*\barguments\b/m.test(text)) continue;
    const call = new RegExp(`(?<![\\w.])${f.match(/(\w+)\.py$/)[1]}\\.arguments\\(`);
    if (![...loaded].some(l => call.test(code.get(l) ?? ''))) differing.push(`${f} 有 arguments()，但没有 cli.py 的 COMMANDS 写它，它的命令不能运行`);
  }
  // The help line of a command names its component, and so does the first line of its module
  for (const [c, x] of commands) for (const k of x.components) if (code.has(x.file) && !componentsOf(code.get(x.file)).includes(k)) differing.push(`${x.table} 写明 ${c} 属于 ${k}，但 ${x.file} 的第一行没有写 ${k}`);
  return { commands, unreadable, differing };
}

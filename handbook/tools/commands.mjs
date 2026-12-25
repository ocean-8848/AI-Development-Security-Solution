// The commands of the products: what P00 declares and what the code offers. sync.mjs writes the table in tools/README.md, check.mjs compares the two.
// A command is written as a person types it: the program and, when the program has several tasks, the task, such as `program task`.
// The code is read as text, not run, because this folder needs no Python. An entry that cannot be read is reported, not skipped.
// tools/tests/integration/test_commands.py compares P00 with the parsers that really start, so this reading does not have to be trusted alone.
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

const below = (dir, inside = '') => existsSync(dir) ? readdirSync(dir, { recursive: true }).map(f => f.replaceAll('\\', '/')).filter(f => f.startsWith(inside)).sort() : [];
/** Where a file of a package stands: component_trust/cli.py → packages/component-trust/src/component_trust/cli.py, from the folder tools/. */
export const place = (tools, f) => { const d = f.split('/')[0].replaceAll('_', '-'); return `${existsSync(join(tools, 'frameworks', d)) ? 'frameworks' : 'packages'}/${d}/src/${f}`; };
/** Every Python module of the tools and the shared parts: path such as component_trust/cli.py → text without comment lines. */
export const modules = tools => new Map(['frameworks', 'packages'].flatMap(k => readdirSync(join(tools, k)).filter(d => existsSync(join(tools, k, d, 'pyproject.toml'))).flatMap(d => below(join(tools, k, d, 'src')).filter(f => f.endsWith('.py'))
  .map(f => [f, readFileSync(join(tools, k, d, 'src', f), 'utf8').replace(/^[ \t]*#.*$/gm, '')]))).sort((a, b) => a[0] < b[0] ? -1 : 1));
/** tools/migration.json: what earlier versions called a command, an action of a command, and a file. Each as [old, new]. */
export const moved = tools => { const d = JSON.parse(readFileSync(join(tools, 'migration.json'), 'utf8')); return { commands: Object.entries(d.commands), actions: Object.entries(d.actions), files: Object.entries(d.files) }; };
/** What each tool declares in its pyproject.toml: { name, about, task, required: [tool, why], optional: [tools, why] }. tools/tests/architecture compares it with the imports. */
export const tools = root => readdirSync(join(root, 'packages')).filter(d => existsSync(join(root, 'packages', d, 'pyproject.toml'))).sort().map(d => {
  const text = readFileSync(join(root, 'packages', d, 'pyproject.toml'), 'utf8'), part = n => text.match(new RegExp(`^\\[${n.replaceAll('.', '\\.')}\\][^\\n]*\\n([\\s\\S]*?)(?=^\\[|(?![\\s\\S]))`, 'm'))?.[1] ?? '';
  const pairs = n => [...part(n).matchAll(/^"?([\w-]+)"? = "(.*)"$/gm)].map(m => [m[1], m[2]]), one = (n, k) => pairs(n).find(x => x[0] === k)?.[1];
  const sets = new Map([...part('project.optional-dependencies').matchAll(/^([\w-]+) = \[(.*)\]$/gm)].map(m => [m[1], [...m[2].matchAll(/"([\w-]+)"/g)].map(x => x[1])]));
  return { name: one('project', 'name'), about: one('project', 'description'), task: one('tool.tool-map', 'core-task'), required: pairs('tool.tool-map.required'), optional: pairs('tool.tool-map.optional').map(([k, why]) => [sets.get(k) ?? [], why]) };
});

/** The component numbers in the first line of a module. */
export const componentsOf = text => (text.match(/^"""(K\d\d(?: and K\d\d)?)/)?.[1] ?? '').match(/K\d\d/g) ?? [];

/** From the code: command → { file, components } for every entry of a table COMMANDS in tools/packages/<tool>/src/<package>/cli.py. The program has the name of the package, with hyphens.
 *  `differing`: what the tables, the modules and the pyproject.toml of each package do not say in the same way. A tool loads a module only because its table names it. */
export function registered(root) {
  const commands = new Map(), unreadable = [], differing = [], code = modules(root), loaded = new Set(), all = readFileSync(join(root, 'pyproject.toml'), 'utf8').match(/^dependencies = \[([\s\S]*?)\]/m)?.[1] ?? '';
  for (const [file, text] of code) {
    const pkg = file.match(/^(\w+)\/__init__\.py$/)?.[1];
    if (!pkg) continue;
    const program = pkg.replaceAll('_', '-'), own = place(root, file).split('/').slice(0, 2).join('/') + '/pyproject.toml', toml = readFileSync(join(root, own), 'utf8');
    if (!toml.includes(`packages = ["src/${pkg}"]`)) differing.push(`${pkg} 没有写进 ${own} 的 packages，安装后没有这个包`);
    const scripts = [...(toml.match(/^\[project\.scripts\]\n((?:[^[\n].*\n|\n)*)/m)?.[1] ?? '').matchAll(/^([\w-]+) = "([\w.]+):main"$/gm)];
    for (const [, name, target] of scripts) if (!code.has(`${target.replaceAll('.', '/')}.py`)) differing.push(`${own} 的入口 ${name} 指向不存在的 ${target}`);
    if (own.startsWith('packages/') && !code.has(`${pkg}/cli.py`)) differing.push(`${program} 没有 ${pkg}/cli.py，它没有命令`);
    if (own.startsWith('packages/') && !all.includes(`"${program}"`)) differing.push(`${program} 没有写进 tools/pyproject.toml 的 dependencies，uv sync 不会安装它`);
  }
  for (const [file, text] of code) {
    const pkg = file.match(/^(\w+)\/cli\.py$/)?.[1];
    if (!pkg) continue;
    const program = pkg.replaceAll('_', '-'), table = new Set(), own = place(root, file).split('/').slice(0, 2).join('/') + '/pyproject.toml';
    if (!readFileSync(join(root, own), 'utf8').includes(`\n${program} = "${pkg}.cli:main"\n`)) differing.push(`${file} 没有对应的入口：在 ${own} 的 [project.scripts] 写 ${program} = "${pkg}.cli:main"`);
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

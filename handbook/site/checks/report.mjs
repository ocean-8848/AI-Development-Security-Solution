// How a rule says that something is wrong. Every rule is one call of expect(), same() or need().
// A message has three parts: what is wrong, where (file:line, when a line can be named) and how to repair it.
// about() sets the repair for the rules that follow it.
// A rule that looks at each member of a list says nothing when the list is empty. So the list goes through need()
// first,
// or is compared with its source by same().
import { writeFileSync } from 'node:fs';
import { ROOT, rel } from './files.mjs';

export const errors = [];
let repair = '';
export const about = s => {
  repair = s;
};

// For check.selftest.mjs only: with CHECK_SITES=<file>, write which rule (file:line:column of the call) made each
// message
const sites = [];
const traced = process.env.CHECK_SITES;
const CALL = /\/site\/checks\/((?:[\w-]+\/)?[\w-]+\.mjs:\d+:\d+)/;
const site = () =>
  new Error().stack
    .split('\n')
    .slice(1)
    .map(l => l.match(CALL)?.[1])
    .find(l => l && !l.startsWith('report.mjs:')) ?? '';
if (traced) process.on('exit', () => writeFileSync(traced, JSON.stringify(sites)));

/**
 * @param where  text such as path:line, or a function that finds it: it runs only when the rule fails
 * @param fix  replaces the text of about()
 */
export const expect = (ok, msg, where, fix = repair) => {
  if (ok) return;
  const place = typeof where === 'function' ? where() : where;
  errors.push([msg, ...(place ? [`    位置：${place}`] : []), `    怎么改：${fix}`].join('\n'));
  if (traced) sites.push([site(), errors.at(-1)]);
};

/** Both sides hold the same members. */
export const same = (a, b, what, where) => {
  const x = new Set(a);
  const y = new Set(b);
  const find = v => where && (() => where(v));
  if (!x.size && !y.size) expect(false, `${what}：两边都没有读到内容，等于没有检查`, find(''));
  for (const v of x) expect(y.has(v), `${what}: ${v} 只在左侧`, find(v));
  for (const v of y) expect(x.has(v), `${what}: ${v} 只在右侧`, find(v));
};

/** The list has at least n members. Gives the list back. */
export const need = (list, n, what, where, fix) => {
  const size = list.size ?? list.length;
  expect(size >= n, `${what}：只读到 ${size} 项，至少应该有 ${n} 项。读不到内容，后面的检查就等于没有做`, where, fix);
  return list;
};

export const stop = () => {
  console.error([...new Set(errors)].join('\n'));
  process.exit(1);
};
export const stopOnErrors = () => {
  if (errors.length) stop();
};

// Broken input can also stop a rule half-way. Then show what was found so far, and say that the rest was not checked
process.on('uncaughtException', e => {
  const from = e.stack?.match(/[\w-]+\.mjs:\d+/)?.[0] ?? '';
  const lost = e.code === 'ENOENT' && e.path ? `缺少 ${e.path.startsWith(ROOT) ? rel(e.path) : e.path}` : '';
  const fix = lost
    ? '恢复这个文件，或者同时改掉需要它的地方'
    : '先改上面列出的问题，再重新运行。没有其他问题时，看这个位置读的是哪个文件，它的格式变了';
  errors.push(`检查没有做完，停在 ${from}：${lost || e.message}\n    怎么改：${fix}`);
  stop();
});

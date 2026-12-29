// The repository describes itself: README.md, the table of contents and the paths in backticks.
import { join, resolve, dirname } from 'node:path';
import { read, ROOT, rel, present, tracked, near, HB, git, GIT_RULES } from '../files.mjs';
import { Marked, fileOf, pageOf } from '../pages.mjs';
import { about, expect } from '../report.mjs';
import { navOf } from './published-pages.mjs';

// The repository describes itself correctly. Markdown is parsed, so that a code block or a comment does not count
// as a table, a path or a link
{
  const dirsOf = fs =>
    new Set(
      fs.flatMap(f =>
        f
          .split('/')
          .slice(0, -1)
          .map((_, i, a) => a.slice(0, i + 1).join('/')),
      ),
    );
  const marked = new Marked();
  const lexed = new Map();
  const lex = f => lexed.get(f) ?? lexed.set(f, marked.lexer(read(join(ROOT, f)))).get(f);
  const find = (tokens, type) => {
    const out = [];
    marked.walkTokens(tokens, t => {
      if (t.type === type) out.push(t);
    });
    return out;
  };
  // .text has HTML entities
  const spans = tokens => find(tokens, 'codespan').map(t => t.raw.replace(/^`+|`+$/g, '').trim());
  // Links to files that a reader can see and click, as paths from the root of the repository
  const links = (f, tokens = lex(f)) =>
    find(tokens, 'link')
      .filter(t => t.text.trim() && !/^([a-z][a-z+.-]*:|#)/i.test(t.href))
      .map(t => rel(resolve(ROOT, dirname(f), decodeURIComponent(t.href.replace(/#.*$/, '')))));
  // The top-level tokens below a heading, up to the next heading of the same or a higher level
  const section = (f, test) => {
    const ts = lex(f);
    const i = ts.findIndex(t => t.type === 'heading' && test(t));
    if (i < 0) return [];
    const n = ts.slice(i + 1).findIndex(t => t.type === 'heading' && t.depth <= ts[i].depth);
    return ts.slice(i + 1, n < 0 ? undefined : i + 1 + n);
  };
  const plain = cell =>
    cell.tokens
      .filter(t => t.type !== 'html')
      .map(t => t.raw)
      .join('')
      .replace(/&#?\w+;/g, '')
      .trim();
  // Samples are test input, dist is generated
  const docs = present.filter(f => f.endsWith('.md') && !/^(products\/samples|handbook\/dist|\.claude)\//.test(f));

  about('把路径改成 Git 中有的文件。它不是本仓库的路径时，加进 checks/rules/repository-map.mjs 的 NOT_HERE');
  // A repository path in backticks exists. ./ and ../ start at the page itself. A path that starts with a
  // top-level directory starts at the root. Patterns and placeholders (* < > { } …) are not paths
  const known = new Set([...present, ...dirsOf(present), 'handbook/dist', 'handbook/dist/index.html']);
  const tops = new Set(tracked.filter(f => f.includes('/')).map(f => f.split('/')[0]));
  // Page → what it writes that is not a path of this repository. An exception is valid on that page only
  const NOT_HERE = [
    ['docs/research/notes-company-alibaba.md', 'docs/architecture/network/egress.md'], // a file of another project
    ['docs/research/notes-company-alibaba.md', 'docs/guides/credential-vault.md'], // a file of another project
    ['docs/research/notes-company-alibaba.md', 'docs/guides/scan-detection.md'], // a file of another project
    // a file of another project
    ['docs/research/notes-company-alibaba.md', 'docs/user-guide/zh/agent-sec-core/owasp-agentic-top10.md'],
    ['docs/research/notes-open-source-gateways.md', 'docs/docs/using/plugins/index.md'], // a file of another project
    // a file of another project
    ['docs/research/notes-open-source-gateways.md', 'docs/configure-rails/guardrail-catalog/tool-calling.mdx'],
    // argument of a command that runs in the root of the repository
    ['handbook/content/products/P07-core-design.md', './products'],
  ].map(x => x.join('\n'));
  const used = new Set();
  for (const f of docs)
    for (const raw of spans(lex(f)).flatMap(s => s.split(/\s+/))) {
      const t = raw.replace(/[#:].*$/, '').replace(/[/.,;，。；]+$/, '');
      const local = /^\.\.?\//.test(raw);
      if ((!local && !(raw.includes('/') && tops.has(raw.split('/')[0]))) || /[*<>{}…]/.test(raw)) continue;
      const key = `${f}\n${t}`;
      const target = local
        ? resolve(ROOT, dirname(f), raw.replace(/[#:].*$/, '').replace(/[,;，。；]+$/, ''))
        : join(ROOT, t);
      if (target === ROOT || (known.has(rel(target)) && target.startsWith(ROOT + '/'))) continue;
      if (NOT_HERE.includes(key)) used.add(key);
      else expect(false, `${f} 写了不存在的路径 ${t}`, () => near(join(ROOT, f), raw));
    }
  for (const x of NOT_HERE)
    expect(
      used.has(x),
      `NOT_HERE 的路径例外没有用到，请删除：${x.replace('\n', ' 的 ')}`,
      () => near(join(HB, 'site/checks/rules/repository-map.mjs'), x.split('\n')[1]),
      '从 NOT_HERE 中删除这一行',
    );

  about('改根目录 README.md 的"目录"表：每个一级和二级目录一行，写位置、内容和用途');
  const ROOTMAP = join(ROOT, 'README.md');
  const inMap =
    (...t) =>
    () =>
      near(ROOTMAP, ...t, '## 目录');
  // The map in the root README: one table with three filled columns. It names every directory of the first and
  // second level, and nothing that is not in Git
  const tables = section('README.md', t => t.depth === 2 && t.text === '目录').filter(t => t.type === 'table');
  const map = tables[0]?.rows ?? [];
  expect(
    tables.length === 1 && tables[0].header.length === 3,
    'README.md 的"目录"要有一张三列的表，而且只有一张',
    inMap(),
  );
  const mapped = new Set();
  const dirs = new Set([...dirsOf(tracked)].filter(d => d !== 'handbook/dist'));
  for (const row of map) {
    const places = spans(row[0].tokens);
    const name = places.join('、') || plain(row[0]);
    expect(places.length, `README.md 的"目录"有一行没有写位置：${name}`, inMap(`| ${name} |`));
    expect(
      row.every(c => /\p{L}/u.test(plain(c))),
      `README.md 的"目录"中 ${name} 这一行有空的单元格`,
      inMap(`\`${name}\``),
    );
    for (const p of places) {
      expect(!mapped.has(p), `README.md 的"目录"重复写了 ${p}`, inMap(`\`${p}\``));
      mapped.add(p);
      expect(
        p.endsWith('/') ? dirs.has(p.slice(0, -1)) : tracked.includes(p),
        `README.md 的"目录"写了 ${p}，但 Git 中没有它（新文件要先 git add）`,
        inMap(`\`${p}\``),
      );
    }
    for (const l of links('README.md', row[0].tokens))
      expect(
        places.some(p => l === p || (p.endsWith('/') && `${l}/`.startsWith(p))),
        `README.md 的"目录"中 ${name} 链接到了 ${l}`,
        inMap(row[0].raw ?? name, `\`${name}\``),
      );
  }
  for (const d of dirs)
    if (d.split('/').length <= 2) expect(mapped.has(`${d}/`), `README.md 的"目录"没有说明 ${d}/`, inMap());

  about('改 handbook/README.md：第 2 节的结构图和第 3 节的目录表都要有这个编号，分组与 build.mjs 的 NAV 相同');
  const inHome =
    (...t) =>
    () =>
      near(join(HB, 'README.md'), ...t, '## 3. ');
  // Chapters, product pages, templates and industry pages: number → file → link in the tables of
  // handbook/README.md → group in the tables, in the structure diagram and in the navigation
  const HOME = 'handbook/README.md';
  const listed = new Map();
  const drawn = new Map();
  let group = '';
  for (const t of section(HOME, t => t.depth === 2 && /^3\. /.test(t.text))) {
    if (t.type === 'heading') group = t.text;
    if (t.type === 'table')
      for (const row of t.rows) {
        const id = plain(row[0]);
        expect(!listed.has(id), `${HOME} 的目录表重复写了 ${id}`, inHome(`| ${id} |`));
        listed.set(id, { group, target: links(HOME, row[1]?.tokens ?? [])[0] });
      }
  }
  const diagram =
    section(HOME, t => t.depth === 2 && /^2\. /.test(t.text)).find(t => t.type === 'code' && t.lang === 'mermaid')
      ?.text ?? '';
  const open = [];
  for (const line of diagram.replace(/^\s*%%.*$/gm, '').split('\n')) {
    const sub = line.match(/^\s*subgraph\s+\S*?\["([^"]+)"\]/);
    if (sub) {
      open.push(sub[1].split('：')[0]);
      continue;
    }
    if (/^\s*end\s*$/.test(line)) {
      open.pop();
      continue;
    }
    for (const [, label] of line.matchAll(/\["([^"]+)"\]/g)) {
      const text = label.replace(/P(\d\d) – P(\d\d)/g, (_, a, b) =>
        Array.from({ length: b - a + 1 }, (_, i) => `P${String(+a + i).padStart(2, '0')}`).join(' '),
      );
      for (const id of [
        ...(text.match(/^\d\d(?= )/) ?? []),
        ...(text.match(/(?<![A-Za-z0-9])[PTI]\d\d(?!\d)/g) ?? []),
      ]) {
        expect(!drawn.has(id), `${HOME} 的结构图重复画了 ${id}`, inHome(label));
        drawn.set(id, open.at(-1) ?? '');
      }
    }
  }
  for (const [id, file] of fileOf) {
    const row = listed.get(id);
    const alone = id.startsWith('I'); // an industry page stands outside the groups
    expect(row, `${file} 不在 ${HOME} 的目录表中`, inHome());
    expect(drawn.has(id), `${file} 不在 ${HOME} 的结构图中`, inHome('## 2. '));
    if (row)
      expect(
        row.target === `handbook/${file}`,
        `${HOME} 目录表的 ${id} 应该链接到 ${file}，现在是 ${row.target ?? '没有链接'}`,
        inHome(`| ${id} |`),
      );
    if (row && drawn.has(id))
      expect(
        drawn.get(id) === (alone ? '' : row.group),
        `${id} 在结构图中属于"${drawn.get(id) || '没有分组'}"，应该是"${alone ? '没有分组' : row.group}"`,
        inHome(`["${id} `, `${id} · `, `["${id}`),
      );
    if (row && navOf.size)
      expect(
        navOf.get(file) === row.group,
        `${id} 在网页导航中属于"${navOf.get(file)}"，在目录表中属于"${row.group}"`,
        inHome(`| ${id} |`),
      );
  }
  for (const [what, ids] of [
    ['目录表', listed],
    ['结构图', drawn],
  ])
    for (const id of ids.keys())
      expect(fileOf.has(id), `${HOME} 的${what}写了 ${id}，但没有这个文件`, inHome(`| ${id} |`, `["${id} `));

  about('用 git rm --cached 移出 Git。已经提交过的密钥要立即撤销，因为历史中仍然有它');
  // No tracked file is ignored, and the listed types of sensitive files are only in the samples. This looks at
  // names only. It does not find a secret in another file
  const SENSITIVE = /\.env(\.[^/]*)?$|\.(pem|key|p12|pfx|jks|keystore|ppk)$|(^|\/)id_(rsa|dsa|ecdsa|ed25519)[^/]*$/i;
  const PUBLIC = /\.env\.example$|(^|\/)id_[^/]*\.pub$/i;
  for (const f of git('-ci', ...GIT_RULES)) expect(false, `${f} 已提交，但被 .gitignore 忽略`);
  for (const f of tracked)
    if (!f.startsWith('products/samples/'))
      expect(!SENSITIVE.test(f) || PUBLIC.test(f), `${f} 属于指定的敏感文件类型，只能放在 products/samples/`);

  about('在这一层的 README.md 中加一个指向这个文件的链接');
  // A reader who starts at the map finds every page in docs/: the map names the pages directly in docs/, and the
  // README of a subdirectory links every page in it
  const listedIn = new Map();
  for (const f of docs)
    if (f.startsWith('docs/')) {
      const dir = f.split('/').slice(0, 2).join('/');
      const index = `${dir}/README.md`;
      if (f === dir) {
        expect(mapped.has(f), `README.md 的"目录"没有写 ${f}`, inMap());
        continue;
      }
      if (f === index) continue;
      if (!listedIn.has(index)) listedIn.set(index, new Set(tracked.includes(index) ? links(index) : []));
      expect(listedIn.get(index).has(f), `${index} 没有列出 ${f}`, index);
    }
  about('在 docs/research/README.md 中把文件写进"目录（持续维护）"或"调研快照"之一；快照在标题下面写截止日期');
  // A page in docs/research is either kept up to date or a snapshot of one day, never both. A snapshot says its
  // date at the top, and the list repeats it
  {
    const dir = 'docs/research/';
    const part = t =>
      (
        read(join(ROOT, dir + 'README.md'))
          .split(/^## /m)
          .find(s => s.startsWith(t)) ?? ''
      ).replace(/<!--[\s\S]*?-->|^```[\s\S]*?^```/gm, '');
    const kept = new Set([...part('目录（持续维护）').matchAll(/^\| \[([^\]]+\.md)\]/gm)].map(m => m[1]));
    const old = new Map(
      [...part('调研快照').matchAll(/^\| \[([^\]]+\.md)\]\([^)]+\) \| ([^|]*?) \|/gm)].map(m => [m[1], m[2]]),
    );
    for (const f of docs.filter(f => f.startsWith(dir) && f !== dir + 'README.md').map(f => f.slice(dir.length))) {
      const date = read(join(ROOT, dir + f)).match(/^# .+\n\n> 调研快照，截至 (\d{4}-\d\d-\d\d)，不再更新。$/m)?.[1];
      expect(kept.has(f) !== old.has(f), `${dir}README.md 要把 ${f} 写进"目录（持续维护）"或"调研快照"中的一个`, () =>
        near(join(ROOT, dir + 'README.md'), `[${f}]`, '## 目录（持续维护）'),
      );
      if (old.has(f))
        expect(
          date && date === old.get(f),
          `${dir}${f} 是调研快照：标题下面要写"> 调研快照，截至 YYYY-MM-DD，不再更新。"，日期与 README.md 相同（文件写 ${date ?? '没有'}，README.md 写 ${old.get(f)}）`,
          () => near(join(ROOT, dir + f), '> 调研快照', '# '),
        );
      if (kept.has(f))
        expect(!date, `${dir}${f} 写了快照的截止日期，却列在"目录（持续维护）"中`, () =>
          near(join(ROOT, dir + f), '> 调研快照'),
        );
    }
  }
}

export const inT03 =
  (...t) =>
  () =>
    near(pageOf('T03'), ...t);
export const inT01 =
  (...t) =>
  () =>
    near(pageOf('T01'), ...t);

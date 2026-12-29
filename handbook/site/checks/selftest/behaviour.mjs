// Cases that run a script or a built page themselves, and not check.mjs. Each returns what is wrong.
import { readFileSync, writeFileSync, rmSync, symlinkSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';
import { checkItems, loadChecks, saveChecks } from '../../render/checklist.mjs';
import {
  TOP,
  REPO,
  run,
  must,
  git,
  at,
  text,
  add,
  swap,
  drop,
  line,
  build,
  DIST,
  LAB,
  row,
  FINANCE,
  C11,
} from './workspace.mjs';

/**
 * Every local module that Node really loads for a build changes the fingerprint. V8 lists the modules, so this does not
 * repeat the search in sources.mjs.
 */
function fingerprint() {
  const cover = join(TOP, 'cover');
  must(
    run(process.execPath, ['handbook/site/build/build.mjs', '--out', join(TOP, 'pages')], REPO, {
      NODE_V8_COVERAGE: cover,
    }),
  );
  // On macOS the temporary folder is a link, and V8 gives the real path. So look at the end of the path
  const loaded = [
    ...new Set(
      readdirSync(cover).flatMap(f =>
        JSON.parse(readFileSync(join(cover, f), 'utf8'))
          .result.map(r => decodeURIComponent(r.url).match(/\/repo\/(handbook\/site\/(?!node_modules\/).+\.mjs)$/)?.[1])
          .filter(Boolean),
      ),
    ),
  ];
  const hash = () =>
    must(
      run(process.execPath, [
        '--input-type=module',
        '-e',
        `import { sourcesHash } from ${JSON.stringify(pathToFileURL(at('handbook/site/build/sources.mjs')).href)}; console.log(sourcesHash(process.argv[1]))`,
        at('handbook'),
      ]),
    );
  const before = hash();
  const missed = loaded.filter(f => {
    const s = text(f);
    add(f, '\n// changed\n');
    const same = hash() === before;
    writeFileSync(at(f), s);
    return same;
  });
  if (loaded.length < 3 || !loaded.includes('handbook/site/build/build.mjs'))
    return `没有读到构建加载的模块：${loaded}`;
  for (const f of ['handbook/site/package.json', 'handbook/site/package-lock.json']) {
    const s = text(f);
    writeFileSync(at(f), s.replace('12.0.2', '12.0.1'));
    if (hash() === before) missed.push(f);
    writeFileSync(at(f), s);
  }
  // The parser itself: a changed copy in this temporary folder changes the pages, so it has to change the fingerprint
  const parser = join(TOP, 'node_modules/marked/lib/marked.esm.js');
  const s = readFileSync(parser, 'utf8');
  writeFileSync(parser, s + '\n');
  if (hash() === before) missed.push('node_modules/marked');
  writeFileSync(parser, s);
  return missed.length ? `改了这些文件，指纹没有变：${missed.join('、')}` : '';
}

const MISSING_PARTS = 6;
// the slowest case, so it is several cases that can run at the same time

/**
 * Delete one needed file at a time: the message names the file, and no stack of Node is shown. The list comes from the
 * folders, so a new page or script is tried too.
 */
function missingFiles(part) {
  const wrong = [];
  const files = git('ls-files', '-z')
    .split('\0')
    .filter(f =>
      /^handbook\/(content|docs|data\/radar)\/|^handbook\/interactive\/.*\.(html|css|js)$|^handbook\/site\/(?!checks\/(?:check\.|selftest\/))|^handbook\/README\.md$|^(README|products\/README)\.md$|^products\/tests\/(claims|scoping_samples)\.json$|^products\/packages\/[\w-]+\/src\/(component_trust\/component_scan|development_review\/change_checks|coding_agent_hooks\/client_events)\.py$|^products\/packages\/[\w-]+\/src\/incident_response\/resources\/event_detection_rules\.yaml$|^products\/frameworks\/[\w-]+\/src\/security_policies\/(trust_risk_matrix\.py|resources\/instruction_files\.json)$/.test(
        f,
      ),
    );
  if (files.length < 80) return `只找到 ${files.length} 个要试的文件`;
  for (const f of files.filter((_, i) => i % MISSING_PARTS === part)) {
    const s = readFileSync(at(f));
    drop(f);
    const c = run(process.execPath, ['handbook/site/checks/check.mjs']);
    writeFileSync(at(f), s);
    if (
      c.status !== 1 ||
      !c.stderr.includes(`缺少 ${f}。需要它的是：`) ||
      !c.stderr.includes('怎么改：') ||
      /^\s+at |node:internal/m.test(c.stderr)
    )
      wrong.push(`${f}：退出码 ${c.status}，${c.stderr.trim().slice(0, 200)}`);
  }
  return wrong.join('\n      ');
}

/** sync.mjs derives nothing from a definition line in another form: no file changes, and the message names the line. */
function refuses() {
  const l = line(C11, '- **SCM-01**');
  const [, a, why, proof] = l.match(/^(.*?)理由：(.*?)证据：(.*)\n$/);
  swap(C11, l, `${a}证据：${proof}理由：${why}\n`);
  git('add', '-A');
  git('commit', '-qm', 'x');
  const r = run(process.execPath, ['handbook/site/build/sync.mjs']);
  const changed = git('status', '--porcelain').trim();
  return [
    [r.status === 1, `退出码是 ${r.status}`],
    [!changed, `改了文件：${changed}`],
    [
      /11-ai-supply-chain\.md:\d+ SCM-01 的定义行不合格式："证据："写在了"理由："之前/.test(r.stderr),
      `输出是 ${r.stderr.trim()}`,
    ],
  ]
    .filter(([ok]) => !ok)
    .map(x => x[1])
    .join('；');
}

/** This self test also runs when node_modules is a link to another folder. */
function linkedModules() {
  symlinkSync(join(TOP, 'node_modules'), at('handbook/site/node_modules'));
  const r = run(process.execPath, ['handbook/site/checks/check.selftest.mjs', '没有错误时通过']);
  return r.status === 0 && /自测 1 项，失败 0 项/.test(r.stdout)
    ? ''
    : `退出码 ${r.status}：${(r.stderr || r.stdout).trim().slice(0, 300)}`;
}

/** The text of every checkbox in chapter 17 of the built page, as the browser gives it. */
const checklist17 = () => {
  const { docs } = runInNewContext(`(${text('handbook/dist/index.html').match(/const DATA = (.*);$/m)[1]})`);
  return [...docs.c17.html.matchAll(/<li><input [^>]*type="checkbox"[^>]*>([\s\S]*?)<\/li>/g)].map(m =>
    m[1].replace(/<[^>]+>/g, ''),
  );
};

/** Ticks stay with their control when the list changes. The texts come from pages that are really built. */
function ticks() {
  const F = 'handbook/content/solution/delivery/17-audit-checklist-maturity.md';
  const row = id => line(F, `- [ ] **${id}**`);
  const at = (items, k) => items.findIndex(i => i.key === k);
  rmSync(join(REPO, 'handbook/dist'), { recursive: true, force: true });
  must(run(process.execPath, ['handbook/site/build/build.mjs', '--out', join(REPO, 'handbook/dist')], REPO));
  const before = checkItems(checklist17());
  const n = text(F).match(/^- \[ \] \*\*[A-Z]{3}-\d\d\*\*/gm).length;
  if (before.length !== n || !before.every(i => /^[A-Z]{3}-\d\d$/.test(i.key)))
    return `第 17 章有 ${n} 条控制，网页中读到 ${before.length} 条，其中有编号的 ${before.filter(i => /^[A-Z]{3}-\d\d$/.test(i.key)).length} 条`;
  const stored = saveChecks(
    Object.fromEntries(before.filter(i => ['SCM-11', 'SCM-12', 'DEV-02'].includes(i.key)).map(i => [i.key, i.print])),
  );
  const scm = row('SCM-11');
  const gone = row('SCM-12');
  const dev = row('DEV-02');
  swap(F, scm, scm.replace('SCM-11', 'SCM-98') + scm);
  swap(F, gone, '');
  swap(F, dev, dev.replace('证据：', '证据：另加一项；'));
  must(build());
  const after = checkItems(checklist17());
  const got = loadChecks(stored, after);
  const state = k => got.states[at(after, k)];
  const old = loadChecks(JSON.stringify({ 0: true, 158: true, 159: false }), after);
  return [
    [
      at(after, 'SCM-98') === at(before, 'SCM-11') && at(after, 'SCM-11') === at(before, 'SCM-11') + 1,
      '样例没有在 SCM-11 前面插入一条',
    ],
    [state('SCM-11') === 'checked', 'SCM-11 应该仍然勾选'],
    [state('SCM-98') === '', '新插入的条目不应该勾选'],
    [state('DEV-02') === 'review', '内容变化的 DEV-02 应该待复核'],
    [got.states.filter(Boolean).length === 2, '其他条目不应该有状态'],
    [got.gone.join() === 'SCM-12' && !('SCM-12' in got.marks), '应该报告已删除的 SCM-12'],
    [
      old.lost === 2 && old.states.every(s => s === '') && !Object.keys(old.marks).length,
      '旧的位置记录应该只提示，不套用',
    ],
    [
      ['x', '[]', '3', 'null', null, '{"v":2}', '{"v":2,"items":{"SCM-11":1}}'].every(r =>
        loadChecks(r, after).states.every(s => s === ''),
      ),
      '无法读取的记录应该当作没有',
    ],
    [
      new Set(checkItems(['是', '是', 'DEV-02 甲', 'DEV-02 乙']).map(i => i.key)).size === 4,
      '相同的文字或编号应该有不同的键',
    ],
  ]
    .filter(([ok]) => !ok)
    .map(([, why]) => why)
    .join('；');
}

/**
 * The checklist of the built page as people use it: the real initChecks() with small stand-ins for the elements of the
 * page. Two pages share one storage, as two tabs do.
 */
function tabs() {
  must(build());
  const html = text('handbook/dist/index.html');
  const KEY = 'adss-ck:c17';
  const wrong = [];
  const functions = html.match(
    /^const (?:checkItems|fingerprint|loadChecks|mergeChecks|openChecks|saveChecks) = /gm,
  )?.length;
  const from = html.search(/^const \w+ = function /m);
  if (functions !== 6) return `网页中应该有 6 个清单函数，读到 ${functions} 个`;
  const script = html.slice(from, html.indexOf('// Single delegated listener on #view (avoids'));
  const browser = () => {
    const data = new Map();
    const open = [];
    const b = {
      data,
      broken: '',
      tab(names) {
        const el = () => ({
          hidden: false,
          textContent: '',
          innerHTML: '',
          on: {},
          set: new Set(),
          attr: {},
          before(p) {
            notes.push(p);
          },
          get classList() {
            const s = this.set;
            return { add: c => s.add(c), contains: c => s.has(c), toggle: (c, v) => (v ? s.add(c) : s.delete(c)) };
          },
          setAttribute(k, v) {
            this.attr[k] = v;
          },
          addEventListener(k, f) {
            this.on[k] = f;
          },
          dispatchEvent(e) {
            this.on[e.type](e);
          },
        });
        const notes = [];
        const ul = el();
        const boxes = names.map(n => {
          const li = Object.assign(el(), { textContent: n });
          return Object.assign(el(), { checked: false, disabled: true, parentElement: li, closest: () => ul });
        });
        ul.querySelectorAll = q =>
          q.includes('review') ? boxes.filter(x => x.parentElement.set.has('review')) : boxes;
        const heard = [];
        const at = {
          getItem: k => {
            if (b.broken === 'all') throw new Error('SecurityError');
            return data.get(k) ?? null;
          },
          setItem: (k, v) => {
            if (b.broken) throw new Error('QuotaExceededError');
            data.set(k, v);
            for (const t of open) if (t !== page) t.heard.forEach(f => f({ key: k }));
          },
        };
        const context = {
          view: { querySelectorAll: () => boxes },
          document: { createElement: el },
          Event: class {
            constructor(type) {
              this.type = type;
            }
          },
          addEventListener: (k, f) => {
            if (k === 'storage') heard.push(f);
          },
        };
        Object.defineProperty(context, 'localStorage', {
          get() {
            if (b.broken === 'all') throw new Error('SecurityError');
            return at;
          },
        });
        const page = {
          heard,
          says: () =>
            notes
              .filter(p => !p.hidden)
              .map(p => p.textContent + p.innerHTML)
              .join(' '),
          ticks: () => boxes.map(x => +x.checked).join(''),
          locked: () => boxes.every(x => x.disabled),
          click: n => {
            const li = boxes[n].parentElement;
            li.on.click({ target: { closest: () => null } });
          },
        };
        open.push(page);
        runInNewContext(`${script}\ninitChecks('c17')`, context);
        return page;
      },
    };
    return b;
  };
  const want = (what, got, exp) => {
    if (JSON.stringify(got) !== JSON.stringify(exp))
      wrong.push(`${what}：应该是 ${JSON.stringify(exp)}，实际是 ${JSON.stringify(got)}`);
  };
  const L = ['GOV-01 甲', 'GOV-02 乙', 'GOV-03 丙'];
  {
    const b = browser();
    const x = b.tab(L);
    const y = b.tab(L);
    x.click(0);
    want('另一个标签页看到新的勾选', y.ticks(), '100');
    y.heard.length = 0;
    x.click(1); // y did not hear of this one
    y.click(2);
    want('两个标签页各勾选一项后重新打开', b.tab(L).ticks(), '111');
    x.click(0);
    want('取消的项目不会回来', [y.click(1), b.tab(L).ticks()][1], '001');
    b.data.clear();
    x.heard.forEach(f => f({ key: null }));
    want('另一个标签页清空存储', x.ticks(), '000');
  }
  {
    const b = browser();
    const x = b.tab(L);
    const y = b.tab([...L, 'GOV-04 丁']); // x is an older copy of the page
    y.click(3);
    x.click(0);
    want('旧页面不认识的勾选', b.tab([...L, 'GOV-04 丁']).ticks(), '1001');
    want(
      '已删除的条目只提示一次',
      [/GOV-04/.test(b.tab(L).says()), (b.tab(L).click(1), /GOV-04/.test(b.tab(L).says()))],
      [true, false],
    );
  }
  {
    const b = browser();
    const x = b.tab(L);
    x.click(0);
    want('保存成功时没有提示', /没有保存/.test(x.says()), false);
    b.broken = 'write';
    x.click(1);
    want(
      '存储已满',
      [x.ticks(), /勾选没有保存/.test(x.says()), /已勾选 2 \/ 3，没有保存/.test(x.says()), b.tab(L).ticks()],
      ['110', true, true, '100'],
    );
    b.broken = '';
    x.click(2);
    want('存储恢复后补存', [/没有保存/.test(x.says()), b.tab(L).ticks()], [false, '111']);
    b.broken = 'all';
    const z = b.tab(L);
    want('存储被禁用', [z.ticks(), /勾选没有保存/.test(z.says())], ['000', true]);
    z.click(0);
    want('存储被禁用时仍能在本页勾选', [z.ticks(), /没有保存/.test(z.says())], ['100', true]);
  }
  {
    const b = browser();
    const later = '{"v":3,"marks":[1]}';
    const y = b.tab(L);
    b.data.set(KEY, later);
    const x = b.tab(L);
    x.click(0);
    y.click(0); // y was open before the newer page wrote
    want(
      '更高版本的记录',
      [x.ticks(), x.locked(), /更新版本/.test(x.says()), y.locked(), y.ticks(), b.data.get(KEY)],
      ['000', true, true, true, '000', later],
    );
  }
  return wrong.join('；');
}

/**
 * The published tools: inside the handbook a chapter link goes to the page around it, alone it leads to a page that
 * exists.
 */
function links() {
  must(build());
  const click = (html, href, { alone, protocol = 'https:' }) => {
    const sent = [];
    const a = { href, getAttribute: () => a.href };
    const handlers = [];
    const window = { location: { protocol } };
    window.parent = alone ? window : { postMessage: m => sent.push(m.cexNavMd ?? m.cexNav) };
    let stopped = 0;
    for (const [, js] of html.matchAll(/<script>([\s\S]*?)<\/script>/g))
      if (js.includes('cexNavMd'))
        runInNewContext(js, { window, document: { addEventListener: (_, f) => handlers.push(f) } });
    for (const f of handlers) f({ target: { closest: () => a }, preventDefault: () => stopped++ });
    return `${handlers.length} 个处理程序，阻止 ${stopped} 次，发送"${sent}"，打开 ${a.href}`;
  };
  const md = '../content/solution/governance/01-landscape-threat-model.md#5';
  const web = 'https://example.com/a.md';
  const wrong = [];
  const says = (stopped, sent, href) => `1 个处理程序，阻止 ${stopped} 次，发送"${sent}"，打开 ${href}`;
  for (const f of [
    'attack-path-simulator',
    'defense-architecture',
    'governance-map',
    'maturity-assessment',
    'scenario-scoping',
    'trust-risk-matrix',
  ]) {
    const html = text(`${DIST}${f}.html`);
    for (const [what, href, how, want] of [
      ['在总页面中', md, { alone: false }, says(1, md, md)],
      ['在服务器上独立打开', md, { alone: true }, says(0, '', `../index.html#md:${md}`)],
      [
        '从磁盘独立打开',
        md,
        { alone: true, protocol: 'file:' },
        says(0, '', `https://ocean-8848.github.io/AI-Development-Security-Solution/index.html#md:${md}`),
      ],
      ['外部链接', web, { alone: false }, says(0, '', web)],
      ['页内链接', '#x', { alone: true }, says(0, '', '#x')],
      ['返回工具目录，在总页面中', '../index.html#labs', { alone: false }, says(1, 'labs', '../index.html#labs')],
      ['返回工具目录，独立打开', '../index.html#labs', { alone: true }, says(0, '', '../index.html#labs')],
    ]) {
      const got = click(html, href, how);
      if (got !== want) wrong.push(`${f} ${what}：应该是 ${want}；实际是 ${got}`);
    }
    if (!/<a class="back" href="\.\.\/index\.html#labs">/.test(html))
      wrong.push(`${f} 的"返回工具目录"没有指向总页面的工具目录`);
    if (!/<a class="back" href="index\.html">/.test(text(`${LAB}${f}.html`)))
      wrong.push(`${f} 的源文件应该仍然返回 interactive/index.html`);
    if (/(src|href)="assets\//.test(html)) wrong.push(`${f} 还需要 assets/ 中的文件`);
  }
  return wrong.join('\n      ');
}

/**
 * The page of the financial review as a person uses it: pass all domains for one version, then look at another version.
 */
function versions() {
  const els = new Map();
  const el = id =>
    els.get(id) ??
    els
      .set(id, { value: /^s\d$/.test(id) ? 'pending' : '', checked: false, style: {}, textContent: '', innerHTML: '' })
      .get(id);
  const set = (id, more, event) => {
    Object.assign(el(id), more);
    (
      el(id)[event] ??
      (/^[se]\d$/.test(id)
        ? el('checks')[event]
        : ['trade', 'risk'].includes(id)
          ? el(id === 'risk' ? 'guards' : 'caps').onchange
          : undefined)
    )?.();
  };
  Object.assign(el('vendor'), { value: '企业自建' });
  Object.assign(el('audience'), { value: '企业内部员工' });
  Object.assign(el('env'), { value: '测试' });
  let file = '';
  class Blob {
    constructor(parts) {
      file = parts.join('');
    }
  }
  const html = text(FINANCE);
  const js = html.slice(html.lastIndexOf('<script>') + 8, html.lastIndexOf('</script>'));
  runInNewContext(js, {
    document: { getElementById: el, createElement: () => ({ click() {} }) },
    Blob,
    URL: { createObjectURL: () => '', revokeObjectURL() {} },
    setTimeout() {},
  });
  const report = () => {
    el('save').onclick();
    return file;
  };
  const passed = () => (report().match(/ \| 通过 · /g) ?? []).length;
  const again = () => (report().match(/ \| 待重新确认 · V1-E/g) ?? []).length;
  set('project', { value: 'FIN' }, 'oninput');
  set('version', { value: 'V1' }, 'oninput');
  for (const i of [0, 1, 2, 7]) {
    set(`s${i}`, { value: 'pass' }, 'onchange');
    set(`e${i}`, { value: `V1-E${i}` }, 'oninput');
  }
  const wrong = [];
  const want = (what, p, a) => {
    if (passed() !== p || again() !== a)
      wrong.push(`${what}：应该有 ${p} 项通过、${a} 项待重新确认，实际是 ${passed()} 和 ${again()}`);
  };
  want('V1 填写后', 4, 0);
  set('note', { value: '无关的备注' }, 'oninput');
  want('改备注后', 4, 0);
  set('version', { value: 'V2' }, 'oninput');
  want('换成 V2 后', 0, 4);
  if (!report().includes('总体：仅隔离模拟')) wrong.push('V2 的总体结论应该是"仅隔离模拟"');
  set('s0', { value: 'pass' }, 'onchange');
  want('在 V2 重新确认一项后', 1, 3);
  set('version', { value: 'V1' }, 'oninput');
  want('回到 V1 后', 3, 1);
  set('trade', { checked: true }, 'onchange');
  want('增加实盘委托后', 0, 4);
  return wrong.join('；');
}
// These return what is wrong, and do not run check.mjs

export const OWN = [
  ['指纹包括构建加载的全部模块和依赖', fingerprint],
  ...Array.from({ length: MISSING_PARTS }, (_, i) => [
    `缺少文件时说明缺哪个文件（${i + 1}/${MISSING_PARTS}）`,
    () => missingFiles(i),
  ]),
  ['定义行不合格式时 sync 不派生', refuses],
  ['node_modules 是符号链接时自测能运行', linkedModules],
  ['勾选状态跟随控制编号', ticks],
  ['清单在多个标签页、存储失败和新版本记录下', tabs],
  ['工具中的章节链接', links],
  ['金融评估换版本后重新确认', versions],
];

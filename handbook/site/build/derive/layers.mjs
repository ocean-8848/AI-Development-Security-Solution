// From layers.mjs, frameworks.mjs and effects.mjs: the tables of chapter 01, the summary in README.md and the
// governance map.
// The phase of a control is its group in chapter 17. How far the products support it comes from the product pages.
import { join, basename } from 'node:path';
import { EFFECTS, KINDS } from '../effects.mjs';
import { FRAMEWORKS, OUTSIDE } from '../frameworks.mjs';
import { LAYERS, REFS, ROOTS, TRACKS, items, topics } from '../layers.mjs';
import { PHASES, requirement } from './controls.mjs';
import { HB, chapter, definingChapters, href, link, list, read, table } from './pages.mjs';

const numbers = controls => [...controls].sort().join('、');
const controlsOf = layer => layer.topics.flatMap(t => t.controls);
const allControls = LAYERS.flatMap(controlsOf);
const title = layer => `${layer.n} ${layer.name}`;
const outside = items.filter(i => !i.topics.length);

/** 0 完全, 1 部分, 2 no product */
const levelOf =
  ({ full, part }) =>
  c =>
    full.has(c) ? 0 : part.has(c) ? 1 : 2;
const tally = (facts, controls) => {
  const n = [0, 0, 0];
  for (const c of controls) n[levelOf(facts)(c)]++;
  return n;
};

/** The support in words, so that a cell can be read without the header. */
function support(facts, controls) {
  if (!controls.length) return '—';
  const [full, part, none] = tally(facts, controls);
  if (full === controls.length) return '完全做到';
  if (none === controls.length) return '没有产品';
  const some = none ? `${controls.length} 条中 ${full + part} 条有产品` : '都有产品';
  return `${some}${full ? `，${full} 条完全做到` : ''}`;
}

/** The support and the products that give it. */
function supportBy(facts, page, controls) {
  const makers = facts.products
    .filter(x => controls.some(c => x.full.includes(c) || x.part.includes(c)))
    .map(x => link(page, x));
  return makers.length ? `${support(facts, controls)}：${makers.join('、')}` : '没有产品，靠制度和流程';
}

/** Sections 2.1 to 2.3 of chapter 01. */
export function layerTables(facts) {
  const { page } = facts;
  const one = chapter('01');
  const empty = LAYERS.flatMap(l =>
    PHASES.filter(p => !controlsOf(l).some(c => facts.phase.get(c) === p)).map(p => `${l.name}（${p}）`),
  );
  const sections = [
    ['2.1 十二层一览', overview(facts, one, empty), '### 2.2 '],
    ['2.2 每一层的风险和方案', risksOfLayers(facts, one), '### 2.3 '],
    ['2.3 有没有遗漏', frameworkCoverage(facts, empty), '### 2.4 '],
  ];
  const dots = s => s.replace('.', '\\.');
  for (const [heading, body, next] of sections) {
    const between = new RegExp(`(?<=^### ${dots(heading)}\\n\\n)[\\s\\S]*?(?=^${dots(next)})`, 'm');
    page.swap(one, between, body.join('\n') + '\n', `第 01 章 ${heading}`);
  }
}

function overview(facts, one, empty) {
  const chapterLink = n => `[${n}](${href(one, chapter(n))})`;
  const rows = [...LAYERS.filter(l => !l.across), ...LAYERS.filter(l => l.across)].map(l => [
    `**${title(l)}**`,
    `${l.ask}？`,
    `${l.topics.length} 类`,
    `${controlsOf(l).length} 条`,
    support(facts, controlsOf(l)),
    l.chapters.map(chapterLink).join('、'),
  ]);
  const covered = empty.length ? `没有控制的阶段：${empty.join('、')}。` : '现在每一层都覆盖了四个阶段。';
  return [
    `每一层的控制都应该覆盖准入、约束、观测和响应四个阶段。${covered}没有产品的控制靠制度、流程、合同或其他系统落实。章节编号可以悬停查看标题。`,
    '',
    ...table(
      ['层', '要回答的问题', '风险', '控制', 'MVP 支持', '章节'],
      [
        ...rows,
        [
          '**合计**',
          '—',
          `**${topics.length} 类**`,
          `**${allControls.length} 条**`,
          `**${support(facts, allControls)}**`,
          '—',
        ],
      ],
    ),
    '',
  ];
}

function risksOfLayers(facts, one) {
  const listedIn = topic => {
    const found = FRAMEWORKS.filter(f => items.some(i => i.f === f.key && i.topics.includes(topic.id)));
    if (!found.length) return '—';
    return `<span class="tip" data-tip="${found.map(f => f.short).join('、')}">${found.length} 份</span>`;
  };
  return [
    `每一层用同一种格式。"MVP 支持"写哪些产品落实这类风险的控制，以及做到多少。"公开清单"是第 2.3 节的 ${FRAMEWORKS.length} 份清单中，有几份提到这类风险，悬停可以看到是哪几份。控制编号可以悬停查看要求，点击跳到定义。"参考"是公开的产品、项目和指南，括号中是值得参考的部分；列出不代表推荐。`,
    '',
    ...LAYERS.flatMap(l => [
      `**${title(l)}：${l.ask}？**`,
      '',
      ...table(
        ['风险', '怎样治理', 'MVP 支持', '公开清单', '控制'],
        l.topics.map(t => [t.name, t.plan, supportBy(facts, one, t.controls), listedIn(t), numbers(t.controls)]),
      ),
      '',
      `参考：${REFS[l.n].map(([who, name, url, what]) => `${who} [${name}](${url})（${what}）`).join('；')}。`,
      '',
    ]),
  ];
}

function frameworkCoverage(facts, empty) {
  const bare = topics.filter(t => tally(facts, t.controls)[2] === t.controls.length);
  const lists = FRAMEWORKS.map(f => {
    const own = items.filter(i => i.f === f.key);
    const out = own.filter(i => !i.topics.length).length;
    return [`[${f.name}](${f.url})`, f.date, own.length, own.length - out, out || '—'];
  });
  const reasons = Object.entries(OUTSIDE)
    .map(([k, why]) => [why, outside.filter(i => i.out[0] === k)])
    .filter(([, found]) => found.length)
    .map(([why, found]) => [why, found.map(i => `${i.name}（${i.id}）`).join('、')]);
  return [
    `把 ${FRAMEWORKS.length} 份公开的风险清单逐条放进上面的表。共 ${items.length} 条：${items.length - outside.length} 条归入至少一类风险，${outside.length} 条在范围外，没有遗漏的条目。一条出现在多份清单中时，重复计算。归类由本方案完成，不是发布方的意见。`,
    '',
    ...table(['清单', '发布', '条目', '已归入', '范围外'], lists),
    '',
    '范围外的条目和原因：',
    '',
    ...table(['原因', '条目'], reasons),
    '',
    '**从表中能看到的缺口**',
    '',
    `- 没有任何产品支持的风险有 ${bare.length} 类：${bare.map(t => `${t.name}（${t.layer.name}）`).join('、')}。`,
    ...(empty.length ? [`- 没有控制的格子：${empty.join('、')}。这些层在该阶段依靠其他层的控制。`] : []),
    '- 归入一类风险，只说明有对应的控制，不说明控制足够。控制是否有效，要用第 17 章的证据检查。',
    '',
  ];
}

/** Section 3.4 of chapter 01: what removes a root cause, and what only makes it smaller. */
export function rootCauses(facts) {
  const [REMOVES] = KINDS;
  const conditions = Object.entries(EFFECTS).flatMap(([c, effects]) =>
    effects
      .filter(([kind]) => kind === REMOVES)
      .map(([, x]) => `- ${c}：不会发生"${x.consequence}"。前提：${x.premise}。反例测试：\`${x.test}\`。`),
  );
  facts.page.block(chapter('01'), 'roots', '第 01 章的根本原因', [
    ...table(
      ['根本原因', '风险', '根本的办法', '其中基线', '根本的办法有没有产品', '只能减轻'],
      ROOTS.map(r => [
        `${r.n} ${r.name}`,
        `${r.topics.length} 类`,
        `${r.cuts.length} 条`,
        `${r.cuts.filter(c => facts.group[c]).length} 条`,
        support(facts, r.cuts),
        `${r.eases.length} 条`,
      ]),
    ),
    '',
    '**能消除的条件。** 下面的后果只在前提成立时不会发生。反例测试只检查 MVP 的机制，不检查企业部署的前提。',
    '',
    ...conditions.sort(),
    '',
    ...ROOTS.flatMap(rootCause),
  ]);
}

function rootCause(r) {
  const topicName = id => topics.find(t => t.id === id).name;
  // One line of effects: a sentence inside it must not end with a full stop
  const inOneLine = x => x.replace(/。(?=条件)/, '，').replace(/。/g, '，');
  const effects = KINDS.map(kind => [
    kind,
    [...r.cuts, ...r.eases]
      .sort()
      .flatMap(c =>
        (EFFECTS[c] ?? [])
          .filter(([k]) => k === kind)
          .map(([, x]) => (typeof x === 'string' ? `${c} ${inOneLine(x)}` : c)),
      ),
  ]).filter(([, found]) => found.length);
  return [
    `**根因 ${r.n}：${r.name}**`,
    '',
    `- 为什么：${r.why}。`,
    `- 评审时先问：${r.ask}`,
    `- 根本的办法：${r.cut}（${numbers(r.cuts)}）。`,
    `- 只能减轻：${r.ease}（${numbers(r.eases)}）。不能代替根本的办法。`,
    ...effects.map(([kind, found]) => `- 效果 · ${kind}：${found.join('；')}。`),
    `- 边界：${r.limit}。`,
    `- 包括的风险：${r.topics.map(topicName).join('；')}。`,
    '',
  ];
}

/** Section 2.4 of chapter 01: the three lines of work for risks with a large stock. */
export function threeTracks({ page }) {
  const one = chapter('01');
  const tracked = topics.filter(t => TRACKS[t.id]);
  const withLinks = text => text.replace(/(?<=\]\()(\d\d)-[\w-]+\.md(?=\))/g, (_, n) => href(one, chapter(n)));
  page.block(one, 'tracks', '第 01 章的三条线', [
    `${topics.length} 类风险中，${tracked.length} 类有明显的存量，适合拆成三条线：`,
    '',
    ...table(
      ['层和场景', '① 卡新增和更新', '② 清存量', '③ 定期巡查', '看哪个数字'],
      tracked.map(t => [`**${title(t.layer)}**<br>${t.name}`, withLinks(TRACKS[t.id].join(' | '))]),
    ),
    '',
  ]);
}

/** One line in handbook/README.md. */
export function layerSummary({ page }) {
  page.swap(
    join(HB, 'README.md'),
    /^十二层共 .*$/m,
    `十二层共 ${topics.length} 类风险、${allControls.length} 条控制。${FRAMEWORKS.length} 份公开风险清单的 ${items.length} 条中，${items.length - outside.length} 条已归入，${outside.length} 条写明了不管的原因。`,
    'README 的分层摘要',
  );
}

/** The data in governance-map.html. */
export function governanceMap(facts) {
  const { page, products, text, phase } = facts;
  const map = join(HB, 'interactive/governance-map.html');
  const plain = t => t.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/[*`]/g, '');
  // Chapter 20 has the name of a risk in its third column
  const riskRow = /^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \| (.+?) \|(.+)$/gm;
  const riskName = new Map(
    list('solution').flatMap(p =>
      [...read(p).matchAll(riskRow)].map(m => [m[1], basename(p).startsWith('20-') ? m[3].split('|')[0].trim() : m[2]]),
    ),
  );
  const home = c => {
    const definition = new RegExp(`^(?:- )?\\*\\*${c}\\*\\*（`, 'm');
    return definingChapters().find(p => definition.test(read(p)));
  };
  const homes = {}; // prefix → its chapter
  for (const c of text.keys()) homes[c.slice(0, 3)] ??= href(map, home(c));

  const data = {
    layers: LAYERS.map(l => ({
      n: l.n,
      name: l.name,
      ask: l.ask,
      across: !!l.across,
      refs: REFS[l.n],
      topics: l.topics.map(t => ({
        id: t.id,
        name: t.name,
        plan: t.plan,
        tracks: (TRACKS[t.id] ?? []).map(plain),
        risks: t.risks.map(r => [r, plain(riskName.get(r) ?? '')]),
        controls: t.controls,
      })),
    })),
    controls: Object.fromEntries(
      [...text].map(([c, t]) => [
        c,
        [
          +t.startsWith('（必须'),
          PHASES.indexOf(phase.get(c)),
          levelOf(facts)(c),
          plain(requirement(text, c)),
          products.filter(x => x.full.includes(c)).map(x => x.k),
          products.filter(x => x.part.includes(c)).map(x => x.k),
        ],
      ]),
    ),
    products: Object.fromEntries(products.map(x => [x.k, [x.name, href(map, x.file)]])),
    homes,
    lists: FRAMEWORKS.map(f => ({
      key: f.key,
      name: f.name,
      date: f.date,
      items: items
        .filter(i => i.f === f.key)
        .map(i => [i.id, i.name, i.topics, i.topics.length ? '' : OUTSIDE[i.out[0]]]),
    })),
  };
  page.swap(
    map,
    /(?<=\/\* sync:map \*\/\n)[\s\S]*?(?=\s*\/\* \/sync \*\/)/,
    `  var MAP = ${JSON.stringify(data)};`,
    '分层治理地图',
  );
}

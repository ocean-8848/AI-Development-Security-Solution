// From the product pages P01–P06: 落实控制的产品 in every chapter, the catalog and the coverage in P00, and the numbers
// in P08.
import { join, basename } from 'node:path';
import { measure } from '../cases.mjs';
import { PATHS } from '../paths.mjs';
import { loadScoping } from '../scoping.mjs';
import { HB, chapter, definingChapters, link, list, nameOf, pageOf, read, table, uncovered } from './pages.mjs';

/** The heading of a component section carries the name in the catalog. */
export function componentHeadings({ page }) {
  const heading = /^(### <a id="k\d\d"><\/a>)(K\d\d) .+$/gm;
  for (const p of list('products'))
    page.set(
      p,
      read(p).replace(heading, (m, a, k) => `${a}${k} ${nameOf(k)}`),
    );
}

/** The section 落实控制的产品 of each chapter: the components that implement a control of this chapter. */
export function productsOfChapters({ page, products }) {
  for (const p of definingChapters()) {
    const ids = [...read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)].map(m => m[1]).sort();
    if (!ids.length) continue;
    const prefix = ids[0].slice(0, 3);
    const mine = controls => controls.filter(c => c.slice(0, 3) === prefix).sort();
    const rows = products
      .map(x => ({ x, full: mine(x.full), part: mine(x.part) }))
      .filter(r => r.full.length + r.part.length)
      .sort((a, b) => b.full.length + b.part.length - a.full.length - a.part.length || a.x.k.localeCompare(b.x.k));
    const covered = new Set(rows.flatMap(r => [...r.full, ...r.part]));
    const none = ids.filter(c => !covered.has(c));
    const text = [
      '下表写 MVP 现在做到的程度。"部分做到"的控制差什么，见产品页。产品只做技术部分，制度和流程仍由责任角色落实。',
      '',
      ...table(
        ['产品', '在本章的作用', '完全做到', '部分做到'],
        rows.map(({ x, full, part }) => [
          link(p, x, `${x.k} ${x.name}`),
          x.one,
          full.join('、') || '—',
          part.join('、') || '—',
        ]),
      ),
      '',
      ...(none.length ? [`MVP 没有覆盖的控制：${none.join('、')}。它们靠制度、流程、合同或其他系统落实。`, ''] : []),
    ].join('\n');
    page.swap(p, /(?<=^### 4\.\d+ 落实控制的产品\n\n)[\s\S]*?(?=^## 5)/m, text + '\n', basename(p));
  }
}

/** P00: the catalog, how many controls have a product, and how far each risk path is verified. */
export function productOverview({ page, products, strength, full, part }) {
  const p00 = pageOf('products', 'P00');
  page.replace(p00, /^\| (K\d\d) \| [^|]+ \| [^|]+ \|/gm, (m, k) => {
    const x = products.find(x => x.k === k);
    return x ? `| ${k} | ${link(p00, x)} | ${x.one} |` : m;
  });
  const none = strength.size - full.size - part.size;
  page.swap(
    p00,
    /^MVP 覆盖控制的程度：.+?。/m,
    `MVP 覆盖控制的程度：${strength.size} 条控制中，${full.size} 条至少有一个组件完全做到，${part.size} 条只做到一部分，${none} 条没有产品。`,
    'P00 的覆盖程度',
  );
  page.swap(p00, /^没有产品的 .+?。/m, uncoveredInWords(page.get(p00)), 'P00 的四类统计');

  const far = c => (full.has(c) ? '完全' : part.has(c) ? '部分' : '没有产品');
  const rows = PATHS.map(p => [
    `**${p.name}**（${p.cases}）`,
    p.controls.map(c => `${c}（${far(c)}）`).join('、'),
    p.premises.map(x => `${x.text}（${x.proof ? '已验证' : '没有验证'}）`).join('；'),
    p.tested.map(x => x[0]).join('；'),
    p.untested.join('；'),
    p.normal,
    p.verdict,
  ]);
  page.block(p00, 'paths', 'P00 的风险路径', [
    ...table(
      ['风险路径', '必要控制（MVP 做到的程度）', '必要的部署前提', '已验证', '没有验证', '正常业务', '结论'],
      rows,
    ),
    '',
    `${PATHS.length} 条路径中，结论是"已验证"的有 ${PATHS.filter(p => p.verdict === '已验证').length} 条。`,
    '',
  ]);
}

const uncoveredInWords = p00 => {
  const classes = uncovered(p00);
  const total = classes.reduce((n, x) => n + x.controls.length, 0);
  return `没有产品的 ${total} 条控制分成四类：${classes.map(x => `${x.kind} ${x.controls.length} 条`).join('，')}。`;
};

/** P08: numbers about this repository, measured in the cases of chapter 19 and in the scoping page. */
export function measuredNumbers({ page, products }) {
  const p08 = pageOf('products', 'P08');
  const scoping = loadScoping(read(join(HB, 'interactive/scenario-scoping.html')));
  const n = measure(read(chapter('19')), products, scoping);
  const share = (a, b) => `${a} / ${b}（${((100 * a) / b).toFixed(1)}%）`;
  const rest = n.cited.filter(c => !n.done.includes(c));
  page.block(p08, 'metrics', 'P08 的三个指标', [
    ...table(
      ['指标', '怎样算', '现在'],
      [
        [
          '业务验收样板覆盖率',
          '第 19 章的样板中，有独立业务验收结果的数量',
          `${share(n.tested.length, n.cases)}。有附件的 ${n.attached.length} 个；结论：${n.results.join('，')}`,
        ],
        [
          '场景验收控制的完整实现比例',
          '样板的安全验收附件直接引用的控制中，至少有一个组件完全做到的数量',
          `${share(n.done.length, n.cited.length)}。完全做到：${n.done.join('、') || '没有'}；其余：${rest.join('、')}`,
        ],
        [
          'S1 申请的非候选核对负担',
          'S1 样本的全量审计底稿中，非候选的行数',
          `${share(n.idle, n.rows)}。申请人的任务单是 ${n.tasks} 行，另外引用 ${n.shared} 条企业共用基线`,
        ],
      ],
    ),
    '',
  ]);
  const p00 = pageOf('products', 'P00');
  page.swap(p08, /^没有产品的 .+?。/m, uncoveredInWords(page.get(p00)), 'P08 的四类统计');
}

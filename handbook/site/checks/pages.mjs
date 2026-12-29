// The pages of the handbook by their number. Stops when a file that the rules need is missing, or when two files have
// one number.
import { join, basename } from 'node:path';
import { contentFiles } from '../build/content.mjs';
import { LABS } from '../render/labs.mjs';
import { here, HB, read, LIST_USERS, present, near } from './files.mjs';
import { about, expect, stop, stopOnErrors } from './report.mjs';

// Every file that the rules need is there, and a number names one file. Everything below looks a page up by its
// number, so stop here when that is not true
about('恢复文件：git checkout HEAD -- <路径>。确实要删除时，同时改掉需要它的地方');
{
  const lost = (f, who) => expect(here(f), `缺少 ${f}。需要它的是：${who}`);
  for (const [f, who] of [
    ['README.md', '目录和组件数量的检查'],
    ['handbook/README.md', '章节目录、结构图和网页首页'],
    ['handbook/docs/WRITING-GUIDE.md', '网页的写作指南'],
    ['products/README.md', '命令表'],
    ['docs/research/README.md', '调研目录'],
    ['docs/research/components.md', '产品目录与调研报告的比较'],
    ['handbook/data/radar/items.json', '研究动态页和各章的"最新动态"'],
    ['handbook/site/build/build.mjs', '构建网页'],
    ['handbook/site/render/shell-head.html', '构建网页'],
    ['handbook/site/render/shell-tail.html', '构建网页'],
    ['handbook/site/package.json', '网页指纹'],
    ['handbook/site/package-lock.json', '网页指纹和 npm ci'],
    ['handbook/interactive/index.html', '交互工具的卡片'],
    ['handbook/interactive/assets/common.css', '构建交互工具'],
    ['handbook/interactive/assets/chapter-links.js', '交互工具的章节链接'],
    ['products/tests/claims.json', '"完全做到的控制"的守卫测试'],
    ['products/tests/scoping_samples.json', '定级工具、K24 和 K01 的比较'],
    ['products/pyproject.toml', '命令的比较'],
    ['products/frameworks/security-policies/src/security_policies/trust_risk_matrix.py', '决策矩阵的比较'],
    [
      'products/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml',
      '检测用例的比较',
    ],
    [
      'products/frameworks/security-policies/src/security_policies/resources/instruction_files.json',
      '第 05 章识别清单的比较',
    ],
    ...LIST_USERS.map(f => [f, '共用识别清单的检查']),
  ])
    lost(f, who);
  // Pages with a number. The rules name them by number; the table of contents gives the full name of a page that is
  // gone
  const index = here('handbook/README.md') ? read(join(HB, 'README.md')) : '';
  const titled = new Map(
    [...index.matchAll(/^\| ([PTI]?\d\d) \| \[[^\]]*\]\(([^)#]+\.md)\)/gm)].map(m => [m[1], m[2]]),
  );
  const WHO = {
    '01': '分层表、信任等级和控制总数',
    '02': '度量指标的定义',
    '03': '五个合规触发条件',
    '05': '指令文件的识别清单',
    '07': '决策矩阵和最小配置',
    15: '检测用例和事件等级',
    17: '审计清单、统计和关键项',
    18: '基线、三阶段计划和里程碑',
    19: '组件矩阵和三个样板',
    22: 'AI 赋能安全的产品目录',
    ...Object.fromEntries([23, 24, 25, 26, 27, 28, 29].map(n => [n, '"一眼对比"表'])),
    P00: '产品目录、命令和没有产品的控制',
    ...Object.fromEntries([1, 2, 3, 4, 5, 6].map(n => [`P0${n}`, '组件小节和"做到的控制"'])),
    P08: '三个指标',
    P09: '市场对照和采购建议',
    T01: '准入评审的字段',
    T02: '事件等级的派生内容',
    T03: '供应商问卷的决策表',
  };
  const dirOf = id =>
    ({ P: 'content/products', T: 'content/templates', I: 'content/industries' })[id[0]] ?? 'content/solution';
  for (const id of new Set([...titled.keys(), ...Object.keys(WHO)].sort())) {
    const dir = dirOf(id);
    const found =
      present.some(f => f.startsWith(`handbook/${dir}/`) && basename(f).startsWith(`${id}-`) && f.endsWith('.md')) ||
      // a row with a wrong number is for repository-map.mjs
      (titled.has(id) && !WHO[id] && here(`handbook/${titled.get(id)}`));
    expect(
      found,
      `缺少 handbook/${titled.get(id) ?? `${dir}/${id}-….md`}。需要它的是：${[WHO[id], titled.has(id) && 'handbook/README.md 的目录表'].filter(Boolean).join('、')}`,
    );
  }
}
stopOnErrors();
about('给文件换一个没有用过的编号，或者删除多余的一个。文件名写成"编号-英文短名.md"');
const KINDS = [
  ['章节', 'content/solution', /(?:^|\/)(\d\d)-[^/]+\.md$/],
  ['产品页', 'content/products', /(?:^|\/)(P\d\d)-[^/]+\.md$/],
  ['模板', 'content/templates', /(?:^|\/)(T\d\d)-[^/]+\.md$/],
  ['行业专项', 'content/industries', /(?:^|\/)(I\d\d)-[^/]+\.md$/],
];
export const fileOf = new Map(); // number → path below handbook/
for (const [what, dir, name] of KINDS)
  for (const f of present.filter(f => f.startsWith(`handbook/${dir}/`)).map(f => f.slice('handbook/'.length))) {
    const id = f.match(name)?.[1];
    expect(id, `handbook/${f} 的文件名没有以${what}的编号开头，不会发布`);
    if (id) {
      expect(!fileOf.has(id), `编号 ${id} 有两个文件：${fileOf.get(id)} 和 ${f}`);
      fileOf.set(id, f);
    }
  }
stopOnErrors();

// The rules below need this package, so its absence is a message and not an error of Node
export const { Marked } = await import('marked').catch(() => {
  expect(false, '没有安装 marked', '', '在 handbook/site 运行 npm ci');
  stop();
});
about('恢复这个页面；确实不要这个工具时，同时删除 labs.mjs 中的一行和 index.html 中的卡片');
for (const [name, title] of LABS)
  expect(
    here(`handbook/interactive/${name}.html`),
    `缺少 handbook/interactive/${name}.html。需要它的是：labs.mjs 中的"${title}"`,
    () => near(join(HB, 'site/render/labs.mjs'), `'${name}'`),
  );
stopOnErrors();

export const pagesIn = group => contentFiles(HB, group).map(file => join(HB, file));
export const chapters = pagesIn('solution');
export const ch = n => read(chapters.find(p => p.includes(`/${n}-`)));
export const products = pagesIn('products');
export const overview = read(products.find(p => p.includes('/P00-')));
export const pageOf = n =>
  // path of a page by its number
  (/^\d/.test(n) ? chapters : n[0] === 'P' ? products : templates).find(p => p.includes(`/${n}-`));
export const audit = ch('17');
export const templates = pagesIn('templates');

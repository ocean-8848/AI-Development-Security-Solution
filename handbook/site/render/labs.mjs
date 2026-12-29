// The interactive tools: [name of the page in handbook/interactive/, title]. build.mjs publishes them in this order,
// sync.mjs writes how many there are, and check.mjs compares the list with the pages and with the cards of
// interactive/index.html.
export const LABS = [
  ['governance-map', '分层治理地图'],
  ['defense-architecture', '防御架构探索器'],
  ['attack-path-simulator', '攻击路径模拟器'],
  ['trust-risk-matrix', '信任 × 风险决策矩阵'],
  ['maturity-assessment', '成熟度自评'],
  ['financial-review', '金融 Agent 安全评估中心'],
  ['scenario-scoping', '使用场景定级与控制选取'],
];

/**
 * The cards of interactive/index.html, with the group that each one stands in. Text that is missing is an empty string.
 */
export function cards(html) {
  const strip = s =>
    (s ?? '')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  const out = [];
  for (const [, sec] of html
    .replace(/<!--[\s\S]*?-->/g, '')
    .matchAll(/<section class="layer">([\s\S]*?)<\/section>/g)) {
    const head = sec.match(/<h2>([\s\S]*?)<\/h2>/)?.[1] ?? '';
    const group = strip(head.replace(/<small>[\s\S]*?<\/small>/, ''));
    const groupSub = strip(head.match(/<small>([\s\S]*?)<\/small>/)?.[1]);
    for (const [, name, body] of sec.matchAll(/<a class="card lab" href="([^"]+)\.html">([\s\S]*?)<\/a>/g)) {
      const part = c => strip(body.match(new RegExp(`<span class="${c}">([\\s\\S]*?)</span>`))?.[1]);
      out.push({
        name,
        title: part('t'),
        group,
        groupSub,
        num: part('num'),
        desc: part('d'),
        tags: [...body.matchAll(/<span class="pill[^"]*">([\s\S]*?)<\/span>/g)].map(m => strip(m[1])),
      });
    }
  }
  return out;
}

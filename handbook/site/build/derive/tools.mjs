// From the code and pyproject.toml of each tool: products/README.md, the page of each tool, and the data of the CLI
// help.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { componentsOf, declared, modules, registered, tools } from '../commands.mjs';
import { CATALOG, ROOT, href, link, pageOf, table } from './pages.mjs';

const SRC = join(ROOT, 'products');
export const CLI_CATALOG = join(ROOT, 'products/frameworks/inspection-runtime/src/inspection_runtime/cli_catalog.json');
const code = names => names.map(n => `\`${n}\``).join('、');

/** products/README.md: component, command, module; then the shared entries of P00. */
export function moduleTable({ page }) {
  const target = join(SRC, 'README.md');
  const { components, shared } = declared(page.get(pageOf('products', 'P00')));
  const { commands } = registered(SRC);
  const byComponent = {};
  for (const [f, text] of modules(SRC)) for (const k of componentsOf(text)) (byComponent[k] ??= []).push(f);

  const rows = components
    .sort((x, y) => x[0].localeCompare(y[0]))
    .map(([k, name, own]) => {
      if (!byComponent[k]) throw new Error(`没有模块在第一行写明 ${k}`);
      return [k, `${CATALOG.components[k] ?? name}（${k}）`, code(own), code(byComponent[k])];
    });
  const sharedRows = shared.map(([c, what]) => {
    if (!commands.has(c)) throw new Error(`P00 的公共入口 ${c} 没有在代码中注册`);
    return [`\`${c}\``, what, `\`${commands.get(c).file}\``];
  });
  page.block(target, 'modules', 'products/README.md', [
    ...table(['组件', '名称', '命令', '模块（在各包的 `src/` 中）'], rows),
    '',
    '公共入口不属于单个组件：',
    '',
    ...table(['命令', '做什么', '模块（在各包的 `src/` 中）'], sharedRows),
  ]);
}

/** products/README.md: the tools, what they are for and what they need. */
export function toolTable({ page }) {
  const rows = tools(SRC).map(t => [
    `[\`${t.name}\`](packages/${t.name}/README.md)`,
    CATALOG.tools[t.name] ?? t.about,
    t.task,
    code(t.required.map(([n]) => n)) || '—',
    code([...new Set(t.optional.flatMap(([names]) => names))]) || '—',
  ]);
  page.block(
    join(SRC, 'README.md'),
    'tools',
    '工具表',
    table(['工具', '用途', '核心任务', '必需的工具', '可选的工具'], rows),
  );
}

/** products/packages/<tool>/README.md: its commands with the product sections, and how to install it alone. */
export function toolPages({ page, products }) {
  const { commands } = registered(SRC);
  const sources = [...modules(SRC)];
  for (const t of tools(SRC)) {
    const target = join(SRC, 'packages', t.name, 'README.md');
    if (!existsSync(target))
      throw new Error(
        `缺少 products/packages/${t.name}/README.md，每个工具要有一页说明。照 products/packages/endpoint-inventory/README.md 写`,
      );
    const prefix = `${t.name.replaceAll('-', '_')}/`;
    const signs = sources.some(([f, text]) => f.startsWith(prefix) && text.includes('"--by"'));
    page.block(target, 'tool', `${t.name} 的说明`, [
      ...commandsOf(t, commands, products, target),
      ...installation(t),
      ...(signs && t.name !== 'reviewer-directory'
        ? [
            '写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。',
            '',
          ]
        : []),
      '[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。',
    ]);
  }
}

function commandsOf(t, commands, products, target) {
  const sections = ks =>
    ks
      .map(k => products.find(x => x.k === k))
      .map(x => link(target, x, `${x.name}（${x.k}）`))
      .join('、') || `[公共入口](${href(target, pageOf('products', 'P00'))}#37-公共入口)`;
  const own = [...commands].filter(([c]) => c.split(' ')[0] === t.name);
  return [
    '演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。',
    '',
    ...table(
      ['命令', '做什么', '产品说明和局限'],
      own.map(([c, x]) => [`\`${c}\``, x.about.replace(/K\d\d /g, '').split(`：${c} `)[0], sections(x.components)]),
    ),
    '',
  ];
}

function installation(t) {
  const toolLink = n => `[\`${n}\`](../${n}/README.md)`;
  const sets = t.optional.filter(([names]) => names.length);
  const example = sets.find(([names]) => names.length === 1) ?? sets[0];
  return [
    '## 单独安装',
    '',
    '需要 [uv](https://docs.astral.sh/uv/)。在 `products/` 目录运行，本页的其他命令也在这里运行：',
    '',
    '```bash',
    'uv venv',
    'source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境',
    `uv pip install ./packages/${t.name}`,
    '```',
    '',
    '已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。',
    '',
    ...(t.required.length
      ? [
          '一起安装的工具：',
          '',
          ...table(
            ['工具', '为什么需要'],
            t.required.map(([n, why]) => [toolLink(n), why]),
          ),
          '',
        ]
      : []),
    ...(sets.length
      ? [
          `可选的工具写在方括号中，例如 \`uv pip install "./packages/${t.name}[${example[2]}]"\`：`,
          '',
          ...table(
            ['方括号中的名称', '安装的工具', '用在哪里'],
            sets.map(([names, why, k]) => [`\`${k}\``, names.map(toolLink).join('、'), why]),
          ),
          '',
        ]
      : []),
  ];
}

/** The names and purposes that --help shows. */
export function cliCatalog({ page }) {
  const data = { tools: CATALOG.tools, components: CATALOG.components, component_tools: CATALOG.componentTools };
  page.set(CLI_CATALOG, JSON.stringify(data, null, 2) + '\n');
}

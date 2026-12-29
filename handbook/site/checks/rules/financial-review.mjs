// The page of the financial review decides as chapter I01 says.
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { HB, read, near } from '../files.mjs';
import { about, expect, need } from '../report.mjs';
import { defs } from './controls.mjs';

about(
  '改 handbook/interactive/financial-review.html 的 /* rules */ 部分；八个域来自 I01 的表，由 node handbook/site/build/sync.mjs 写入',
);
const FINANCE = join(HB, 'interactive/financial-review.html');
const financial = read(FINANCE);
const inFinance = t => () => near(FINANCE, t);
const finance = runInNewContext(
  financial.split('/* rules */')[1] + '\n({assess, domains, scopeOf, current, decided, noted})',
);
expect(finance.domains.length === 8, '金融八域缺项', inFinance('/* sync:finance */'));
const verified = Array(8).fill('pass');
const ready = { risk: true, kill: true, split: true, licensed: true };
const act = (f, s, k) => finance.assess(f, s).actions.find(a => a.key === k)?.decision;
expect(
  finance.assess({ trade: true, auto: true, ...ready }, verified).decision === '拒绝执行',
  '无人实盘不得放行',
  inFinance('assess'),
);
expect(finance.assess({ pay: true, ...ready }, []).decision === '仅隔离模拟', '缺证据不得放行', inFinance('assess'));
expect(
  finance.assess({ pay: true }, verified).decision === '拒绝执行',
  '无风控、不能停用的付费不得放行',
  inFinance('assess'),
);
expect(
  finance.assess({ trade: true, risk: true, kill: true, split: true }, verified).decision === '仅隔离模拟',
  '资格未确认不得提交执行评审',
  inFinance('assess'),
);
expect(finance.assess({}, verified).decision === '可提交只读评审', '只读评审错误', inFinance('assess'));
expect(
  finance.assess({ trade: true, ...ready }, verified).decision === '可提交执行评审',
  '实盘评审错误',
  inFinance('assess'),
);
const orderFail = verified.map((s, i) => (i === 4 ? 'fail' : s));
expect(
  act({ trade: true, ...ready }, orderFail, 'trade') === '拒绝执行' &&
    act({ trade: true, ...ready }, orderFail, 'query') === '可提交只读评审',
  '金融评估没有按动作分别判定',
  inFinance('assess'),
);
expect(
  act({ trade: true, risk: true, kill: true, licensed: true }, verified, 'query') === '仅隔离模拟',
  '读写未隔离时查询不能单独申请',
  inFinance('assess'),
);
expect(
  act(
    { wallet: true, ...ready },
    verified.map((s, i) => (i === 5 ? 'pending' : s)),
    'wallet',
  ) === '仅隔离模拟',
  '签名域待验证时不得提交',
  inFinance('assess'),
);
expect(
  finance.assess({ wallet: true, ...ready }, verified).bans.some(b => b.includes('授权范围')),
  '钱包画像缺少禁止项',
  inFinance('assess'),
);
for (const c of need(
  finance.assess(
    { trade: true, leverage: true, transfer: true, wallet: true, pay: true, payout: true, ...ready },
    verified,
  ).controls,
  1,
  '金融评估列出的控制',
  inFinance('controls'),
))
  expect(defs.has(c), `金融评估引用了不存在的控制 ${c}`, inFinance(c));
// A pass counts for the scope in which it was confirmed. Another version, environment or set of permissions asks again
// and keeps the old evidence
{
  const { scopeOf, current, decided, noted } = finance;
  const base = {
    project: 'FIN',
    version: 'V1',
    env: '测试',
    perms: '账户 A',
    vendor: '企业自建',
    audience: '企业内部员工',
    trade: true,
  };
  const v1 = scopeOf(base);
  const item = decided(noted({ state: 'pending', evidence: '', scope: '' }, 'V1-E0', v1), 'pass', v1);
  expect(
    current(item, v1) === 'pass' && item.evidence === 'V1-E0',
    '金融评估：有证据的通过项没有计为通过',
    inFinance('scopeOf'),
  );
  for (const [k, v] of Object.entries({
    project: 'FIN2',
    version: 'V2',
    env: '目标环境',
    perms: '账户 B',
    vendor: '交易所托管',
    audience: '公众个人用户',
    trade: false,
    pay: true,
    risk: true,
  }))
    expect(
      current(item, scopeOf({ ...base, [k]: v })) === 'recheck',
      `金融评估：${k} 变化后，旧的通过项仍然计为通过`,
      inFinance('scopeOf'),
    );
  const v2 = scopeOf({ ...base, version: 'V2' });
  expect(scopeOf({ ...base, note: '改一个字' }) === v1, '金融评估：备注不应该改变验收范围', inFinance('scopeOf'));
  expect(
    current(decided(item, 'pass', v2), v2) === 'pass' &&
      current(noted(item, 'V2-E0', v2), v2) === 'recheck' &&
      current(noted(item, 'V2-E0', v2), v1) === 'recheck',
    '金融评估：只有人重新选择结论才算重新确认',
    inFinance('scopeOf'),
  );
  expect(
    current({ ...item, evidence: ' ' }, v1) === 'pending' && current(decided(item, 'fail', v1), v2) === 'fail',
    '金融评估：没有证据的通过项或失败项的状态错误',
    inFinance('scopeOf'),
  );
  const old = finance.assess(
    {},
    verified.map(() => 'recheck'),
  );
  expect(
    old.decision === '仅隔离模拟' && old.gaps.filter(g => g.includes('验收范围已变化')).length === 4,
    '金融评估：待重新确认的项目仍然显示可提交',
    inFinance('assess'),
  );
}

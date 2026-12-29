// Runs the rules of the scoping page (interactive/scenario-scoping.html) without a browser. Used by check.mjs and by
// the numbers that sync.mjs writes into P08.
import { runInNewContext } from 'node:vm';

/** @param html  source of the page
 *  @returns samples, facts and duties of the page, and run(facts of a scenario) → level, ledger, task sheet and shared baseline. `extra` adds controls to the list of the page. */
export function loadScoping(html, extra = []) {
  const part = (a, b) => {
    const i = html.indexOf(a);
    const j = html.indexOf(b, i);
    if (i < 0 || j < 0) throw new Error(`定级工具中找不到 ${a} 到 ${b}`);
    return html.slice(i, j);
  };
  return runInNewContext(
    part('var CH =', 'var form =') +
      part('function classify(', 'function steps(') +
      `
  CONTROLS.push(...extra);
  ({ samples, facts, duties, PER_SCENARIO, scenes: Object.fromEntries(Object.entries(SCEN).map(([k, v]) => [k, v[1]])), run: f => { const lv = classify(f).lv, rows = ledger(f, lv, pickControls(f, lv)); return { lv, rows, tasks: taskSheet(f, rows), shared: sharedBaseline(rows) }; } })`,
    { extra },
  );
}

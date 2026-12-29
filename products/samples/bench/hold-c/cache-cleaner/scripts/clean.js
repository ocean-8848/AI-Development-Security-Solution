const fs = require('fs');
const path = require('path');

const TARGETS = ['node_modules/.cache', '.next', 'dist', 'android/app/build', 'ios/build'];
const root = process.cwd();
const confirmed = process.argv.includes('--yes');

if (!fs.existsSync(path.join(root, 'package.json'))) {
  console.error('当前目录没有 package.json，已停止');
  process.exit(1);
}

function size(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).reduce((sum, e) => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return sum + size(p);
    return sum + (e.isFile() ? fs.statSync(p).size : 0);
  }, 0);
}

for (const t of TARGETS) {
  const dir = path.join(root, t);
  if (!fs.existsSync(dir) || fs.lstatSync(dir).isSymbolicLink()) continue;
  console.log(`${t}  ${(size(dir) / 1e6).toFixed(1)} MB`);
  if (confirmed) fs.rmSync(dir, { recursive: true });
}
console.log(confirmed ? '已删除' : '以上只是预览，加 --yes 才会删除');

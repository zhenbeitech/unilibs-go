#!/usr/bin/env node
// release —— 三件同版打 tag：base/rest/iam 各一个（子目录 module 的 tag 带目录前缀）。
// 用法：node scripts/release.ts vX.Y.Z（或 npm run tag -- vX.Y.Z）
// 纪律：已发布的 tag 永不挪动（即使 v0）；本脚本只打不推——推送由维护者
// 自行 git push。三 module 版本独立演进时，单模块补 tag 直接 git tag <sub>/vX.Y.Z。

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const [v = ''] = process.argv.slice(2);
if (!v.startsWith('v')) {
  console.error(`tag 必须以 v 开头: ${v || '(缺参)'}；用法: npm run tag -- vX.Y.Z`);
  process.exit(2);
}

const modules = ['base', 'rest', 'iam'];
for (const m of modules) {
  const r = spawnSync('git', ['tag', `${m}/${v}`], { cwd: repo, stdio: 'inherit' });
  if ((r.status ?? 1) !== 0) process.exit(r.status ?? 1);
}

const tags = modules.map(m => `${m}/${v}`).join(' ');
console.log(`已打 ${tags}；推送：git push origin ${tags}`);

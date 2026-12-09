#!/usr/bin/env node
// unilibs-go 独立构建门禁：逐 module 脱离 workspace（GOWORK=off）构建 + 全量测试，
// 证明每个 module 自身可被消费方按版本拉取构建。
// 铁律：iam 不得依赖 base/rest；base 与 rest 互不依赖，均零第三方依赖。
// TS 零依赖，node ≥22.18 原生执行（类型剥离，无构建无产物）。
//
// 用法：node scripts/gate.ts            # 全部 module
//       MODULE=base|rest|iam node scripts/gate.ts（单个 module）

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MODULES = ['base', 'rest', 'iam'] as const;

function runModule(dir: string): void {
  console.log(`==== ${dir} (GOWORK=off) ====`);
  const cwd = path.join(repo, dir);
  const env = { ...process.env, GOWORK: 'off' };
  let rc = spawnSync('go', ['build', './...'], { cwd, env, stdio: 'inherit' }).status ?? 1;
  if (rc === 0) {
    rc = spawnSync('go', ['test', './...'], { cwd, env, stdio: 'inherit' }).status ?? 1;
  }
  if (rc !== 0) process.exit(rc);
}

const sel = process.env.MODULE ?? 'all';
if (sel === 'all') {
  for (const m of MODULES) runModule(m);
} else if ((MODULES as readonly string[]).includes(sel)) {
  runModule(sel);
} else {
  console.error(`未知 MODULE: ${sel}（支持 base|rest|iam）`);
  process.exit(1);
}
console.log('GATE_PASSED');

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
const bad = [];
(function walk(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (p.endsWith('.ts')) {
      const s = readFileSync(p, 'utf8');
      if (/from ['"]node:|from ['"](fs|path|os|child_process|url|util|crypto)['"]|require\(/.test(s)) bad.push(p);
    }
  }
})('src/core');
if (bad.length) { console.error('Node imports found in src/core:\n' + bad.join('\n')); process.exit(1); }
console.log('src/core is free of Node imports');

import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const read = (path) => readFileSync(path, 'utf8');
const bundles = ['browser', 'cli'];
const packageDirs = new Map();
// This npm release declares MIT but does not ship a LICENSE file.
const licenseFallbacks = { '@nodable/entities@3.1.0': 'scripts/licenses/nodable-entities-3.1.0.txt' };

for (const bundle of bundles) {
  const { outputs } = JSON.parse(read(`.bundle-meta/${bundle}.json`));
  const bundlePath = `dist/${bundle}.mjs`;
  const output = Object.entries(outputs).find(([path]) => `/${path.replaceAll('\\', '/')}`.endsWith(`/${bundlePath}`))?.[1];
  if (!output) throw new Error(`Missing output metadata for ${bundlePath}`);

  for (const [path, { bytesInOutput }] of Object.entries(output.inputs)) {
    if (bytesInOutput <= 0) continue;
    const normalized = path.replaceAll('\\', '/');
    const match = normalized.match(/^((?:.*\/)?node_modules\/(?:@[^/]+\/)?[^/]+)\//);
    if (!match) continue;
    if (!packageDirs.has(match[1])) packageDirs.set(match[1], new Set());
    packageDirs.get(match[1]).add(bundle);
  }
}

const sections = [];
for (const [dir, includedIn] of packageDirs) {
  const { name, version, license } = JSON.parse(read(join(dir, 'package.json')));
  const files = readdirSync(dir).sort();
  const noticePaths = files.filter((file) => /^(licen[cs]e|copying|notice)([.-]|$)/i.test(file)).map((file) => join(dir, file));
  if (!files.some((file) => /^(licen[cs]e|copying)([.-]|$)/i.test(file))) {
    const fallback = licenseFallbacks[`${name}@${version}`];
    if (!fallback || license !== 'MIT') throw new Error(`No license text found in bundled package ${name}@${version}`);
    noticePaths.push(fallback);
  }
  const texts = noticePaths.map((path) => `\`\`\`text\n${read(path).trimEnd()}\n\`\`\``);
  sections.push([`${name}@${version}`, `## ${name} ${version} (${license})\n\nBundled in ${[...includedIn].map((bundle) => `\`dist/${bundle}.mjs\``).join(', ')}.\n\n${texts.join('\n\n')}`]);
}

const path = 'THIRD_PARTY_NOTICES.md';
const generated = `# Third-party notices\n\nGenerated from esbuild inputs that contribute bytes to the browser or CLI bundle. Update with \`npm run notices:generate\`.\n\n${sections.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, section]) => section).join('\n\n')}\n`;
if (process.argv.includes('--write')) {
  writeFileSync(path, generated);
} else if (read(path) !== generated) {
  throw new Error(`${path} does not match the bundled packages. Run npm run notices:generate.`);
}

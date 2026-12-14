import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { LEVELS, VERSION, formatMarkdown, formatTable, scanFiles } from '../core/index';
import type { Level, ScanOptions, SourceFile } from '../core/index';

const SKIP_DIRS = new Set(['node_modules', '.git', '.sfdx', '.sf', 'dist', '.vscode']);
const WANTED = /\.(cls|cls-meta\.xml|trigger|trigger-meta\.xml|genAiFunction(-meta\.xml)?|genAiPlugin(-meta\.xml)?|genAiPlannerBundle(-meta\.xml)?|bot(-meta\.xml)?|flow-meta\.xml|genAiPromptTemplate(-meta\.xml)?|agent|aiAuthoringBundle-meta\.xml|aiAgentDefinition-meta\.xml|aiAgentDefinitionVersion-meta\.xml)$/i;

const HELP = `apexreach ${VERSION}
Find the Apex classes your Salesforce agents can reach, and which of them run in system mode.

Usage
  apexreach scan <dir>                       scan an SFDX project or a retrieved metadata folder
  apexreach retrieve --target-org <alias>    retrieve metadata (read-only), then scan it

Options
  --entry <list>         also treat these as entry points: invocable,rest,aura
  --agent-type <type>    service | employee. Used when the agent type is not in the metadata
  --json                 print JSON
  --md [file]            print a Markdown report, or write it to a file
  --out <dir>            retrieve: keep the retrieved metadata here (default: a temp folder)
  --fail-on <level>      exit 1 when any finding is at this level or above (low, medium, high, critical)
  --include-tests        include @IsTest classes
  -h, --help, -v, --version

For manual retrieval with sf project retrieve start, pass --api-version 67.0 for now.
Structured API 68 agent targets are not supported.
`;

function parseArgs(argv: string[]) {
  const flags: Record<string, string | boolean> = {};
  const pos: string[] = [];
  const withValue = new Set(['entry', 'agent-type', 'out', 'fail-on', 'target-org', 'o']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-o') { flags['target-org'] = argv[++i] ?? ''; continue; }
    if (a === '-h') { flags.help = true; continue; }
    if (a === '-v') { flags.version = true; continue; }
    if (a.startsWith('--')) {
      const k = a.slice(2);
      if (withValue.has(k)) flags[k] = argv[++i] ?? '';
      else if (k === 'md' && argv[i + 1] && !argv[i + 1].startsWith('-') && /\.md$/i.test(argv[i + 1])) flags.md = argv[++i];
      else flags[k] = true;
    } else pos.push(a);
  }
  return { flags, pos };
}

function walk(dir: string, out: SourceFile[] = []): SourceFile[] {
  for (const name of readdirSync(dir).sort()) {
    if (SKIP_DIRS.has(name)) continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p, out);
    else if (WANTED.test(p)) out.push({ path: p, content: readFileSync(p, 'utf8') });
  }
  return out;
}

function run(flags: Record<string, string | boolean>, dir: string): number {
  if (!existsSync(dir) || !statSync(dir).isDirectory()) { console.error(`Not a folder: ${dir}`); return 2; }
  const entry = typeof flags.entry === 'string' ? flags.entry.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const bad = entry.filter((e) => !['invocable', 'rest', 'aura'].includes(e));
  if (bad.length) { console.error(`Unknown --entry value: ${bad.join(', ')}. Use invocable, rest, aura.`); return 2; }
  const at = flags['agent-type'];
  if (at !== undefined && at !== 'service' && at !== 'employee') { console.error('--agent-type must be service or employee.'); return 2; }
  const opts: ScanOptions = { entry: entry as ScanOptions['entry'], agentType: (at as 'service' | 'employee' | undefined) ?? 'unknown', includeTests: !!flags['include-tests'] };
  const report = scanFiles(walk(resolve(dir)), opts);

  if (flags.json) console.log(JSON.stringify(report, null, 2));
  else if (flags.md) {
    const md = formatMarkdown(report);
    if (typeof flags.md === 'string') { writeFileSync(flags.md, md); console.log(`Wrote ${flags.md}`); } else console.log(md);
  } else console.log(formatTable(report));

  const fo = flags['fail-on'];
  if (typeof fo === 'string') {
    if (!LEVELS.includes(fo as Level) || fo === 'info') { console.error('--fail-on must be low, medium, high or critical.'); return 2; }
    if (report.findings.some((f) => LEVELS.indexOf(f.level) >= LEVELS.indexOf(fo as Level))) return 1;
  }
  return 0;
}

function sf(args: string[], cwd: string) {
  return spawnSync('sf', args, { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
}

function retrieve(flags: Record<string, string | boolean>): number {
  const org = flags['target-org'];
  if (typeof org !== 'string' || !org) { console.error('Pass --target-org <alias>.'); return 2; }
  const root = typeof flags.out === 'string' ? resolve(flags.out) : mkdtempSync(join(tmpdir(), 'apexreach-'));
  mkdirSync(join(root, 'force-app'), { recursive: true });
  writeFileSync(join(root, 'sfdx-project.json'), JSON.stringify({ packageDirectories: [{ path: 'force-app', default: true }], sourceApiVersion: '67.0' }, null, 2));
  const types = ['ApexClass', 'ApexTrigger', 'GenAiFunction', 'GenAiPlugin', 'GenAiPlannerBundle', 'GenAiPromptTemplate', 'AiAuthoringBundle', 'Bot', 'Flow'];
  const log: string[] = [];
  for (const t of types) {
    const r = sf(['project', 'retrieve', 'start', '--metadata', t, '--target-org', org, '--json'], root);
    let ok = false; let msg = '';
    try {
      const j = JSON.parse(r.stdout.slice(r.stdout.indexOf('{')) || '{}');
      const files = (j.result?.files ?? []) as { state?: string; error?: string }[];
      const good = files.filter((x) => x.state !== 'Failed').length;
      const err = files.find((x) => x.state === 'Failed')?.error ?? (j.status === 0 ? '' : (j.message ?? j.name ?? 'failed'));
      ok = j.status === 0 && good > 0;
      msg = good > 0 ? `${good} file(s)` : (err || '0 files');
    } catch { msg = (r.stderr || r.stdout || 'no output').trim().split('\n')[0]; }
    log.push(`  ${t}: ${ok ? 'ok, ' : 'none, '}${msg}`);
  }
  console.error(`Retrieved read-only from ${org} into ${root}\n${log.join('\n')}`);
  return run(flags, root);
}

export function main(argv: string[]): number {
  const { flags, pos } = parseArgs(argv);
  if (flags.version) { console.log(VERSION); return 0; }
  const cmd = pos[0];
  if (flags.help || !cmd) { console.log(HELP); return flags.help || !cmd ? 0 : 2; }
  if (cmd === 'scan') { if (!pos[1]) { console.error('Usage: apexreach scan <dir>'); return 2; } return run(flags, pos[1]); }
  if (cmd === 'retrieve') return retrieve(flags);
  console.error(`Unknown command: ${cmd}\n`); console.error(HELP);
  return 2;
}

process.exitCode = main(process.argv.slice(2));

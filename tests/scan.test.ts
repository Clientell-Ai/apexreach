import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseApex, sanitize, scanFiles } from '../src/core/index';
import type { SourceFile } from '../src/core/index';

function load(dir: string, out: SourceFile[] = []): SourceFile[] {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) load(p, out); else out.push({ path: p, content: readFileSync(p, 'utf8') });
  }
  return out;
}
const files = load(join(__dirname, '../examples/fake-org'));
const byName = (r: ReturnType<typeof scanFiles>) => Object.fromEntries(r.findings.map((f) => [f.class, f]));

describe('fake org, agent metadata only', () => {
  const r = scanFiles(files);
  const f = byName(r);

  it('reports coverage and follows the call graph from agent actions and flows', () => {
    expect(r.coverage.apexFiles).toBe(10);
    expect(r.coverage.apexMetaFound).toBe(10);
    expect(r.coverage.genAiFunctions).toBe(5);
    expect(Object.keys(f).sort()).toEqual(['AccountAction', 'AccountRepo', 'AccountService', 'CaseSummaryAction', 'ContactFinder', 'CustomerLookupAction', 'OpportunityReader']);
    expect(f.UnreachableReport).toBeUndefined();
    expect(f.OrderStatusRest).toBeUndefined();
    expect(r.unresolvedEntries.map((u) => u.target)).toEqual(['Digest_Prompt']);
  });

  it('ranks the without-sharing v62 helper that filters on agent input first', () => {
    expect(r.findings[0].class).toBe('ContactFinder');
    expect(f.ContactFinder.level).toBe('critical');
    expect(f.ContactFinder.sharingEffective).toBe('without');
    expect(f.ContactFinder.dbMode).toBe('system');
    expect(f.ContactFinder.inputBound).toContain('email');
    expect(f.ContactFinder.path).toEqual(['CustomerLookupAction', 'ContactFinder']);
    expect(f.ContactFinder.entryKinds).toEqual(['agent-service']);
  });

  it('treats v67 with no keyword as with sharing and user mode', () => {
    expect(f.CaseSummaryAction.sharingDeclared).toBe('omitted');
    expect(f.CaseSummaryAction.sharingEffective).toBe('with');
    expect(f.CaseSummaryAction.dbMode).toBe('user');
    expect(f.CaseSummaryAction.level).toBe('low');
  });

  it('flags WITH SECURITY_ENFORCED at v67 as a compile blocker', () => {
    expect(f.OpportunityReader.issues.join(' ')).toMatch(/does not compile/);
    expect(f.OpportunityReader.fix).toMatch(/WITH USER_MODE/);
  });

  it('resolves an inherited sharing chain from the flow run mode', () => {
    expect(f.AccountAction.sharingEffective).toBe('without');
    expect(f.AccountService.sharingEffective).toBe('without');
    expect(f.AccountRepo.sharingEffective).toBe('without');
    expect(f.AccountService.hasDml).toBe(true);
    expect(f.AccountRepo.path[0]).toMatch(/^flow:Rename_Account_Flow/);
  });
});

describe('--entry flags', () => {
  it('adds the REST class and nothing else new', () => {
    const r = scanFiles(files, { entry: ['rest'] });
    const f = byName(r);
    expect(f.OrderStatusRest.entryKinds).toEqual(['rest']);
    expect(f.OrderStatusRest.sharingEffective).toBe('without');
    expect(f.UnreachableReport).toBeUndefined();
  });
  it('invocable mode finds classes with no agent metadata at all', () => {
    const apexOnly = files.filter((x) => /\.cls(-meta\.xml)?$/.test(x.path));
    const r = scanFiles(apexOnly, { entry: ['invocable'] });
    expect(r.entries.length).toBe(4);
    expect(r.warnings.join(' ')).not.toMatch(/No entry points/);
    expect(scanFiles(apexOnly).warnings.join(' ')).toMatch(/No entry points/);
  });
});

describe('parser', () => {
  it('ignores SOQL and DML inside comments and strings', () => {
    const src = `public class A { // [SELECT Id FROM Contact]\n String s = '[SELECT Id FROM Lead]'; /* insert x; */ void f(){ insert as user new Account(Name='x'); Database.query('SELECT Id FROM Case', AccessLevel.USER_MODE); } }`;
    expect(sanitize(src)).toHaveLength(src.length);
    const c = parseApex('A.cls', 'A', src, 62, true);
    expect(c.ops.map((o) => [o.kind, o.declared, o.objects[0]])).toEqual([['dml', 'user', 'Account'], ['database', 'user', 'Case']]);
  });
});

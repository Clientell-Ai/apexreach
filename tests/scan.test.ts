import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { formatTable, parseApex, sanitize, scanFiles } from '../src/core/index';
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
    expect(r.coverage.apexFiles).toBe(12);
    expect(r.coverage.apexMetaFound).toBe(12);
    expect(r.coverage.genAiFunctions).toBe(5);
    expect(Object.keys(f).sort()).toEqual(['AccountAction', 'AccountRepo', 'AccountService', 'AccountTrigger (trigger)', 'CaseSummaryAction', 'ContactFinder', 'CustomerLookupAction', 'OpportunityReader']);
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
    expect(r.entries.length).toBe(5);
    expect(r.warnings.join(' ')).not.toMatch(/No agent metadata found. Re-run with --entry invocable,rest/);
    expect(scanFiles(apexOnly).warnings.join(' ')).toMatch(/No agent metadata found. Re-run with --entry invocable,rest/);
  });
});

describe('agent type and noise', () => {
  it('reads the service agent and its bot user from the Bot metadata', () => {
    const r = scanFiles(files);
    expect(r.agents).toEqual([{ name: 'Service_Agent', label: 'Service Agent', type: 'service', botUser: 'svc-agent@example.com', agentType: 'EinsteinServiceAgent' }]);
    expect(formatTable(r)).toMatch(/Agent Service Agent, service agent, runs as svc-agent@example.com/);
  });
  it('matches an Agent Script file to its bot and honours --agent-type', () => {
    const bot = `<Bot xmlns="x"><agentType>EinsteinServiceAgent</agentType><botUser>u@x.test</botUser><label>B</label></Bot>`;
    const cls = `public without sharing class H { public static void go(){ insert new Case(); } }`;
    const meta = `<ApexClass><apiVersion>62.0</apiVersion></ApexClass>`;
    const base = [{ path: 'bots/B.bot-meta.xml', content: bot }, { path: 'a/B.agent', content: 'target: "apex://H"' }, { path: 'H.cls', content: cls }, { path: 'H.cls-meta.xml', content: meta }];
    expect(scanFiles(base).findings[0].entryKinds).toEqual(['agent-service']);
    expect(scanFiles(base, { agentType: 'employee' }).findings[0].entryKinds).toEqual(['agent-employee']);
    expect(['high', 'critical']).toContain(scanFiles(base).findings[0].level);
  });
  it('reads local actions inside a GenAiPlannerBundle (current retrieve format)', () => {
    const bundle = `<GenAiPlannerBundle xmlns="x"><localTopics><localActions><invocationTarget>H</invocationTarget><invocationTargetType>apex</invocationTargetType></localActions></localTopics></GenAiPlannerBundle>`;
    const bot = `<Bot xmlns="x"><agentType>EinsteinServiceAgent</agentType><label>B</label></Bot>`;
    const r = scanFiles([{ path: 'genAiPlannerBundles/B_v1/B_v1.genAiPlannerBundle', content: bundle }, { path: 'bots/B.bot-meta.xml', content: bot }, { path: 'H.cls', content: 'public class H {}' }, { path: 'H.cls-meta.xml', content: '<ApexClass><apiVersion>62.0</apiVersion></ApexClass>' }]);
    expect(r.entries.map((e) => [e.kind, e.target])).toEqual([['agent-service', 'H']]);
  });
  it('does not treat a catch variable named like a class as a reference, and keeps unknown types out of objects', () => {
    const r = scanFiles(files, { entry: ['invocable'] });
    const f = byName(r);
    expect(f.e).toBeUndefined();
    expect(f.AuditLogger.objects).toEqual([]);
    expect(f.AuditLogger.unresolvedTypes).toContain('LeadConvert');
  });
});

describe('triggers and inner classes', () => {
  it('lists a trigger below API 67 on an object that reached code writes, and only notes a v67 one', () => {
    const f = byName(scanFiles(files));
    const t = f['AccountTrigger (trigger)'];
    expect(t.level === 'high' || t.level === 'medium').toBe(true);
    expect(t.reasons.join(' ')).toMatch(/escalates a user-mode action/);
    expect(t.entryKinds).toEqual(['agent-service']);
    const v67 = files.map((x) => x.path.endsWith('AccountTrigger.trigger-meta.xml') ? { ...x, content: x.content.replace('62.0', '67.0') } : x);
    expect(byName(scanFiles(v67))['AccountTrigger (trigger)'].level).toBe('info');
    const noWriter = files.filter((x) => !/AccountService/.test(x.path));
    expect(byName(scanFiles(noWriter))['AccountTrigger (trigger)']).toBeUndefined();
  });
  it('does not give an inner class its outer keyword', () => {
    const c = parseApex('O.cls', 'O', 'public with sharing class O { class I { void f(){ List<Account> a = [SELECT Id FROM Account]; } } public without sharing class W {} }', 62, true);
    expect(c.innerSharing).toEqual({ I: 'omitted', W: 'without' });
  });
  it('flags a system-mode query in an inner without sharing class of a with sharing class', () => {
    const src = 'public with sharing class O { @InvocableMethod public static void r(List<String> x){} without sharing class W { void f(){ List<Account> a = [SELECT Id FROM Account]; } } }';
    const r = scanFiles([{ path: 'O.cls', content: src }, { path: 'O.cls-meta.xml', content: '<ApexClass><apiVersion>62.0</apiVersion></ApexClass>' }], { entry: ['invocable'] });
    expect(r.findings[0].sharingEffective).toBe('without');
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

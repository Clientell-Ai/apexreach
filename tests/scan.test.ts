import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { formatMarkdown, formatTable, parseApex, sanitize, scanFiles } from '../src/core/index';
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
const clsFiles = (name: string, content: string, version = 58): SourceFile[] => [
  { path: `${name}.cls`, content },
  { path: `${name}.cls-meta.xml`, content: `<ApexClass><apiVersion>${version}.0</apiVersion></ApexClass>` },
];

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
    expect(r.findings.flatMap((finding) => finding.issues)).toEqual(['WITH SECURITY_ENFORCED does not compile at API 67 and later']);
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
  it('resolves a catch receiver conservatively when a matching class is present and keeps unknown types out of objects', () => {
    const r = scanFiles(files, { entry: ['invocable'] });
    const f = byName(r);
    expect(f.e.path).toEqual([...f.AuditLogger.path, 'e']);
    expect(f.AuditLogger.issues).not.toContain('Calls into e, not scanned: unknown, not safe.');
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
    expect(r.findings[0].reasons.join(' ')).not.toContain('keyword with, taken from the entry context');
    expect(r.findings[0].fix).toContain('inner class W');
  });
});

describe('stripInaccessible coverage', () => {
  it('never discounts writes even when a system-mode read is stripped', () => {
    const src = `public with sharing class Mixed {
      @InvocableMethod public static void run(List<Account> accounts) {
        Security.stripInaccessible(AccessType.READABLE, [SELECT Id FROM Account]);
        insert accounts; update accounts; delete accounts; upsert accounts;
        merge new Account(), accounts;
        Database.update(accounts); Database.delete(accounts);
      }
    }`;
    const ops = parseApex('Mixed.cls', 'Mixed', src, 58, true).ops;
    const writes = ops.filter((o) => o.write);
    expect(writes).toHaveLength(7);
    expect(writes.every((o) => o.effective === 'system' && !o.stripped)).toBe(true);
    expect(ops.filter((o) => o.stripped).map((o) => o.kind)).toEqual(['soql']);
    const [f] = scanFiles(clsFiles('Mixed', src), { entry: ['invocable'] }).findings;
    expect(f.level).toBe('medium');
    expect(f.score).toBe(38); // API entry 10 + system-mode writes 20 + Account 8
    expect(f.reasons.join(' ')).toContain('Writes in system mode');
  });

  it('credits only reads passed directly or through an adjacent assignment', () => {
    const src = `public with sharing class Reads {
      @InvocableMethod public static void run(List<Account> records) {
        List<Account> rows = [SELECT Id FROM Account];
        SObjectAccessDecision decision = Security.stripInaccessible(AccessType.READABLE, rows);
        List<Contact> unguarded = [SELECT Id FROM Contact];
        Security.stripInaccessible(AccessType.READABLE, Database.query('SELECT Id FROM Lead'));
        Security.stripInaccessible(AccessType.UPDATABLE, [SELECT Id FROM Opportunity]);
      }
    }`;
    expect(parseApex('Reads.cls', 'Reads', src, 58, true).ops.map((o) => o.stripped)).toEqual([true, false, true, false]);
    const onlyGuarded = src.slice(0, src.indexOf('List<Contact>')) + '} }';
    const [f] = scanFiles(clsFiles('Reads', onlyGuarded), { entry: ['invocable'] }).findings;
    expect(f.score).toBe(22); // API entry 10 + partial cover 4 + Account 8
    expect(f.reasons.join(' ')).toContain('System mode reads covered in part');
  });
});

describe('unknown calls and entry contexts', () => {
  it('recognizes ordinary platform types, exceptions and multi-argument generic variables', () => {
    const src = `public with sharing class PlatformCalls {
      @AuraEnabled public static void run() {
        HttpRequest req = new HttpRequest();
        HttpResponse response = new Http().send(req);
        EventBus.publish(new Ping__e());
        Savepoint sp = Database.setSavepoint();
        Map<Id, Account> byId = new Map<Id, Account>();
        Map<Id, Map<String, List<Account>>> nested = new Map<Id, Map<String, List<Account>>>();
        System.debug(byId.keySet());
        System.debug(nested.keySet());
        Approval.ProcessSubmitRequest request;
        Continuation continuation;
        QueueableContext queueableContext;
        SchedulableContext schedulableContext;
        Finalizer finalizer;
        FinalizerContext finalizerContext;
        Callable callable;
        Request baseRequest;
        SObjectType objectType;
        SObjectField field;
        DescribeSObjectResult objectDescription;
        DescribeFieldResult fieldDescription;
        LoggingLevel level;
        throw new AuraHandledException('error');
      }
      void retry() { try {} catch (CalloutException e) {} }
    }`;
    const [finding] = scanFiles(clsFiles('PlatformCalls', src, 67), { entry: ['aura'] }).findings;
    expect(finding.issues).toEqual([]);
  });

  it('does not pass a low severity gate when the only work is unscanned', () => {
    const src = 'public with sharing class Call { @AuraEnabled public static void run() { MgdPkg.Helper.doWrite(); } }';
    const [finding] = scanFiles(clsFiles('Call', src, 67), { entry: ['aura'] }).findings;
    expect(finding).toMatchObject({ score: 15, level: 'low' });
  });

  it('does not substitute the namespace root for a qualified class', () => {
    const src = 'public with sharing class Call { @AuraEnabled public static void run() { pkg.Remote.run(); } }';
    const input = [...clsFiles('Call', src, 67), ...clsFiles('pkg', 'public class pkg {}', 67)];
    const missing = byName(scanFiles(input, { entry: ['aura'] }));
    expect(missing.Call.issues).toContain('Calls into pkg.Remote, not scanned: unknown, not safe.');
    expect(missing.pkg).toBeUndefined();
    const complete = byName(scanFiles([...input, ...clsFiles('pkg.Remote', 'public class Remote {}', 67)], { entry: ['aura'] }));
    expect(complete.Call.issues).toEqual([]);
    expect(complete.Remote.path).toEqual(['Call', 'Remote']);
    expect(complete.pkg).toBeUndefined();
    const [sameRoot] = scanFiles(clsFiles('pkg', src.replace('class Call', 'class pkg'), 67), { entry: ['aura'] }).findings;
    expect(sameRoot.issues).toContain('Calls into pkg.Remote, not scanned: unknown, not safe.');
  });

  it('flags missing helpers without mistaking platform or instance calls for missing classes', () => {
    const src = `public with sharing class Entry {
      @AuraEnabled public static void run(List<String> values) {
        System.debug(values.isEmpty());
        Schema.getGlobalDescribe();
        Test.isRunningTest();
        Database.LeadConvert conversion = new Database.LeadConvert();
        MissingHelper.run();
        pkg.RemoteHelper.run();
        new OtherHelper();
        TypedHelper helper;
      }
    }`;
    const r = scanFiles(clsFiles('Entry', src, 67), { entry: ['aura'] });
    expect(r.findings[0].issues).toEqual(['MissingHelper', 'pkg.RemoteHelper', 'OtherHelper', 'TypedHelper'].map((name) => `Calls into ${name}, not scanned: unknown, not safe.`));
    expect(r.findings[0].fix).not.toContain('Nothing to change');
    expect(r.findings[0].effective).toContain('DB access unknown');
    expect(formatTable(r)).toContain('Calls into MissingHelper');
    expect(r.limits.join(' ')).toContain('In paste mode');
    const complete = scanFiles([...clsFiles('Entry', src, 67), ...clsFiles('MissingHelper', 'public class MissingHelper {}', 67)], { entry: ['aura'] });
    expect(byName(complete).Entry.issues.join(' ')).not.toContain('MissingHelper');
    expect(byName(complete).MissingHelper).toBeDefined();
  });

  it('uses with sharing for v66 Aura entries, but does not treat old plain reads as user mode', () => {
    const src = 'public class Controller { @AuraEnabled public static void run() { List<Account> rows = [SELECT Id FROM Account]; } @InvocableMethod public static void runBatch(List<Account> accounts) {} }';
    const source = clsFiles('Controller', src, 66);
    const [f] = scanFiles(source, { entry: ['aura'] }).findings;
    expect(f.sharingDeclared).toBe('omitted');
    expect(f.sharingEffective).toBe('with');
    expect(f.dbMode).toBe('system');
    expect(f.reasons.join(' ')).toContain('still skip object and field permissions');
    expect(f.fix).toContain('WITH USER_MODE');
    expect(f.fix).not.toContain('Set `with sharing`');
    expect(scanFiles(source, { entry: ['aura', 'invocable'] }).findings[0].sharingEffective).toBe('without');
  });
});

describe('Apex flow calls', () => {
  const src = `public with sharing class FlowCall {
    @AuraEnabled public static void run() {
      Flow.Interview.createInterview('Sys_Flow', new Map<String,Object>()).start();
      new Flow.Interview.Other_Flow(new Map<String,Object>()).start();
      // new Flow.Interview.Comment_Flow(args).start();
      System.debug('new Flow.Interview.Decoy_Flow(args).start()');
    }
  }`;
  const input = clsFiles('FlowCall', src, 67);

  it('reports missing typed and literal flows without claiming no change is needed', () => {
    const [finding] = scanFiles(input, { entry: ['aura'] }).findings;
    expect(finding.issues).toEqual(['Sys_Flow', 'Other_Flow'].map((name) => `Starts flow ${name}, not followed: unknown, not safe`));
    expect(finding.effective).toContain('DB access unknown');
    expect(finding.fix).not.toContain('Nothing to change');
  });

  it('follows an Apex-started flow and its subflow to system-mode Apex', () => {
    const r = scanFiles([
      ...input,
      { path: 'Sys_Flow.flow-meta.xml', content: '<Flow><subflows><flowName>Child_Flow</flowName></subflows></Flow>' },
      { path: 'Child_Flow.flow-meta.xml', content: '<Flow><runInMode>SystemModeWithoutSharing</runInMode><actionCalls><actionType>apex</actionType><actionName>Writer</actionName></actionCalls></Flow>' },
      ...clsFiles('Writer', 'public inherited sharing class Writer { @InvocableMethod public static void run(List<Account> rows) { insert rows; } }', 62)
    ], { entry: ['aura'] });
    const f = byName(r);
    expect(f.FlowCall.issues).toEqual(['Starts flow Other_Flow, not followed: unknown, not safe']);
    expect(f.Writer).toMatchObject({
      entryKinds: ['aura'], path: ['FlowCall', 'flow:Sys_Flow', 'flow:Child_Flow (SystemModeWithoutSharing)', 'Writer'],
      hasDml: true, dbMode: 'system', sharingEffective: 'without', level: 'high'
    });
  });
});

describe('report and setup', () => {
  it('renders bot labels, file paths, and warning text as literal Markdown', () => {
    const label = '[Canary](#local-heading) ![x](https://example.invalid/a.png)';
    const path = 'dir/`file`|part\n<img>/C.cls';
    const r = scanFiles([
      { path: 'B.bot-meta.xml', content: `<Bot><label>${label}</label></Bot>` },
      { path, content: 'public class C { @AuraEnabled public static void run() {} }' },
    ], { entry: ['aura'] });
    const md = formatMarkdown(r);
    expect(md).not.toMatch(/\[Canary\]\(|!\[x\]\(|https:\/\/|<img>|`file`|\n<img>/);
    const text = md.replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)));
    expect(text).toContain(label);
    expect(text).toContain('- File: dir/`file`|part\\n<img>/C.cls');
    expect(text).toContain('- No readable API version for C.');
    expect(formatTable(r)).toContain(label);
  });

  it('labels the ranked count as findings because it includes a trigger', () => {
    const r = scanFiles(files);
    expect(formatMarkdown(r)).toContain('Reachable classes: 7. Findings ranked: 8.');
    expect(formatTable(r)).toContain('8 findings ranked');
  });

  it('documents the locked install and explicit build', () => {
    const readme = readFileSync(join(__dirname, '../README.md'), 'utf8');
    expect(readme).toContain('npm ci && npm run build');
  });

  it('documents the API 67 retrieval path and structured API 68 limit', () => {
    const readme = readFileSync(join(__dirname, '../README.md'), 'utf8');
    expect(readme).toContain('--api-version 67.0');
    expect(scanFiles([]).limits.join(' ')).toContain('Structured API 68 targets are not supported');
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

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { parseApex, scanFiles } from '../src/core/index';
import type { SourceFile } from '../src/core/index';

const cls = (name: string, content: string, version = 62): SourceFile[] => [
  { path: `${name}.cls`, content },
  { path: `${name}.cls-meta.xml`, content: `<ApexClass><apiVersion>${version}.0</apiVersion></ApexClass>` },
];
const run = (body: string, sharing = 'with sharing', version = 62) => cls('Entry',
  `public ${sharing} class Entry { @AuraEnabled public static void run(List<Id> ids) { ${body} } }`, version);
const scan = (files: SourceFile[]) => Object.fromEntries(scanFiles(files, { entry: ['aura'] }).findings.map((f) => [f.class, f]));
const issues = (files: SourceFile[]) => scan(files).Entry.issues;
const missing = (name: string) => `Calls into ${name}, not scanned: unknown, not safe.`;
const trigger: SourceFile[] = [
  { path: 'AccountGate.trigger', content: 'trigger AccountGate on Account (after update) {}' },
  { path: 'AccountGate.trigger-meta.xml', content: '<ApexTrigger><apiVersion>58.0</apiVersion></ApexTrigger>' },
];
const flow = (name: string, action: string): SourceFile => ({
  path: `${name}.flow-meta.xml`,
  content: `<Flow><actionCalls><actionType>apex</actionType><actionName>${action}</actionName></actionCalls></Flow>`,
});
const foo = cls('Foo', `public with sharing class Foo {
  public without sharing class Inner {
    public static void sgo(List<Id> ids) { delete [SELECT Id FROM Account WHERE Id IN :ids]; }
  }
}`);
const checkDml = (params: string, field = '') => {
  const content = `public with sharing class Entry {
    ${field}
    @AuraEnabled public static void run(${params}) { update accs; insert accs; }
  }`;
  const p = parseApex('Entry.cls', 'Entry', content, 58, true);
  expect(p.ops.map((o) => o.objects)).toEqual([['Account'], ['Account']]);
  expect(p.classRefs).toEqual([]);
  const f = scan([...cls('Entry', content, 58), ...trigger]);
  expect(f.Entry).toMatchObject({ score: 38, level: 'medium', issues: [] });
  expect(f['AccountGate (trigger)']).toMatchObject({ score: 45, level: 'medium' });
};
function load(dir: string): SourceFile[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    return e.isDirectory() ? load(path) : [{ path, content: readFileSync(path, 'utf8') }];
  });
}

it.each([
  ['01 keeps exact package names and rejects namespace substitution', () => {
    const local = cls('pkg', 'public class pkg {}');
    const input = [...run('pkg.Remote.run();'), ...local];
    expect(scan(input).Entry.issues).toEqual([missing('pkg.Remote')]);
    expect(scan(input).pkg).toBeUndefined();
    const exact = scan([...input, ...cls('pkg.Remote', 'public class Remote {}')]);
    expect(exact.Entry.issues).toEqual([]);
    expect(exact.Remote.path).toEqual(['Entry', 'Remote']);
    expect(scan(cls('pkg', 'public class pkg { @AuraEnabled public static void run() { pkg.Remote.run(); } }')).pkg.issues).toEqual([missing('pkg.Remote')]);
  }],
  ['02 filters platform noise but keeps missing custom classes', () => {
    expect(issues(run(`HttpRequest req = new HttpRequest();
      HttpResponse res = new Http().send(req);
      EventBus.publish(new Ping__e());
      Savepoint sp = Database.setSavepoint();
      Map<Id, Account> byId = new Map<Id, Account>(); byId.keySet();
      try { throw new AuraHandledException('error'); } catch (CalloutException e) {}
      MissingSvc.run(); GhostType g;`, 'with sharing', 67))).toEqual([missing('MissingSvc'), missing('GhostType')]);
  }],
  ['03 keeps both parameter types and the trigger on update and insert', () => {
    checkDml('List<Id> ids, List<Account> accs');
  }],
  ['04 handles declaration permutations and whitespace', () => {
    for (const [params, field] of [
      ['List<Account> accs, Map<Id, Account> byId, List<Id> ids'],
      ['Map<Id, Account> byId, List<Id> ids, List<\n Account \n>accs'],
      ['List<Id> ids, List<Account>accs, Map<Id, Account> byId'],
      ['List<Id> ids, Map<Id, Account> byId', 'private static List<Account> accs;'],
      ['List<Account>accs', 'private static Map<Id, Account> byId;'],
    ]) checkDml(params, field);
  }],
  ['05 walks generics to depth four', () => {
    expect(issues(run('Map<Id, Map<Id, Map<Id, List<Account>>>> d4; d4.keySet();'))).toEqual([]);
  }],
  ['06 ignores declaration lookalikes and keeps a real generic type', () => {
    expect(issues(run(`// List<Ghost> g, Map<Id, Phantom> p
      System.debug('List<Ghost> g'); List<MissingDto> rows;`))).toEqual([missing('MissingDto')]);
  }],
  ['07 reaches the outer class through all four forms of an inner reference', () => {
    for (const body of ['Foo.Inner.sgo(ids);', 'new Foo.Inner();', 'Foo.Inner x;', 'List<Foo.Inner> x;']) {
      const f = scan([...run(body), ...foo]);
      expect(f.Entry.issues).toEqual([]);
      expect(f.Foo).toMatchObject({ score: 68, level: 'high', hasDml: true, path: ['Entry', 'Foo'] });
    }
    const outer = cls('Outer', 'public class Outer { public interface Port {} }');
    const impl = cls('Impl', 'public class Impl implements Outer.Port, Database.Batchable<Map<Id, List<Account>>> {}');
    const f = scan([...run('Outer.Port p;'), ...outer, ...impl]);
    expect(f.Impl.path).toEqual(['Entry', 'Outer', 'Impl']);
    expect(f.Impl.issues).toEqual(['Reached through an interface or virtual class. The agent may never run this class.']);
  }],
  ['08 resolves a static property chain and an enum value', () => {
    const f = scan([
      ...run('Foo.instance.run(); Status.ACTIVE.name();'),
      ...cls('Foo', 'public class Foo { public static Foo instance {get;set;} public void run() {} }'),
      ...cls('Status', 'public enum Status { ACTIVE }'),
    ]);
    expect(f.Entry.issues).toEqual([]);
    expect(f.Foo.path).toEqual(['Entry', 'Foo']);
    expect(f.Status.path).toEqual(['Entry', 'Status']);
    const shadow = scan([...run('Object Foo; Foo.instance.run();'), ...cls('Foo', 'public class Foo { public static Foo instance {get;set;} }')]);
    expect(shadow.Entry.issues).toEqual([]);
    expect(shadow.Foo).toBeUndefined();
  }],
  ['09 resolves literals dynamically, without substituting a namespace tail', () => {
    for (const name of ['Foo', 'Foo.Inner']) {
      const f = scan([...run(`Type.forName('${name}');`), ...foo]);
      expect(f.Entry.issues).toEqual([]);
      expect(f.Foo.path).toEqual(['Entry', 'Foo']);
      expect(f.Foo.issues).toContain('Reached through an interface or virtual class. The agent may never run this class.');
    }
    const f = scan([...run("Type.forName('ns.Foo');"), ...foo]);
    expect(f.Entry.issues).toEqual([missing('ns.Foo')]);
    expect(f.Foo).toBeUndefined();
  }],
  ['10 flags missing flows and follows an included flow to its action', () => {
    const entry = run("Flow.Interview.createInterview('Sys_Flow', new Map<String,Object>()).start(); new Flow.Interview.Other_Flow(new Map<String,Object>()).start();", 'with sharing', 67);
    expect(scan(entry).Entry.issues).toEqual(['Sys_Flow', 'Other_Flow'].map((name) => `Starts flow ${name}, not followed: unknown, not safe`));
    expect(scan(entry).Entry.fix).not.toContain('Nothing to change');
    const action = cls('FlowAction', 'public without sharing class FlowAction { @InvocableMethod public static void run(List<Id> ids) { delete [SELECT Id FROM Account WHERE Id IN :ids]; } }');
    const f = scan([...entry, flow('Sys_Flow', 'FlowAction'), ...action]);
    expect(f.FlowAction).toMatchObject({ score: 68, level: 'high', path: ['Entry', 'flow:Sys_Flow', 'FlowAction'] });
  }],
  ['11 keeps the worst caller when a default-mode flow also reaches the class', () => {
    const helper = cls('InhHelper', 'public inherited sharing class InhHelper { @InvocableMethod public static void search(List<String> keys) { List<Contact> rows = [SELECT Email FROM Contact WHERE Email IN :keys]; } }');
    const direct = run('InhHelper.search(null);', 'without sharing');
    const starting = cls('Starts', "public with sharing class Starts { @AuraEnabled public static void run() { Flow.Interview.createInterview('Default_Flow', new Map<String,Object>()).start(); } }");
    const xml = flow('Default_Flow', 'InhHelper');
    expect(scan([...direct, ...helper]).InhHelper).toMatchObject({ sharingEffective: 'without', score: 65, level: 'high' });
    expect(scan([...starting, xml, ...helper]).InhHelper).toMatchObject({ sharingEffective: 'with', score: 45, level: 'medium' });
    const mix = [...direct, ...starting, xml, ...helper];
    const summarize = (files: SourceFile[]) => Object.values(scan(files)).map(({ class: name, score, level, sharingEffective, issues }) => ({ name, score, level, sharingEffective, issues: [...issues].sort() }));
    expect(scan(mix).InhHelper).toMatchObject({ sharingEffective: 'without', score: 65, level: 'high' });
    expect(summarize([...mix].reverse())).toEqual(summarize(mix));
  }],
  ['12 gives a scanned platform-name collision precedence', () => {
    const entry = run('Request.save(new Account());');
    expect(issues(entry)).toEqual([]);
    const f = scan([...entry, ...cls('Request', 'public class Request { public static void save(Account a) { insert a; } }')]);
    expect(f.Entry.issues).toEqual([]);
    expect(f.Request).toMatchObject({ hasDml: true, score: 38, level: 'medium' });
  }],
  ['13 flags an unknown static exception call but not an exception constructor', () => {
    const entry = run('AuditException.log();');
    expect(issues(entry)).toEqual([missing('AuditException')]);
    expect(issues(run('throw new AuditException();'))).toEqual([]);
    const f = scan([...entry, ...cls('AuditException', 'public class AuditException extends Exception { public static void log() { insert new Account(); } }')]);
    expect(f.Entry.issues).toEqual([]);
    expect(f.AuditException).toMatchObject({ hasDml: true, score: 38, level: 'medium' });
  }],
  ['14 resolves a malformed deeper inner chain to its outer class', () => {
    const f = scan([...run('Outer.Mid.Leaf.run();'), ...cls('Outer', 'public class Outer { public class Mid { public class Leaf { public static void run() {} } } }')]);
    expect(f.Entry.issues).toEqual([]);
    expect(f.Outer.path).toEqual(['Entry', 'Outer']);
  }],
  ['15 keeps fake-org coverage and findings', () => {
    const r = scanFiles(load(join(__dirname, '../examples/fake-org')));
    expect(r.coverage).toMatchObject({ apexFiles: 12, xmlFiles: 22, xmlFailed: 0, reachable: 7, findings: 8 });
    expect(r.findings[0]).toMatchObject({ class: 'ContactFinder', score: 85, level: 'critical' });
    expect(r.findings.flatMap((f) => f.issues)).toEqual(['WITH SECURITY_ENFORCED does not compile at API 67 and later']);
  }],
  ['16 scans 5,000 classes with both entry kinds in under 15 seconds', () => {
    const count = 5_000;
    const files = Array.from({ length: count }, (_, n) => cls(`Unit${n}`, `public with sharing class Unit${n} {
      public class Inner { public static void next() {} }
      ${n === 0 ? '@AuraEnabled @InvocableMethod' : ''} public static void run() {
        Unit${(n + 1) % count}.Inner.next();
        ${[2, 4, 8, 16].map((i) => `Map<Id, List<Unit${(n + i) % count}>> ref${i};`).join('\n')}
      }
    }`, 67)).flat();
    const start = performance.now();
    const r = scanFiles(files, { entry: ['aura', 'invocable'] });
    const ms = performance.now() - start;
    console.info(`5,000 classes: ${ms.toFixed(0)} ms`);
    expect(ms).toBeLessThan(15_000);
    expect(r.coverage.reachable).toBe(count);
    expect(r.findings.every((f) => f.entryKinds.length === 2 && !f.issues.length)).toBe(true);
  }],
] as const)('%s', (_name, check) => check(), 16_000);

const helper = cls('Helper', `public without sharing class Helper {
  public static Helper getInstance() { return new Helper(); }
  public void run(List<Id> ids) { delete [SELECT Id FROM Account WHERE Id IN :ids]; }
}`);

it.each([
  ['local variable', 'Helper helper = Helper.getInstance(); helper.run(ids);', ''],
  ['variable in another method', 'Helper.getInstance().run(ids);', 'static void other() { String helper; }'],
])('keeps the static factory edge despite a %s with the same name', (_label, body, other) => {
  const entry = cls('Entry', `public with sharing class Entry {
    @AuraEnabled public static void run(List<Id> ids) { ${body} }
    ${other}
  }`);
  const f = scan([...entry, ...helper]);
  expect(f.Entry.issues).toEqual([]);
  expect(f.Helper).toMatchObject({ score: 68, level: 'high', hasDml: true, path: ['Entry', 'Helper'] });
});

it('assigns one disposition to each reference across name casing, file order, and candidate presence', () => {
  for (const name of ['Helper', 'hELPER']) {
    // Supply both a plausible class reference and a shadowed receiver of the same name.
    const entry = run(`Helper helper = ${name}.getInstance(); helper.run(ids);
      Entry.run(ids); HttpRequest req = new HttpRequest(); req.getEndpoint();
      Object shadow; Shadow.work(); GhostType ghost;`);
    const parsed = parseApex(entry[0].path, 'Entry', entry[0].content, 62, true);
    const candidates = new Set(parsed.classRefs.map((ref) => ref.toLowerCase()));
    const graphCandidates = new Set(parsed.refs.map(({ name }) => name.toLowerCase()));
    expect([...candidates].sort()).toEqual(['ghosttype', 'helper']);
    for (const available of [true, false]) for (const reversed of [true, false]) {
      const files = available ? [...entry, ...helper, ...cls('Shadow', 'public class Shadow {}')] : [...entry];
      const f = scan(reversed ? files.reverse() : files);
      const named = (name: string) => f.Entry.issues.includes(missing(name));
      // Dispositions: target, own, attempted variable, platform, unknown.
      const outcomes = new Map([
        ['helper', [!!f.Helper, false, false, false, named('Helper')]],
        ['ghosttype', [!!f.GhostType, false, false, false, named('GhostType')]],
        ['entry', [false, !graphCandidates.has('entry'), false, false, named('Entry')]],
        ['shadow', [!!f.Shadow, false, !f.Shadow && graphCandidates.has('shadow'), false, named('shadow')]],
        ['httprequest', [!!f.HttpRequest, false, false, !candidates.has('httprequest') && graphCandidates.has('httprequest'), named('HttpRequest')]],
      ]);
      for (const candidate of candidates) expect(outcomes.has(candidate)).toBe(true);
      for (const [name, observed] of outcomes) {
        expect(observed.filter(Boolean), name).toHaveLength(1);
      }
      expect(!!f.Helper).toBe(available);
      expect(!!f.Shadow).toBe(available);
      expect(f.Entry.issues).toEqual(available ? [missing('GhostType')] : [missing('Helper'), missing('GhostType')]);
    }
  }
});

it.each([
  ['Helper', 'Widget helper = Widget.make(); helper.run();', ''],
  ['E', 'try {} catch (Exception e) { e.getMessage(); }', ''],
  ['Logger', 'Nebula.Logger logger; logger.debug();', ''],
  ['Logger', 'logger.debug();', 'Nebula.Logger logger'],
])('does not turn a declared receiver into an edge to %s', (target, body, params) => {
  const entry = cls('Entry', `public with sharing class Entry { @AuraEnabled public static void run(${params}) { ${body} } }`);
  const f = scan([...entry, ...cls(target, `public without sharing class ${target} { void work() { insert new Account(); } }`)]);
  expect(f[target]).toBeUndefined();
  expect(f.Entry.issues).not.toContain(missing(target));
});

it('keeps an exact spelling as a static receiver in a different method', () => {
  const local = 'static void local() { Helper Helper; Helper.run(null); }';
  const main = (body: string) => `public class Entry { ${local} @AuraEnabled public static void run() { ${body} } }`;
  const refs = (body: string) => parseApex('Entry.cls', 'Entry', main(body), 62, true).refs;
  expect(refs('').some((r) => r.name === 'Helper' && r.kind === 'static')).toBe(false);
  expect(refs('Helper.getInstance();')).toContainEqual({ name: 'Helper', kind: 'static' });
  expect(scan([...cls('Entry', main('Helper.getInstance();')), ...helper]).Helper.score).toBe(68);
});

it('does not reach same-named classes for variables across a synthetic 40-entry org', () => {
  const names = ['logger', 'helper', 'e', 'ex', 'svc', 'util', 'result', 'client'];
  const otherNames = ['Alpha', 'Bravo', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf'];
  const entries = Array.from({ length: 40 }, (_, n) => {
    const name = names[n % names.length];
    return cls(`Entry${n}`, `public class Entry${n} { @AuraEnabled public static void run() { String ${name}; ${name}.trim(); } }`, 67);
  }).flat();
  const collisions = [...names.map((n) => n[0].toUpperCase() + n.slice(1)), ...otherNames]
    .flatMap((n) => cls(n, `public without sharing class ${n} { void work() { insert new Account(); } }`));
  const r = scanFiles([...entries, ...collisions], { entry: ['aura'] });
  expect(r.coverage).toMatchObject({ apexFiles: 55, reachable: 40, findings: 40 });
  expect(r.findings.flatMap((f) => f.issues)).toEqual([]);
});

it('keeps array element types for DML targets, including whitespace and repeated dimensions', () => {
  for (const [params, local, type] of [
    ['List<Id> ids, Account[] accs', '', 'Account'],
    ['', 'Account[] accs = new Account[0];', 'Account'],
    ['', 'Account [] accs;', 'Account'],
    ['', 'Account[][] accs;', 'Account'],
    ['', 'Map<Id, Account>[] accs;', 'Map'],
  ]) {
    const content = `public with sharing class Entry {
      @AuraEnabled public static void run(${params}) { ${local} update accs; }
    }`;
    const p = parseApex('Entry.cls', 'Entry', content, 58, true);
    expect(p.classRefs).toEqual([]);
    const f = scan([...cls('Entry', content, 58), ...trigger]);
    if (type === 'Account') {
      expect(p.ops[0].objects).toEqual(['Account']);
      expect(f.Entry).toMatchObject({ score: 38, level: 'medium', issues: [] });
      expect(f['AccountGate (trigger)']).toMatchObject({ score: 45, level: 'medium' });
    } else {
      expect(p.ops[0].unresolvedTypes).toEqual(['Map']);
      expect(f['AccountGate (trigger)']).toBeUndefined();
    }
  }
});

import { parseApex, isSensitiveObject, memberOf, sanitize } from './apex';
import { arr, parseXml, str } from './xml';
import type { AgentInfo, TriggerInfo, ApexClass, EntryKind, EntryPoint, Finding, Level, Report, ScanOptions, SourceFile } from './types';

export const VERSION = '0.1.0';

const base = (p: string) => p.replace(/\\/g, '/').split('/').pop() ?? p;
const nameOf = (p: string, suffix: RegExp) => base(p).replace(suffix, '');

function collectTargets(node: any, out: { type: string; target: string }[] = []): { type: string; target: string }[] {
  if (Array.isArray(node)) { for (const x of node) collectTargets(x, out); return out; }
  if (node && typeof node === 'object') {
    if (node.invocationTarget !== undefined && node.invocationTargetType !== undefined) out.push({ type: str(node.invocationTargetType).toLowerCase(), target: str(node.invocationTarget) });
    for (const v of Object.values(node)) collectTargets(v, out);
  }
  return out;
}

interface FlowInfo { name: string; apexActions: string[]; subflows: string[]; runMode: string }

const LIMITS = [
  'Dynamic Apex (Type.forName with a computed name, reflection) is not followed. Classes reached only that way do not show up.',
  'Interface calls: every implementation of a reached interface or virtual class is treated as reachable. This can list classes the agent never runs.',
  'Triggers are listed, not followed. A trigger below API 67 runs in system mode even when the action that fired it is in user mode, so apexreach lists every such trigger on an object that reached code writes. Handler classes called from a trigger are not followed.',
  'The parser reads text, not the full Apex grammar. Rare syntax can hide a query or a call. A class with no meta file is read as an old API version.',
  'Agent Script (.agent) and API 68 AiAgentDefinition/AiAgentDefinitionVersion files are searched only for literal apex:// and flow:// targets. Structured API 68 targets are not supported. To retrieve the supported agent metadata types, use --api-version 67.0.',
  'apexreach reads the bot user name from Bot metadata. It does not read that user\'s permissions. Check the permission sets of the bot user in the org. Employee agents run as the signed-in user.',
  'An inner class with no keyword follows its own rules (API 67 and later: with sharing; older: the caller). It does not take the outer class keyword.',
  'References to classes outside the input, including managed packages, are not followed. Their behavior is unknown, not safe. In paste mode include helpers and their API versions to scan beyond the pasted entry class.',
  'A qualified reference can be misread when a local class has the same name as a namespace and mentions the foreign class in its top-level body. A missing class named like a platform type can also be suppressed.',
  'Apex-started flows are followed to Apex actions and subflows when their metadata is present. This does not check database operations implemented in flow elements.'
];

export function scanFiles(files: SourceFile[], options: ScanOptions = {}): Report {
  const warnings: string[] = [];
  const entryModes = options.entry ?? [];
  const agentDefault = options.agentType ?? 'unknown';
  const cov = { apexFiles: 0, apexParsed: 0, apexMetaFound: 0, apexMetaMissing: 0, xmlFiles: 0, xmlParsed: 0, xmlFailed: 0, genAiFunctions: 0, genAiPlugins: 0, genAiPlannerBundles: 0, bots: 0, flows: 0, entryPoints: 0, entriesUnresolved: 0, reachable: 0, findings: 0, triggers: 0 };

  const metaVersion = new Map<string, number | null>();
  const trigFiles: SourceFile[] = [];
  const trigVersion = new Map<string, number | null>();
  const clsFiles: SourceFile[] = [];
  const xml: { f: SourceFile; kind: string; doc: any }[] = [];
  const templates = new Map<string, string[]>();
  const agentScripts: SourceFile[] = [];

  for (const f of files) {
    const p = f.path.replace(/\\/g, '/');
    if (/\.cls$/i.test(p)) { clsFiles.push(f); continue; }
    if (/\.trigger$/i.test(p)) { trigFiles.push(f); continue; }
    if (/\.cls-meta\.xml$/i.test(p)) {
      cov.xmlFiles++;
      const d = parseXml(f.content);
      if (!d) { cov.xmlFailed++; metaVersion.set(nameOf(p, /\.cls-meta\.xml$/i).toLowerCase(), null); continue; }
      cov.xmlParsed++;
      const v = parseFloat(str(d.ApexClass?.apiVersion));
      metaVersion.set(nameOf(p, /\.cls-meta\.xml$/i).toLowerCase(), Number.isFinite(v) ? v : null);
      continue;
    }
    if (/\.trigger-meta\.xml$/i.test(p)) {
      cov.xmlFiles++;
      const d = parseXml(f.content);
      if (!d) { cov.xmlFailed++; continue; }
      cov.xmlParsed++;
      const v = parseFloat(str(d.ApexTrigger?.apiVersion));
      trigVersion.set(nameOf(p, /\.trigger-meta\.xml$/i).toLowerCase(), Number.isFinite(v) ? v : null);
      continue;
    }
    const kind =
      /\.genAiFunction(-meta\.xml)?$/i.test(p) ? 'genAiFunction' :
      /\.genAiPlugin(-meta\.xml)?$/i.test(p) ? 'genAiPlugin' :
      /\.genAiPlannerBundle(-meta\.xml)?$/i.test(p) ? 'genAiPlannerBundle' :
      /\.bot(-meta\.xml)?$/i.test(p) ? 'bot' :
      /\.genAiPromptTemplate(-meta\.xml)?$/i.test(p) ? 'promptTemplate' :
      /(\.agent|\.aiAuthoringBundle-meta\.xml|\.aiAgentDefinition-meta\.xml|\.aiAgentDefinitionVersion-meta\.xml)$/i.test(p) ? 'agentScript' :
      /\.flow-meta\.xml$/i.test(p) ? 'flow' : '';
    if (!kind) continue;
    if (kind === 'agentScript') { agentScripts.push(f); continue; }
    cov.xmlFiles++;
    if (kind === 'promptTemplate') { templates.set(nameOf(p, /\.genAiPromptTemplate(-meta\.xml)?$/i).toLowerCase(), [...f.content.matchAll(/apex:\/\/([A-Za-z_]\w*)/g)].map((m) => m[1])); cov.xmlParsed++; continue; }
    const d = parseXml(f.content);
    if (!d) { cov.xmlFailed++; warnings.push(`Could not parse XML: ${p}`); continue; }
    cov.xmlParsed++;
    xml.push({ f, kind, doc: d });
  }

  // Apex classes
  const classes = new Map<string, ApexClass>();
  for (const f of clsFiles) {
    cov.apexFiles++;
    const nm = nameOf(f.path, /\.cls$/i);
    const key = nm.toLowerCase();
    const hasMeta = metaVersion.has(key);
    const v = hasMeta ? metaVersion.get(key)! : null;
    if (hasMeta && v !== null) cov.apexMetaFound++; else { cov.apexMetaMissing++; warnings.push(`No readable API version for ${nm}. Read as an old version (system mode).`); }
    try { classes.set(key, parseApex(f.path, nm, f.content, v, v !== null)); cov.apexParsed++; }
    catch (e) { warnings.push(`Could not parse ${f.path}: ${(e as Error).message}`); }
  }

  // Metadata
  const flows = new Map<string, FlowInfo>();
  const functions: { name: string; type: string; target: string; planner?: string }[] = [];
  const pluginFns = new Map<string, string[]>(); // plugin -> function names
  const plannerLinks = new Map<string, { plugins: string[]; fns: string[] }>();
  const bots: { name: string; type: string; planners: string[] }[] = [];
  const agents: AgentInfo[] = [];

  for (const { f, kind, doc } of xml) {
    const p = f.path;
    if (kind === 'flow') {
      cov.flows++;
      const r = doc.Flow;
      if (r == null) continue;
      const name = nameOf(p, /\.flow-meta\.xml$/i);
      flows.set(name.toLowerCase(), {
        name,
        apexActions: arr(r.actionCalls).filter((a: any) => str(a.actionType).toLowerCase() === 'apex').map((a: any) => str(a.actionName)).filter(Boolean),
        subflows: arr(r.subflows).map((s: any) => str(s.flowName)).filter(Boolean),
        runMode: str(r.runInMode) || 'DefaultMode'
      });
    } else if (kind === 'genAiFunction') {
      cov.genAiFunctions++;
      const r = doc.GenAiFunction ?? {};
      functions.push({ name: nameOf(p, /\.genAiFunction(-meta\.xml)?$/i), type: str(r.invocationTargetType).toLowerCase(), target: str(r.invocationTarget) });
    } else if (kind === 'genAiPlugin') {
      cov.genAiPlugins++;
      const r = doc.GenAiPlugin ?? {};
      pluginFns.set(nameOf(p, /\.genAiPlugin(-meta\.xml)?$/i).toLowerCase(), arr(r.genAiFunctions).map((x: any) => str(x.functionName)).filter(Boolean));
    } else if (kind === 'genAiPlannerBundle') {
      cov.genAiPlannerBundles++;
      const r = doc.GenAiPlannerBundle ?? {};
      const pbName = nameOf(p, /\.genAiPlannerBundle(-meta\.xml)?$/i);
      for (const t of collectTargets(r)) functions.push({ name: `${pbName}`, type: t.type, target: t.target, planner: pbName });
      plannerLinks.set(pbName.toLowerCase(), {
        plugins: arr(r.genAiPlugins).map((x: any) => str(x.genAiPluginName)).filter(Boolean),
        fns: arr(r.genAiFunctions).map((x: any) => str(x.functionName)).filter(Boolean)
      });
    } else if (kind === 'bot') {
      cov.bots++;
      const r = doc.Bot ?? {};
      const planners = arr(r.botVersions).flatMap((v: any) => arr(v.conversationDefinitionPlanners).map((c: any) => str(c.genAiPlannerName))).filter(Boolean);
      const botName = nameOf(p, /\.bot(-meta\.xml)?$/i);
      const agentType = str(r.agentType);
      const t = /service/i.test(agentType) || /external/i.test(str(r.type)) ? 'service' : /employee|internal/i.test(agentType + str(r.type)) ? 'employee' : 'unknown';
      agents.push({ name: botName, label: str(r.label) || botName, type: t, botUser: str(r.botUser), agentType: agentType || str(r.type) });
      bots.push({ name: botName, type: t === 'service' ? 'ExternalCopilot' : t === 'employee' ? 'InternalCopilot' : str(r.type), planners });
    }
  }

  // Which agent type owns which function (by planner and bot)
  const fnAgentType = new Map<string, EntryKind>();
  const plannerType = new Map<string, EntryKind>();
  for (const b of bots) {
    const t: EntryKind = /external/i.test(b.type) ? 'agent-service' : /internal/i.test(b.type) ? 'agent-employee' : 'agent-unknown';
    for (const pl of b.planners) plannerType.set(pl.toLowerCase(), t);
  }
  const botTypes = new Set(agents.map((a) => a.type).filter((t) => t !== 'unknown'));
  const treeType: EntryKind | null = botTypes.size === 1 ? (botTypes.has('service') ? 'agent-service' : 'agent-employee') : null;
  const forced: EntryKind | null = agentDefault === 'service' ? 'agent-service' : agentDefault === 'employee' ? 'agent-employee' : null;
  const defType: EntryKind = forced ?? treeType ?? 'agent-unknown';
  for (const [pl, link] of plannerLinks) {
    const t = forced ?? plannerType.get(pl) ?? defType;
    for (const fn of link.fns) fnAgentType.set(fn.toLowerCase(), t);
    for (const pg of link.plugins) for (const fn of pluginFns.get(pg.toLowerCase()) ?? []) fnAgentType.set(fn.toLowerCase(), t);
  }

  const entries: EntryPoint[] = [];
  const unresolved: Report['unresolvedEntries'] = [];
  const addEntry = (e: EntryPoint) => entries.push(e);

  // flow reachability: flow name -> apex classes (follows subflows)
  const flowApex = (flowName: string, seen = new Set<string>(), missing?: Set<string>): { cls: string; via: string[] }[] => {
    const k = flowName.toLowerCase();
    if (seen.has(k)) return [];
    seen.add(k);
    const fl = flows.get(k);
    if (!fl) { missing?.add(flowName); return []; }
    const out = fl.apexActions.map((c) => ({ cls: c, via: [`flow:${fl.name}${fl.runMode !== 'DefaultMode' ? ` (${fl.runMode})` : ''}`] }));
    for (const s of fl.subflows) for (const x of flowApex(s, seen, missing)) out.push({ cls: x.cls, via: [`flow:${fl.name}`, ...x.via] });
    return out;
  };

  for (const fn of functions) {
    const botByPlanner = fn.planner ? agents.find((a) => a.name.toLowerCase() === fn.planner!.toLowerCase().replace(/_v\d+$/, '')) : undefined;
    const botT: EntryKind | null = botByPlanner && botByPlanner.type !== 'unknown' ? (botByPlanner.type === 'service' ? 'agent-service' : 'agent-employee') : null;
    const t = forced ?? botT ?? plannerType.get((fn.planner ?? '').toLowerCase()) ?? fnAgentType.get(fn.name.toLowerCase()) ?? defType;
    if (fn.type === 'apex') {
      addEntry({ kind: t, source: `${fn.planner ? 'GenAiPlannerBundle' : 'GenAiFunction'}:${fn.name}`, target: fn.target, via: [] });
    } else if (fn.type === 'flow') {
      const hits = flowApex(fn.target);
      if (!flows.has(fn.target.toLowerCase())) unresolved.push({ source: `${fn.planner ? 'GenAiPlannerBundle' : 'GenAiFunction'}:${fn.name}`, target: fn.target, reason: 'Flow not in the source tree' });
      for (const h of hits) addEntry({ kind: t, source: `${fn.planner ? 'GenAiPlannerBundle' : 'GenAiFunction'}:${fn.name}`, target: h.cls, via: h.via });
    } else if (fn.type === 'generatepromptresponse') {
      const cl = templates.get(fn.target.toLowerCase());
      if (!cl) unresolved.push({ source: `${fn.planner ? 'GenAiPlannerBundle' : 'GenAiFunction'}:${fn.name}`, target: fn.target, reason: 'Prompt template not in the source tree (retrieve GenAiPromptTemplate). It can ground on Apex' });
      else for (const c of cl) addEntry({ kind: t, source: `${fn.planner ? 'GenAiPlannerBundle' : 'GenAiFunction'}:${fn.name} > prompt:${fn.target}`, target: c, via: [`prompt:${fn.target}`] });
    } else {
      unresolved.push({ source: `${fn.planner ? 'GenAiPlannerBundle' : 'GenAiFunction'}:${fn.name}`, target: fn.target, reason: `invocationTargetType "${fn.type || 'empty'}" has no Apex to follow` });
    }
  }

  // Agent Script and API 68 agent definitions: literal URI targets only
  for (const f of agentScripts) {
    cov.xmlFiles++; cov.xmlParsed++;
    const nm = f.path.replace(/\\/g, '/').split('/').pop()!.split('.')[0];
    const bot = agents.find((a) => a.name.toLowerCase() === nm.toLowerCase());
    const t: EntryKind = forced ? forced : bot && bot.type !== 'unknown' ? (bot.type === 'service' ? 'agent-service' : 'agent-employee') : /EmployeeAgent/i.test(f.content) ? 'agent-employee' : /ServiceAgent/i.test(f.content) ? 'agent-service' : defType;
    for (const m of f.content.matchAll(/apex:\/\/([A-Za-z_]\w*)/g)) addEntry({ kind: t, source: `agent:${nm}`, target: m[1], via: [] });
    for (const m of f.content.matchAll(/flow:\/\/([A-Za-z_]\w*)/g)) for (const h of flowApex(m[1])) addEntry({ kind: t, source: `agent:${nm}`, target: h.cls, via: h.via });
  }

  for (const c of classes.values()) {
    if (c.isTest && !options.includeTests) continue;
    if (entryModes.includes('invocable') && c.annotations.invocable) addEntry({ kind: 'invocable', source: `@InvocableMethod:${c.name}`, target: c.name, via: [] });
    if (entryModes.includes('rest') && c.annotations.rest) addEntry({ kind: 'rest', source: `@RestResource:${c.annotations.restUrl ?? c.name}`, target: c.name, via: [] });
    if (entryModes.includes('aura') && c.annotations.aura) addEntry({ kind: 'aura', source: `@AuraEnabled:${c.name}`, target: c.name, via: [] });
  }

  // resolve targets (a GenAiFunction target for apex may be "Class" or "Class.method")
  const resolved: (EntryPoint & { cls: ApexClass })[] = [];
  const seenEntry = new Set<string>();
  for (const e of entries) {
    const ek = `${e.kind}|${e.target.toLowerCase()}|${e.via.join('>')}`;
    if (seenEntry.has(ek)) continue; seenEntry.add(ek);
    const nm = e.target.split('.')[0].toLowerCase();
    const c = classes.get(nm);
    if (!c) { unresolved.push({ source: e.source, target: e.target, reason: 'Apex class not in the source tree' }); continue; }
    resolved.push({ ...e, cls: c });
  }
  cov.entryPoints = resolved.length;
  cov.entriesUnresolved = unresolved.length;
  if (!entries.some((e) => e.kind.startsWith('agent-')) && !entryModes.length) warnings.push('No agent metadata found. Re-run with --entry invocable,rest to scan the classes that agents or APIs can call.');
  if (!entries.length) warnings.push('No entry points found. Retrieve GenAiFunction, GenAiPlugin, GenAiPlannerBundle and Flow metadata, or pass --entry invocable,rest,aura.');

  // call graph: class -> edges
  // null is a self reference; undefined is unknown. Always return the input key, not the declared name.
  const resolveRef = (from: string, raw: string): string | null | undefined => {
    const key = raw.replace(/\s+/g, '').toLowerCase();
    if (classes.has(key)) return key === from ? null : key;
    const [root, part] = key.split('.');
    const outer = classes.get(root);
    if (outer && memberOf(outer, part)) return root === from ? null : root;
  };
  const implementers = new Map<string, string[]>();
  for (const [from, c] of classes) {
    for (const i of [...c.implementsNames, ...(c.extendsName ? [c.extendsName] : [])]) {
      const target = resolveRef(from, i);
      if (target) (implementers.get(target) ?? implementers.set(target, []).get(target)!).push(from);
    }
  }
  for (const targets of implementers.values()) targets.sort();
  const flowIssues = new Map<ApexClass, Set<string>>();
  type Edge = { to: string; kind: string; via?: string[] };
  const edgeCache = new Map<string, Edge[]>();
  const edges = (from: string): Edge[] => {
    const existing = edgeCache.get(from);
    if (existing) return existing;
    const c = classes.get(from)!;
    const out: Edge[] = [];
    const add = (raw: string, kind: string) => {
      const to = resolveRef(from, raw);
      if (to) out.push({ to, kind });
    };
    // Includes ambiguous call receivers. Only a scanned class can turn one into an edge.
    for (const r of c.refs) add(r.name, r.kind);
    if (c.extendsName) add(c.extendsName, 'extends');
    for (const i of c.implementsNames) add(i, 'implements');
    for (const impl of implementers.get(from) ?? []) out.push({ to: impl, kind: 'implementation' });
    const missing = new Set<string>();
    for (const flow of c.flowRefs ?? []) {
      if (!flow) { missing.add('with an unresolved name'); continue; }
      for (const { cls, via } of flowApex(flow, new Set(), missing)) {
        const to = cls.toLowerCase();
        const target = classes.get(to);
        if (!target || (target.isTest && !options.includeTests)) missing.add(`${flow} (Apex action ${cls})`);
        else out.push({ to, kind: 'flow', via });
      }
    }
    if (missing.size) flowIssues.set(c, missing);
    edgeCache.set(from, out);
    return out;
  };

  // BFS per entry kind. Stabilize equally distant paths against file-order changes.
  interface Reach { kinds: Set<EntryKind>; path: string[]; callers: Set<string>; flowModes: Set<string>; viaDynamic: boolean }
  const reach = new Map<string, Reach>();
  const queue: { key: string; path: string[]; kind: EntryKind }[] = [];
  const addFlowModes = (r: Reach, via: string[]) => {
    for (const v of via) { const m = /\((\w+)\)$/.exec(v); if (m) r.flowModes.add(m[1]); }
  };
  for (const e of [...resolved].sort((a, b) => a.via.length - b.via.length
    || a.target.localeCompare(b.target) || a.kind.localeCompare(b.kind) || a.via.join('>').localeCompare(b.via.join('>')))) {
    const key = e.target.split('.')[0].toLowerCase();
    const path = [...e.via, e.cls.name];
    queue.push({ key, path, kind: e.kind });
    const r = reach.get(key) ?? { kinds: new Set(), path, callers: new Set(), flowModes: new Set(), viaDynamic: false };
    addFlowModes(r, e.via);
    reach.set(key, r);
  }
  // An invocable class that a flow calls takes that flow's run mode, even when the flow is not agent-linked.
  const flowModeFor = new Map<string, Set<string>>();
  for (const fl of flows.values()) for (const a of fl.apexActions) { const k = a.toLowerCase(); (flowModeFor.get(k) ?? flowModeFor.set(k, new Set()).get(k)!).add(fl.runMode); }
  for (const e of resolved) if (e.kind === 'invocable') { const key = e.target.split('.')[0].toLowerCase(); for (const m of flowModeFor.get(key) ?? []) reach.get(key)!.flowModes.add(m); }
  const visited = new Set<string>();
  const flowEntries = new Set<string>();
  for (let head = 0; head < queue.length; head++) {
    const { key, path, kind } = queue[head];
    const vk = key + '|' + kind;
    const r = reach.get(key)!;
    r.kinds.add(kind);
    if (visited.has(vk)) continue;
    visited.add(vk);
    for (const edge of edges(key)) {
      const nextPath = [...path, ...(edge.via ?? []), classes.get(edge.to)!.name];
      const nr = reach.get(edge.to) ?? { kinds: new Set(), path: nextPath, callers: new Set(), flowModes: new Set(), viaDynamic: false };
      nr.callers.add(key);
      if (edge.kind === 'dynamic' || edge.kind === 'implementation') nr.viaDynamic = true;
      if (edge.via) {
        flowEntries.add(edge.to);
        addFlowModes(nr, edge.via);
      }
      reach.set(edge.to, nr);
      queue.push({ key: edge.to, path: nextPath, kind });
    }
  }
  cov.reachable = reach.size;

  // effective sharing by fixed point: inherited and omitted take the worst of their callers
  type S = 'with' | 'without';
  const eff = new Map<string, S>();
  const directKinds = new Map<string, Set<EntryKind>>();
  for (const e of resolved) {
    const key = e.target.split('.')[0].toLowerCase();
    if (!directKinds.has(key)) directKinds.set(key, new Set());
    directKinds.get(key)!.add(e.kind);
  }
  const worst = (a?: S, b?: S): S | undefined => a === 'without' || b === 'without' ? 'without' : a ?? b;
  const fixed = new Set<string>();
  for (const [key, r] of reach) {
    const c = classes.get(key)!;
    const kinds = directKinds.get(key);
    const flowEntry = flowEntries.has(key);
    if (c.sharing === 'with' || c.sharing === 'without') {
      fixed.add(key);
      eff.set(key, c.sharing);
    } else if (c.sharing === 'omitted' && c.apiVersion !== null && c.apiVersion >= 67) {
      fixed.add(key);
      eff.set(key, 'with');
    } else if (kinds || flowEntry) {
      const flowWithout = r.flowModes.has('SystemModeWithoutSharing');
      const entryWithout = c.sharing === 'omitted' && (flowEntry || [...(kinds ?? [])].some((k) => k !== 'aura'));
      eff.set(key, entryWithout || (flowWithout && (flowEntry || c.sharing === 'inherited')) ? 'without' : 'with');
    } else if (c.sharing === 'omitted') {
      // An old no-keyword non-entry class takes with sharing from a v67+ ancestor.
      const seen = new Set([key]);
      let from = key;
      let parent = c.extendsName;
      while (parent) {
        const target = resolveRef(from, parent);
        if (!target || seen.has(target)) break;
        const ancestor = classes.get(target)!;
        if (ancestor.apiVersion !== null && ancestor.apiVersion >= 67) { fixed.add(key); eff.set(key, 'with'); break; }
        seen.add(target);
        from = target;
        parent = ancestor.extendsName;
      }
    }
  }
  for (let pass = 0; pass < 2 * reach.size + 2; pass++) {
    let changed = false;
    for (const [key, r] of reach) {
      if (fixed.has(key)) continue;
      let v = eff.get(key);
      for (const caller of r.callers) v = worst(v, eff.get(caller));
      if (v && eff.get(key) !== v) { eff.set(key, v); changed = true; }
    }
    if (!changed) break;
  }

  const findings: Finding[] = [];
  for (const [key, r] of reach) {
    const c = classes.get(key)!;
    if (c.isTest && !options.includeTests) continue;
    const unscanned = [...new Map(c.classRefs.filter((name) => {
      const target = resolveRef(key, name);
      return target === undefined || (target !== null && classes.get(target)!.isTest && !options.includeTests);
    }).map((name) => [name.toLowerCase(), name])).values()];
    const f = score(c, r, eff.get(key) ?? 'unknown', unscanned, flowIssues.get(c), directKinds.get(key)?.has('aura') ?? false);
    findings.push(f);
  }
  // Triggers: parsed here, listed when below API 67 and on an object that reached code writes.
  const triggers: TriggerInfo[] = [];
  for (const f of trigFiles) {
    const nm = nameOf(f.path, /\.trigger$/i);
    const m = /trigger\s+(\w+)\s+on\s+(\w+)/i.exec(sanitize(f.content));
    if (!m) { warnings.push(`Could not read trigger header: ${f.path}`); continue; }
    triggers.push({ name: m[1] || nm, object: m[2], apiVersion: trigVersion.get(nm.toLowerCase()) ?? null, file: f.path });
  }
  cov.triggers = triggers.length;
  const writers = new Map<string, Finding[]>();
  for (const fd of findings) for (const o of fd.ops) if (o.kind.includes('(write)')) for (const ob of o.objects) { const k = ob.toLowerCase(); (writers.get(k) ?? writers.set(k, []).get(k)!).push(fd); }
  for (const t of triggers) {
    const ws = writers.get(t.object.toLowerCase());
    if (!ws) continue;
    const v = t.apiVersion;
    const old = v === null || v < 67;
    const wf = ws[0];
    const kinds = [...new Set(ws.flatMap((w) => w.entryKinds))];
    const svc = kinds.includes('agent-service');
    const sc = old ? (svc ? 60 : 45) : 5;
    findings.push({
      class: t.name + ' (trigger)', file: t.file, apiVersion: v, score: sc, level: levelOf(sc), entryKinds: kinds, path: [...wf.path, t.name],
      sharingDeclared: 'omitted', sharingEffective: old ? 'without' : 'unknown', dbMode: old ? 'system' : 'none', effective: old ? 'trigger below API 67: system mode' : 'trigger at API 67 or later: user mode',
      hasDml: true, objects: [t.object], unresolvedTypes: [], sensitive: [], inputBound: [],
      reasons: old ? [`Trigger on ${t.object} runs in system mode (API ${v ?? 'unknown'}). It escalates a user-mode action: ${ws.map((w) => w.class).join(', ')} write${ws.length > 1 ? '' : 's'} ${t.object}.`] : [`Trigger on ${t.object} at API ${v}: statements run in user mode. Plain SOQL and DML are limited by the running user. WITH SYSTEM_MODE in the trigger would bypass.`],
      issues: v === null ? ['No API version found for this trigger. Treated as below 67.'] : [],
      fix: old ? `Raise the trigger API version to 67 and re-test, or keep it and write down that it runs in system mode. Check what it reads and writes on ${t.object}.` : 'No change needed. Check that the running user has access to what the trigger reads and writes.',
      limits: [], ops: []
    });
  }
  findings.sort((a, b) => b.score - a.score || a.class.localeCompare(b.class));
  

  cov.findings = findings.length;
  return { tool: 'apexreach', version: VERSION, entryModes, agentTypeDefault: agentDefault, agents, coverage: cov, entries: resolved.map(({ cls: _c, ...e }) => e), unresolvedEntries: unresolved, findings, warnings, limits: LIMITS };
}

const levelOf = (n: number): Level => n >= 75 ? 'critical' : n >= 55 ? 'high' : n >= 35 ? 'medium' : n >= 15 ? 'low' : 'info';
export const LEVELS: Level[] = ['info', 'low', 'medium', 'high', 'critical'];

function score(c: ApexClass, r: { kinds: Set<EntryKind>; path: string[]; viaDynamic: boolean }, sharingIn: 'with' | 'without' | 'unknown', unscanned: string[], missingFlows: Set<string> | undefined, auraEntry: boolean): Finding {
  let sharing: 'with' | 'without' | 'unknown' = sharingIn;
  const reasons: string[] = [];
  const issues: string[] = [];
  const kinds = [...r.kinds];
  const v = c.apiVersion;
  const v67 = v !== null && v >= 67;
  let s = 0;
  const entryScore = (k: EntryKind) => k === 'agent-service' ? 30 : k === 'agent-unknown' ? 25 : k === 'agent-employee' ? 18 : 10;
  const top = kinds.sort((a, b) => entryScore(b) - entryScore(a))[0];
  s += entryScore(top);
  reasons.push(top === 'agent-service' ? 'Reachable from a service agent (runs as the agent user for every customer)' : top === 'agent-employee' ? 'Reachable from an employee agent (runs as the signed-in user)' : top === 'agent-unknown' ? 'Reachable from an agent of unknown type (pass --agent-type to set it)' : `Reachable through ${top === 'rest' ? '@RestResource' : top === 'aura' ? '@AuraEnabled' : '@InvocableMethod'}`);
  if (r.path.length > 3) s -= 3;

  const innerWithout = c.ops.filter((o) => o.inClass !== c.name && c.innerSharing[o.inClass] === 'without' && o.effective === 'system');
  if (sharing === 'with' && innerWithout.length) { sharing = 'without'; reasons.push(`Inner class ${innerWithout[0].inClass} is without sharing and runs system-mode statements`); }
  const sysOpsEarly = c.ops.some((o) => o.effective === 'system');
  const sharingMatters = sharing === 'without' && (!v67 || sysOpsEarly);
  if (sharing === 'without' && !sharingMatters) reasons.push('Without sharing, but at API 67 plain statements run in user mode, so the keyword does not bypass sharing');
  if (sharingMatters) {
    s += 20;
    if (c.sharing === 'without') reasons.push('Declared without sharing');
    else if (sharingIn === 'without') reasons.push(`Runs without sharing through ${c.sharing === 'inherited' ? 'an inherited context' : 'a caller or entry context with no sharing keyword'}`);
  }
  if (sharing === 'unknown') { s += 8; reasons.push('Sharing could not be resolved'); }

  const ops = c.ops;
  const sysOps = ops.filter((o) => o.effective === 'system');
  const hasDml = ops.some((o) => o.write);
  const sysWrite = sysOps.some((o) => o.write);
  if (sysWrite) { s += 20; reasons.push('Writes in system mode (object and field permissions skipped)'); }
  else if (sysOps.some((o) => !o.stripped)) { s += 10; reasons.push('Reads in system mode (object and field permissions skipped)'); }
  else if (sysOps.length) { s += 4; reasons.push('System mode reads covered in part by stripInaccessible'); }
  if (!v67 && c.sharing === 'omitted' && auraEntry) {
    reasons.push(`An @AuraEnabled entry with no sharing keyword uses with sharing. ${sharing === 'without' ? 'Other reachable paths can still run without sharing. ' : ''}${sysOps.length ? 'The system-mode statements still skip object and field permissions.' : 'Sharing alone does not enforce object and field permissions.'}`);
  }

  const objects = [...new Set(ops.flatMap((o) => o.objects))];
  const sensObjects = objects.filter(isSensitiveObject);
  const fieldHints = [...new Set(ops.flatMap((o) => o.sensitiveFields))];
  const sensitive = [...sensObjects, ...fieldHints.map((x) => `field:${x}`)];
  if (sysOps.length || sharingMatters) {
    if (fieldHints.length) { s += 15; reasons.push(`Touches sensitive-looking fields (${fieldHints.slice(0, 4).join(', ')})`); }
    else if (sensObjects.length) { s += 8; reasons.push(`Touches sensitive objects (${sensObjects.slice(0, 4).join(', ')})`); }
  }
  const inputBound = [...new Set(ops.flatMap((o) => o.inputBound))];
  if (inputBound.length && (sysOps.length || sharingMatters)) { s += 10; reasons.push(`Query filter takes caller input (${inputBound.slice(0, 3).join(', ')})`); }

  const seOps = ops.filter((o) => o.declared === 'security-enforced');
  if (seOps.length && v67) { s += 30; issues.push('WITH SECURITY_ENFORCED does not compile at API 67 and later'); reasons.push('WITH SECURITY_ENFORCED at API 67 (compile error)'); }
  else if (seOps.length) { reasons.push('Uses WITH SECURITY_ENFORCED (field checks, no polymorphic fields, stops at first error)'); s += 3; }

  if (c.partial && v === null) issues.push('No API version found. Treated as an old version.');
  if (r.viaDynamic) issues.push('Reached through an interface or virtual class. The agent may never run this class.');
  if (c.dynamicTypeRefs.length) issues.push(`Dynamic type lookup in this class (${c.dynamicTypeRefs[0]}). Reach beyond it is not followed.`);
  for (const name of unscanned) issues.push(`Calls into ${name}, not scanned: unknown, not safe.`);
  for (const name of missingFlows ?? []) issues.push(`Starts flow ${name}, not followed: unknown, not safe`);

  const unknown = unscanned.length > 0 || !!missingFlows?.size;
  // An unresolved call is not a clean info finding, even when no local DB work was detected.
  if (!ops.length && unknown) s = Math.max(s, 15);
  s = Math.max(0, Math.min(100, s));
  let level = levelOf(s);
  if (seOps.length && v67 && LEVELS.indexOf(level) < LEVELS.indexOf('medium')) level = 'medium';

  const dbModes = new Set(ops.map((o) => o.effective === 'security-enforced' ? 'user' : o.effective));
  const dbMode: Finding['dbMode'] = !ops.length ? 'none' : dbModes.size > 1 ? 'mixed' : dbModes.has('system') ? 'system' : 'user';
  const effective = `${dbMode === 'none' ? (unknown || c.flowRefs?.length ? 'DB access unknown beyond this class' : 'no DB access') : dbMode === 'mixed' ? 'mixed user and system mode' : dbMode + ' mode'}, ${sharing === 'unknown' ? 'sharing unresolved' : sharing + ' sharing'}`;

  // fix text
  const fixes: string[] = [];
  if (sharing === 'without' && c.sharing === 'without' && !sharingMatters) fixes.push('Remove `without sharing` or change it to `with sharing`. At API 67 it does not bypass sharing for plain statements, but it hides intent.');
  else if (sharingMatters && c.sharing === 'without') fixes.push('Change `without sharing` to `with sharing`. If one query must see all rows, put it in a small inner class marked `without sharing` and document why.');
  else if (sharingMatters && sharingIn === 'without' && (c.sharing === 'inherited' || c.sharing === 'omitted')) fixes.push('Set `with sharing` on the class. A caller or entry context runs it without sharing.');
  else if (sharingMatters && innerWithout.length) fixes.push(`Review \`without sharing\` on the inner class ${innerWithout[0].inClass}. The outer sharing keyword does not apply to it.`);
  if (seOps.length && v67) fixes.push('Replace `WITH SECURITY_ENFORCED` with `WITH USER_MODE`. The class cannot be saved at API 67 until you do.');
  const sysDefault = sysOps.filter((o) => o.declared === 'default');
  if (sysDefault.length && !v67) fixes.push('Add `WITH USER_MODE` to each query, `as user` to each DML statement (or `AccessLevel.USER_MODE` to Database calls). Or raise the class API version to 67, which makes this the default.');
  const explicitSys = sysOps.filter((o) => o.declared === 'system');
  if (explicitSys.length) fixes.push('Keep `WITH SYSTEM_MODE` only where the agent user must see more than its own access. Narrow the query, filter by the caller record, and write down why.');
  if (!v67 && v !== null && sysDefault.length) fixes.push('If you raise the version to 67, check first: (1) the agent user permission set grants read on every object and field the class uses, (2) tests run with System.runAs(agentUser), (3) queries that need system access carry `WITH SYSTEM_MODE`, (4) no `WITH SECURITY_ENFORCED` is left, (5) callers that relied on the old sharing default, (6) test classes also run in user mode at 67: inserts of test data can fail on field access until you use `insert as system` or run the setup as a user with access.');
  if (!v67 && v !== null && !sysDefault.length && fixes.length) fixes.push('Raising the class API version to 67 also makes an omitted sharing keyword mean `with sharing`.');
  if (unscanned.length) fixes.push('Include or review the missing classes before deciding that no change is needed.');
  if (missingFlows?.size) fixes.push('Include or review the missing flow targets before deciding that no change is needed.');
  else if (c.flowRefs?.length) fixes.push('Review database operations in the flow itself; only its Apex actions were scanned.');
  if (v67 && !fixes.length && ops.length) fixes.push('No change needed. Check that the agent user permission set grants read on the objects and fields used. User mode now filters what it cannot see.');
  if (v67 && !fixes.length && !ops.length) fixes.push('No database access in this class. Nothing to change.');
  if (!fixes.length) fixes.push(ops.length ? 'Review the listed statements.' : 'No database access in this class. Nothing to change.');

  return {
    class: c.name, file: c.file, apiVersion: v, score: s, level, entryKinds: kinds, path: r.path,
    sharingDeclared: c.sharing, sharingEffective: sharing, dbMode, effective, hasDml, objects, unresolvedTypes: [...new Set(ops.flatMap((o) => o.unresolvedTypes))], sensitive, inputBound, reasons, issues,
    fix: fixes.join(' '), limits: [],
    ops: ops.map((o) => ({ line: o.line, kind: o.kind + (o.write ? ' (write)' : ''), declared: o.declared, effective: o.effective, objects: o.objects, text: o.text }))
  };
}

import type { ApexClass, ApexOp, Sharing } from './types';

/** Blank comments and string contents. Output has the same length as the input, so offsets match. */
export function sanitize(src: string): string {
  const out: string[] = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '/') { while (i < n && src[i] !== '\n') { out.push(' '); i++; } continue; }
    if (c === '/' && d === '*') {
      out.push(' ', ' '); i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) { out.push(src[i] === '\n' ? '\n' : ' '); i++; }
      if (i < n) { out.push(' ', ' '); i += 2; }
      continue;
    }
    if (c === "'") {
      out.push("'"); i++;
      while (i < n && src[i] !== "'" && src[i] !== '\n') {
        if (src[i] === '\\' && i + 1 < n) { out.push(' ', ' '); i += 2; continue; }
        out.push(' '); i++;
      }
      if (i < n && src[i] === "'") { out.push("'"); i++; }
      continue;
    }
    out.push(c); i++;
  }
  return out.join('');
}

/** Index of the first item that does not precede the offset. */
function lowerBound<T>(items: T[], offset: number, position: (item: T) => number): number {
  let lo = 0, hi = items.length;
  while (lo < hi) {
    const mid = lo + Math.floor((hi - lo) / 2);
    if (position(items[mid]) < offset) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function matchBrace(code: string, open: number): number {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if (code[i] === '{') depth++;
    else if (code[i] === '}') { depth--; if (depth === 0) return i; }
  }
  return code.length - 1;
}

function sharingOf(mods: string): Sharing {
  const m = mods.toLowerCase();
  if (/\bwithout\s+sharing\b/.test(m)) return 'without';
  if (/\binherited\s+sharing\b/.test(m)) return 'inherited';
  if (/\bwith\s+sharing\b/.test(m)) return 'with';
  return 'omitted';
}

const SENSITIVE_FIELD = /\b(ssn|social_?security\w*|tax_?id|dob|birth_?date|date_?of_?birth|salary|compensation|income|phone|mobile\w*|email|passport\w*|national_?id|license_?number|medical\w*|diagnos\w*|health\w*|patient\w*|credit_?card\w*|card_?number|bank_?account\w*|iban|password\w*|secret\w*|token\w*|address|mailing\w*|billing\w*)\b/gi;
const SENSITIVE_STD = /^(contact|account|case|opportunity|user|lead|person\w*|order|contract|quote|asset|campaignmember)$/i;
const PII_OBJECT_NAME = /(patient|member|claim|employee|customer|applicant|beneficiar|subscriber|payment|invoice|health|medical|account|contact|person|case)/i;

const STD_OBJECTS = new Set(('account contact lead opportunity case user task event campaign campaignmember contract order orderitem product2 pricebook2 pricebookentry asset quote quotelineitem opportunitylineitem opportunitycontactrole opportunityteammember accountteammember accountcontactrole contentversion contentdocument contentdocumentlink attachment note emailmessage feeditem feedcomment casecomment solution group groupmember profile permissionset permissionsetassignment recordtype document folder user userrole organization contactpointemail contactpointphone contactpointaddress individual leadstatus opportunitystage casestatus partner entitlement serviceappointment workorder workorderlineitem workorderlineitem asset assetrelationship campaigninfluence event eventrelation taskrelation approval processinstance processinstancestep processinstanceworkitem contentnote contentfolder knowledgearticle scorecard servicecontract contractlineitem location product2 productitem productrequest timesheet lineitem emailtemplate brandtemplate network networkmember topic topicassignment collaborationgroup collaborationgroupmember apexclass apextrigger setupentityaccess objectpermissions fieldpermissions loginhistory auditrailevent cronjobdetail crontrigger asyncapexjob apexlog reportfeed dashboard report').split(' '));
const SOBJECT_SUFFIX = /__(c|share|mdt|e|b|x|history|feed|tag|ka|kav|ChangeEvent)$/i;
/** True when the name is a standard sObject we know, or a custom object style name. */
export function isKnownSObject(n: string): boolean {
  const b = n.includes('.') ? n.split('.').pop()! : n;
  return STD_OBJECTS.has(b.toLowerCase()) || SOBJECT_SUFFIX.test(b) || /(share|history|feed)$/i.test(b) && STD_OBJECTS.has(b.toLowerCase().replace(/(share|history|feed)$/, ''));
}

export function isSensitiveObject(o: string): boolean {
  const base = o.replace(/__c$|__x$|__mdt$/i, '');
  return SENSITIVE_STD.test(o) || (/__c$/i.test(o) && PII_OBJECT_NAME.test(base));
}

const KW = new Set(['if', 'for', 'while', 'switch', 'return', 'new', 'catch', 'when', 'else', 'try', 'do', 'this', 'super', 'null', 'true', 'false', 'void', 'static', 'public', 'private', 'global', 'class', 'instanceof', 'throw', 'final', 'transient', 'insert', 'update', 'delete', 'upsert', 'undelete', 'merge']);
const PLATFORM_TYPES = new Set(('system database schema test security accesstype accesslevel sobjectaccessdecision type userinfo apexpages apex assert limits math encodingutil crypto json jsonparser jsongenerator jsonserdes url datetime date time string boolean decimal integer long double blob id object sobject list set map iterable iterator exception dmlexception queryexception nullpointerexception messaging cache flow auth connectapi visualforce site network restcontext restrequest restresponse pattern matcher label featuremanagement search trigger selectable comparable batchable queueable schedulable').split(' '));
for (const name of 'http httprequest httpresponse eventbus approval savepoint continuation queueablecontext schedulablecontext finalizer finalizercontext callable request sobjecttype sobjectfield describesobjectresult describefieldresult logginglevel'.split(' ')) PLATFORM_TYPES.add(name);

const IDENT = /[A-Za-z_]\w*/y;
const TYPE_NAME = /[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*/y;
const WS = /\s*/y;
function at(re: RegExp, code: string, index: number): RegExpExecArray | null {
  re.lastIndex = index;
  return re.exec(code);
}
const skipSpace = (code: string, index: number) => index + at(WS, code, index)![0].length;

/** Return the offset just after the balanced generic, or reject it. */
function genericEnd(code: string, open: number): number | null {
  let depth = 1;
  for (let i = open + 1; i < code.length && i - open < 1000; i++) {
    const c = code[i];
    if (c === '<') depth++;
    else if (c === '>') { if (--depth === 0) return i + 1; }
    else if (!/[\w.,\s]/.test(c)) return null;
  }
  return null;
}

function readDecl(code: string, index: number) {
  const base = at(TYPE_NAME, code, index)?.[0];
  if (!base || KW.has(base.toLowerCase())) return;
  const typeEnd = index + base.length;
  let pos = skipSpace(code, typeEnd);
  let args: string | undefined;
  const argsStart = pos + 1;
  if (code[pos] === '<') {
    const end = genericEnd(code, pos);
    if (end === null) return;
    args = code.slice(argsStart, end - 1);
    pos = skipSpace(code, end);
  }
  let array = false;
  while (code[pos] === '[') {
    const close = skipSpace(code, pos + 1);
    if (code[close] !== ']') return;
    array = true;
    pos = skipSpace(code, close + 1);
  }
  if (args === undefined && !array && pos === typeEnd) return;
  const name = at(IDENT, code, pos)?.[0];
  if (!name) return;
  const end = pos + name.length;
  const next = code[skipSpace(code, end)];
  if (!next || !'=;,):'.includes(next)) return;
  const generic = args?.trim();
  const types = [{ name: base, index }];
  if (args) for (const m of args.matchAll(/[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*/g)) {
    types.push({ name: m[0], index: argsStart + m.index });
  }
  return { end, name, element: !array && generic && /^[\w.]+$/.test(generic) ? generic : base, types };
}

export function memberOf(cls: Pick<ApexClass, 'memberNames'>, part: string | undefined): boolean {
  return part !== undefined && !!cls.memberNames?.includes(part);
}

type DeclSite = { name: string; index: number };
type Span = { start: number; end: number };

/** Resolve the lexical lifetime of exact-case receiver declarations in sanitized code. */
function receiverScopes(code: string, sites: DeclSite[], classBodies: Set<number>): Map<string, Span[]> {
  const scopes = new Map<string, Span[]>();
  if (!sites.length) return scopes;
  const scopesByBrace = new Map<number, Span>();
  const braces: Span[] = [];
  const parens: Span[] = [];
  const bindings: { site: DeclSite; brace?: Span; paren?: Span }[] = [];
  let next = 0;
  for (let i = 0; i < code.length; i++) {
    if (sites[next]?.index === i) {
      const brace = braces.at(-1);
      const paren = parens.at(-1);
      bindings.push({ site: sites[next++], brace, paren: paren && paren.start > (brace?.start ?? -1) ? paren : undefined });
    }
    if (code[i] === '{') {
      const scope = { start: i, end: code.length };
      braces.push(scope);
      scopesByBrace.set(i, scope);
    } else if (code[i] === '}') {
      const scope = braces.pop();
      if (scope) scope.end = i;
    } else if (code[i] === '(') {
      parens.push({ start: i, end: code.length });
    } else if (code[i] === ')') {
      const scope = parens.pop();
      if (scope) scope.end = i;
    }
  }
  for (const { site, brace, paren } of bindings) {
    let scope: Span;
    if (paren) {
      // Method and catch parameters (and braced loop variables) belong to the following body.
      if (/\b(?:if|while|switch)\s*$/i.test(code.slice(Math.max(0, paren.start - 20), paren.start))) continue;
      const body = scopesByBrace.get(skipSpace(code, paren.end + 1));
      if (!body) continue;
      scope = body;
    } else if (brace) {
      scope = { start: classBodies.has(brace.start) ? brace.start : site.index, end: brace.end };
    } else continue;
    (scopes.get(site.name) ?? scopes.set(site.name, []).get(site.name)!).push(scope);
  }
  return scopes;
}

interface HeaderRef { name: string; index: number }
interface ClassRegion { name: string; start: number; bodyStart: number; end: number; sharing: Sharing; parent: number; isInterface: boolean; extendsName: string | null; implementsNames: string[]; headerRefs: HeaderRef[]; mods: string }

function findRegions(code: string): ClassRegion[] {
  const regions: ClassRegion[] = [];
  const re = /\b(class|interface|enum)\s+([A-Za-z_]\w*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code))) {
    if (code[m.index - 1] === '.') continue;
    let b = m.index - 1;
    while (b >= 0 && !';{}'.includes(code[b])) b--;
    const mods = code.slice(b + 1, m.index);
    if (/[=()]/.test(mods.replace(/@\w+\s*\([^)]*\)/g, ''))) continue; // not a declaration
    const open = code.indexOf('{', m.index);
    if (open < 0) continue;
    const headerStart = m.index + m[0].length;
    const header = code.slice(headerStart, open);
    const ext = /\bextends\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/i.exec(header);
    const imp = /\bimplements\s+/i.exec(header);
    const headerRefs: HeaderRef[] = ext ? [{ name: ext[1], index: headerStart + ext.index + ext[0].lastIndexOf(ext[1]) }] : [];
    const implementsNames: string[] = [];
    if (imp) {
      let i = headerStart + imp.index + imp[0].length;
      while (i < open) {
        const name = at(TYPE_NAME, code, i)?.[0];
        if (!name) break;
        implementsNames.push(name);
        headerRefs.push({ name, index: i });
        i = skipSpace(code, i + name.length);
        if (code[i] === '<') {
          const end = genericEnd(code, i);
          if (end === null || end > open) break;
          i = skipSpace(code, end);
        }
        if (code[i] !== ',') break;
        i = skipSpace(code, i + 1);
      }
    }
    const end = matchBrace(code, open);
    regions.push({
      name: m[2], start: m.index, bodyStart: open, end, sharing: sharingOf(mods),
      parent: -1, isInterface: m[1].toLowerCase() === 'interface',
      extendsName: ext?.[1] ?? null,
      implementsNames, headerRefs,
      mods
    });
  }
  regions.sort((a, b) => a.start - b.start);
  for (let i = 0; i < regions.length; i++) {
    for (let j = i - 1; j >= 0; j--) if (regions[j].start < regions[i].start && regions[j].end > regions[i].end) { regions[i].parent = j; break; }
  }
  return regions;
}

function innermost(regions: ClassRegion[], idx: number): number {
  let best = -1;
  for (let i = 0; i < regions.length; i++) if (idx >= regions[i].bodyStart && idx <= regions[i].end) best = i;
  return best;
}

function effectiveSharingOfRegion(regions: ClassRegion[], i: number): Sharing {
  // Measured live: an inner class does not take its outer class keyword. It follows its own rules.
  return regions[i].sharing;
}

/** Declared mode in the clause following a query or call. */
function modeIn(text: string): ApexOp['declared'] {
  if (/WITH\s+USER_MODE/i.test(text) || /AccessLevel\.USER_MODE/i.test(text) || /\bAS\s+USER\b/i.test(text)) return 'user';
  if (/WITH\s+SYSTEM_MODE/i.test(text) || /AccessLevel\.SYSTEM_MODE/i.test(text) || /\bAS\s+SYSTEM\b/i.test(text)) return 'system';
  if (/WITH\s+SECURITY_ENFORCED/i.test(text)) return 'security-enforced';
  return 'default';
}

function objectsFromSoql(q: string): string[] {
  const out: string[] = [];
  const re = /\bFROM\s+([A-Za-z_][\w.]*)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(q))) out.push(m[1]);
  return out;
}

/** Find the end of a statement (`;` outside brackets and parens), from `from`. */
function stmtEnd(code: string, from: number): number {
  let depth = 0;
  for (let i = from; i < code.length; i++) {
    const c = code[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { depth--; if (depth < 0) return i; }
    else if (c === ';' && depth <= 0) return i;
  }
  return code.length;
}

// Read the single-name overload without confusing the namespace in a three-argument call for a flow name.
function literalFlowName(code: string, orig: string, start: number): string | null {
  const prefix = /^\s*\(\s*'( *)'\s*,/.exec(code.slice(start));
  if (!prefix) return null;
  const quote = start + prefix[0].indexOf("'");
  const name = orig.slice(quote + 1, quote + 1 + prefix[1].length);
  if (!/^[A-Za-z_]\w*$/.test(name)) return null;
  const generic = /\bnew\s+[\w.]+\s*(?=<)/iy;
  let depth = 0;
  for (let i = start + prefix[0].length; i < code.length; i++) {
    const c = code[i];
    if (c === 'n' || c === 'N') {
      if (at(generic, code, i)) {
        const end = genericEnd(code, generic.lastIndex);
        if (end === null) return null;
        i = end - 1;
        continue;
      }
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' && !depth) return name;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (!depth && (c === ',' || c === ';')) break;
  }
  return null;
}

const STRIP_CALL = String.raw`(?:(?:System\s*\.\s*)?Security\s*\.\s*)stripInaccessible\s*\(\s*(?:System\s*\.\s*)?AccessType\s*\.\s*READABLE\s*,\s*`;
const DIRECT_STRIP = new RegExp(String.raw`(?:^|[^\w.\s]\s*|\breturn\s+)${STRIP_CALL}$`, 'i');
const ROW_ASSIGNMENT = /(?:^|[;{}])\s*(?:[\w.]+\s*(?:<\s*[\w.]+\s*>\s*|\[\s*\]\s*|\s+))?([A-Za-z_]\w*)\s*=\s*$/i;
const NEXT_STRIP = new RegExp(String.raw`^\s*;\s*(?:(?:[\w.]+\s+\w+\s*=\s*)|(?:\w+\s*=\s*)|(?:return\s+))?${STRIP_CALL}([A-Za-z_]\w*)\s*[,)]`, 'i');

/** Credit only direct row arguments and an immediately following use of a simple assignment. */
function passesRowsToStrip(code: string, idx: number, end: number): boolean {
  const before = code.slice(Math.max(0, idx - 500), idx);
  if (/^\s*[,)]/.test(code.slice(end, end + 500)) && DIRECT_STRIP.test(before)) return true;
  const row = ROW_ASSIGNMENT.exec(before)?.[1];
  const passed = NEXT_STRIP.exec(code.slice(end, end + 500))?.[1];
  return !!row && row.toLowerCase() === passed?.toLowerCase();
}

export function parseApex(file: string, name: string, orig: string, apiVersion: number | null, metaOk: boolean): ApexClass {
  const code = sanitize(orig);
  const regions = findRegions(code);
  const top = regions.find((r) => r.parent === -1) ?? null;
  const partial = !top || !metaOk;
  const clsName = top?.name ?? name;
  const members = new Set<string>();
  if (top) {
    let depth = 1;
    for (let i = top.bodyStart + 1; i < top.end; i++) {
      if (code[i] === '{') depth++;
      else if (code[i] === '}') depth--;
      else if (depth === 1) {
        const ident = at(IDENT, code, i)?.[0];
        if (ident) { members.add(ident.toLowerCase()); i += ident.length - 1; }
      }
    }
  }
  const memberNames = [...members];
  const innerSharing: Record<string, Sharing> = {};
  regions.forEach((r, i) => { if (r.parent !== -1) innerSharing[r.name] = effectiveSharingOfRegion(regions, i); });

  const annotations = {
    invocable: /@InvocableMethod\b/i.test(code),
    rest: /@RestResource\b/i.test(code),
    aura: /@AuraEnabled\b/i.test(code),
    restUrl: undefined as string | undefined
  };
  const ru = /@RestResource\s*\(\s*urlMapping\s*=\s*'([^']*)'/i.exec(orig);
  if (ru) annotations.restUrl = ru[1];

  // parameters and @InvocableVariable names that can carry agent input
  const inputNames = new Set<string>();
  const pr = /\b(?:public|global|private|protected)?\s*(?:static\s+)?[\w<>\[\],.\s]+?\s+(\w+)\s*\(([^()]*)\)\s*\{/g;
  let pm: RegExpExecArray | null;
  while ((pm = pr.exec(code))) {
    if (KW.has(pm[1].toLowerCase())) continue;
    for (const p of pm[2].split(',')) { const w = p.trim().split(/\s+/); const last = w[w.length - 1]; if (last && /^\w+$/.test(last) && w.length > 1) inputNames.add(last.toLowerCase()); }
  }
  const iv = /@InvocableVariable[^;]*?\b(\w+)\s*(?:;|=)/gi;
  while ((pm = iv.exec(code))) inputNames.add(pm[1].toLowerCase());

  const usesStripInaccessible = /Security\s*\.\s*stripInaccessible\b/i.test(code);
  const ops: ApexOp[] = [];
  const newlines: number[] = [];
  for (let i = orig.indexOf('\n'); i !== -1; i = orig.indexOf('\n', i + 1)) newlines.push(i);

  function addOp(partial: Omit<ApexOp, 'effective' | 'stripped' | 'inClass' | 'line' | 'text' | 'unresolvedTypes'> & { unresolvedTypes?: string[] } & { idx: number; end: number }, returnsRows = false) {
    const ri = innermost(regions, partial.idx);
    const stmt = orig.slice(partial.idx, partial.end).replace(/\s+/g, ' ').trim();
    const eff: ApexOp['effective'] =
      partial.declared === 'user' ? 'user'
      : partial.declared === 'system' ? 'system'
      : partial.declared === 'security-enforced' ? 'security-enforced'
      : (apiVersion !== null && apiVersion >= 67 ? 'user' : 'system');
    const knownObjs = partial.objects.filter((o) => partial.kind === 'dml' || partial.kind === 'database' ? isKnownSObject(o) : true);
    const unknownObjs = partial.objects.filter((o) => !knownObjs.includes(o));
    partial = { ...partial, objects: knownObjs };
    ops.push({
      unresolvedTypes: unknownObjs,
      kind: partial.kind, declared: partial.declared, effective: eff,
      stripped: !partial.write && returnsRows && usesStripInaccessible && eff === 'system' && partial.declared === 'default' && passesRowsToStrip(code, partial.idx, partial.end),
      write: partial.write, objects: partial.objects, line: 1 + lowerBound(newlines, partial.idx, (i) => i), text: stmt.slice(0, 220),
      inputBound: partial.inputBound, sensitiveFields: partial.sensitiveFields, dynamic: partial.dynamic,
      inClass: ri >= 0 ? regions[ri].name : clsName
    });
  }

  function boundNames(q: string): string[] {
    const out: string[] = [];
    const re = /:\s*([A-Za-z_]\w*)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(q))) if (inputNames.has(m[1].toLowerCase())) out.push(m[1]);
    return [...new Set(out)];
  }
  function sensFields(q: string): string[] {
    const found = new Set<string>();
    for (const m of q.matchAll(SENSITIVE_FIELD)) found.add(m[1].toLowerCase());
    return [...found];
  }

  const qRanges: [number, number][] = [];
  // Query ranges are appended in source order and do not overlap.
  const inQuery = (offset: number) => {
    const prior = qRanges[lowerBound(qRanges, offset, ([start]) => start) - 1];
    return prior !== undefined && offset < prior[1];
  };
  // inline SOQL / SOSL in brackets
  for (let i = 0; i < code.length; i++) {
    if (code[i] !== '[') continue;
    const rest = code.slice(i + 1, i + 12);
    const isQ = /^\s*SELECT\b/i.test(rest); const isS = /^\s*FIND\b/i.test(rest);
    if (!isQ && !isS) continue;
    let depth = 0; let j = i;
    for (; j < code.length; j++) { if (code[j] === '[') depth++; else if (code[j] === ']') { depth--; if (depth === 0) break; } }
    const qOrig = orig.slice(i + 1, j);
    const qCode = code.slice(i + 1, j);
    const objs = isQ ? objectsFromSoql(qCode) : (/RETURNING\s+([A-Za-z_]\w*)/i.exec(qCode)?.[1] ? [...qCode.matchAll(/RETURNING\s+([\w,()\s]+)/gi)].flatMap((x) => x[1].split(',').map((s) => s.trim().split(/[\s(]/)[0])).filter(Boolean) : []);
    addOp({ unresolvedTypes: [], kind: isQ ? 'soql' : 'sosl', declared: modeIn(qCode), write: false, objects: objs, inputBound: boundNames(qCode), sensitiveFields: sensFields(qOrig), dynamic: false, idx: i, end: j + 1 }, isQ);
    qRanges.push([i, j]);
    i = j;
  }

  // Variable declarations give DML targets and class references. Ignore SOQL/SOSL syntax.
  const callSyntax = /(?<![\w.])(?:new\s+([\w.]+)\s*(?:\(|<|\[)|([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\.\s*[A-Za-z_]\w*\s*\()/gi;
  const allCalls = [...code.matchAll(callSyntax)].filter((m) => !inQuery(m.index));
  const rootOf = (receiver: string) => receiver.split('.')[0].trimEnd();
  const receiverNames = new Set(allCalls.flatMap((m) => m[2] ? [rootOf(m[2])] : []));
  const receiverDecls: DeclSite[] = [];
  const varType = new Map<string, string>();
  const declaredTypes = new Set<string>();
  const qualifiedParts = new Set<number>();
  const markQualified = (type: string, index: number) => {
    if (type.includes('.')) for (const m of type.matchAll(/\w+/g)) qualifiedParts.add(index + m.index);
  };
  const identifiers = /(?<![\w.])[A-Za-z_]\w*/g;
  while ((pm = identifiers.exec(code))) {
    const { index } = pm;
    if (inQuery(index)) continue;
    const decl = readDecl(code, index);
    if (!decl) continue;
    identifiers.lastIndex = decl.end;
    if (receiverNames.has(decl.name)) receiverDecls.push({ name: decl.name, index });
    varType.set(decl.name.toLowerCase(), decl.element.split('.').pop()!);
    for (const t of decl.types) {
      declaredTypes.add(t.name);
      markQualified(t.name, t.index);
    }
  }

  // DML statements: insert x; update as user x; ...
  const dml = /(?:^|[;{}\s])(insert|update|upsert|delete|undelete|merge)\s+(as\s+(?:user|system)\s+)?(?!\()([^;]*)/gi;
  while ((pm = dml.exec(code))) {
    const idx = pm.index + (pm[0].length - pm[0].trimStart().length);
    if (inQuery(idx)) continue;
    const before = code.slice(Math.max(0, pm.index - 40), pm.index + 1);
    if (/\.\s*$/.test(before.slice(0, -1))) continue; // method call, not statement
    const tail = pm[3];
    if (/^\s*[=(.]/.test(tail) || /^\s*$/.test(tail)) continue;
    const target = tail.trim();
    let obj: string | null = null;
    const nw = /^new\s+([A-Za-z_]\w*)/i.exec(target);
    if (nw) obj = nw[1]; else { const v = /^([A-Za-z_]\w*)/.exec(target); if (v) obj = varType.get(v[1].toLowerCase()) ?? null; }
    addOp({ unresolvedTypes: [], kind: 'dml', declared: modeIn(pm[2] ?? ''), write: true, objects: obj ? [obj] : [], inputBound: [], sensitiveFields: sensFields(orig.slice(idx, idx + tail.length + 8)), dynamic: false, idx, end: idx + pm[0].length });
  }

  // Database.* calls
  const dbre = /\bDatabase\s*\.\s*(query|queryWithBinds|getQueryLocator|countQuery|insert|insertImmediate|update|upsert|delete|undelete|merge|convertLead|emptyRecycleBin|updateImmediate|deleteImmediate)\s*\(/gi;
  while ((pm = dbre.exec(code))) {
    const open = pm.index + pm[0].length - 1;
    let depth = 0; let j = open;
    for (; j < code.length; j++) { if (code[j] === '(') depth++; else if (code[j] === ')') { depth--; if (depth === 0) break; } }
    const argsCode = code.slice(open, j + 1);
    const argsOrig = orig.slice(open, j + 1);
    const m = pm[1].toLowerCase();
    const isRead = /query|countquery/.test(m);
    let objs: string[] = [];
    let dynamic = false;
    if (isRead) {
      dynamic = true;
      objs = objectsFromSoql(argsOrig);
      if (!objs.length) { const stmt = orig.slice(Math.max(0, pm.index - 600), pm.index); /* query built earlier: look for string with FROM */ objs = objectsFromSoql(stmt.split(';').slice(-6).join(';')); }
    } else {
      const first = /^\(\s*(?:new\s+)?([A-Za-z_]\w*)/.exec(argsCode);
      if (first) { const fv = first[1]; objs = [/^new/i.test(argsCode.slice(1).trim()) ? fv : (varType.get(fv.toLowerCase()) ?? '')].filter(Boolean); }
    }
    addOp({ unresolvedTypes: [], kind: 'database', declared: modeIn(argsCode + argsOrig), write: !isRead, objects: objs, inputBound: isRead ? boundNames(argsOrig.replace(/'[^']*'/g, (s) => s)) : [], sensitiveFields: sensFields(argsOrig), dynamic, idx: pm.index, end: j + 1 }, m === 'query' || m === 'querywithbinds');
  }
  ops.sort((a, b) => a.line - b.line);

  // references to other classes
  const refs = new Map<string, 'new' | 'static' | 'type' | 'dynamic'>();
  const ownInner = new Set(regions.filter((r) => r.parent !== -1).map((r) => r.name.toLowerCase()));
  const idre = /(?<![\w.'])([A-Z_a-z]\w*)(?=\s*(\.|\(|<|\s|,|\)|;|>|\[|$|:))/g;
  let im: RegExpExecArray | null;
  const variableScopes = receiverScopes(code, receiverDecls, new Set(regions.map((r) => r.bodyStart)));
  const calls: RegExpMatchArray[] = [];
  for (const m of allCalls) {
    const raw = m[1] ?? m[2];
    const name = raw.replace(/\s+/g, '');
    markQualified(raw, m.index + (m[1] ? m[0].indexOf(raw, 3) : 0));
    // A case-matching bound receiver is an instance call. Other spellings stay ambiguous.
    if (m[2] && variableScopes.get(rootOf(m[2]))?.some((s) => s.start <= m.index && m.index < s.end)) continue;
    calls.push(m);
    if (m[1] || !refs.has(name)) refs.set(name, m[1] ? 'new' : 'static');
  }
  for (const name of declaredTypes) if (!refs.has(name)) refs.set(name, 'type');
  const explicitTypes = new Set([...declaredTypes].map((name) => name.toLowerCase()));
  for (const r of regions) for (const t of r.headerRefs) {
    markQualified(t.name, t.index);
    explicitTypes.add(t.name.toLowerCase());
    if (!refs.has(t.name)) refs.set(t.name, 'type');
  }
  while ((im = idre.exec(code))) { if (!qualifiedParts.has(im.index) && !refs.has(im[1])) refs.set(im[1], 'type'); }
  const classRefs = new Map<string, string>();
  const dynamicTypeRefs: string[] = [];
  const fnOrig = /Type\s*\.\s*forName\s*\(\s*(?:'([\w.]+)'|([^)]*))\)/gi;
  for (const fm of orig.matchAll(fnOrig)) {
    if (!/^Type\s*\.\s*forName\s*\(/i.test(code.slice(fm.index, fm.index + fm[0].length))) continue;
    if (fm[1]) refs.set(fm[1], 'dynamic');
    else dynamicTypeRefs.push('Type.forName(' + (fm[2] ?? '').trim().slice(0, 40) + ')');
  }
  // Drop heuristic type tokens that are variables. Dotted calls may still name classes:
  // keep them for resolution, but don't report an unresolved receiver as an unknown class.
  const declared = new Set<string>([...varType.keys(), ...inputNames]);
  for (const cm of code.matchAll(/\bcatch\s*\(\s*[\w.]+\s+(\w+)\s*\)/gi)) declared.add(cm[1].toLowerCase());
  const selfLow = clsName.toLowerCase();
  const isOwn = (key: string, root: string, part: string | undefined) =>
    ownInner.has(root) || key === selfLow || (root === selfLow && memberOf({ memberNames }, part));
  const refList = [...refs.entries()].filter(([n, kind]) => {
    const key = n.toLowerCase();
    const [root, part] = key.split('.');
    return !isOwn(key, root, part) && (kind !== 'type' || !declared.has(key) || explicitTypes.has(key));
  }).map(([name, kind]) => ({ name, kind }));
  // Only report plausible class references, not every identifier in the reachability heuristic.
  const rememberClass = (name: string, instancePossible = false) => {
    const clean = name.replace(/\s+/g, '');
    const key = clean.toLowerCase();
    const [root, part] = key.split('.');
    if (isOwn(key, root, part) || KW.has(root) || PLATFORM_TYPES.has(root) || isKnownSObject(root) || (key.endsWith('exception') && !instancePossible) || (instancePossible && declared.has(root))) return;
    if (!classRefs.has(key)) classRefs.set(key, clean);
  };
  for (const m of calls) rememberClass(m[1] ?? m[2], !m[1]);
  for (const t of declaredTypes) rememberClass(t);
  for (const r of regions) {
    for (const t of r.headerRefs) rememberClass(t.name);
  }
  for (const r of refList) if (r.kind === 'dynamic') rememberClass(r.name);

  const flowRefs = new Map<string, string | null>();
  for (const m of code.matchAll(/\bFlow\s*\.\s*Interview\s*\.\s*([A-Za-z_]\w*)/gi)) {
    const name = m[1].toLowerCase() === 'createinterview' ? literalFlowName(code, orig, m.index + m[0].length) : m[1];
    flowRefs.set(name?.toLowerCase() ?? '', name);
  }

  return {
    name: clsName, file, apiVersion,
    sharing: top ? top.sharing : 'omitted',
    innerSharing,
    isInterface: top?.isInterface ?? false,
    extendsName: top?.extendsName ?? null,
    implementsNames: top?.implementsNames ?? [],
    isTest: /@IsTest\b/i.test(code),
    annotations,
    refs: refList, classRefs: [...classRefs.values()], memberNames, dynamicTypeRefs, flowRefs: [...flowRefs.values()],
    ops, usesStripInaccessible, partial
  };
}

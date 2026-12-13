export type EntryKind = 'agent-service' | 'agent-employee' | 'agent-unknown' | 'invocable' | 'rest' | 'aura';
export type Sharing = 'with' | 'without' | 'inherited' | 'omitted';
export type OpMode = 'user' | 'system' | 'security-enforced';
export type Level = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface SourceFile { path: string; content: string }

export interface ApexOp {
  kind: 'soql' | 'sosl' | 'dml' | 'database';
  /** Mode written in the code. 'default' means nothing was written. */
  declared: 'user' | 'system' | 'security-enforced' | 'default';
  /** Mode the platform applies, given the class API version. */
  effective: OpMode;
  /** Partial FLS cover: the result of this read is passed to Security.stripInaccessible. */
  stripped: boolean;
  write: boolean;
  objects: string[];
  line: number;
  text: string;
  /** Names bound into the query (`:name`) that come from method parameters or @InvocableVariable fields. */
  inputBound: string[];
  /** Words in the statement that hint at sensitive fields. */
  sensitiveFields: string[];
  dynamic: boolean;
  /** Type names in a DML target that are not known sObjects. */
  unresolvedTypes: string[];
  inClass: string;
}

export interface ApexClass {
  name: string;
  file: string;
  apiVersion: number | null;
  /** Keyword on the top-level class as written. */
  sharing: Sharing;
  innerSharing: Record<string, Sharing>;
  isInterface: boolean;
  extendsName: string | null;
  implementsNames: string[];
  isTest: boolean;
  annotations: { invocable: boolean; rest: boolean; aura: boolean; restUrl?: string };
  refs: { name: string; kind: 'new' | 'static' | 'type' | 'dynamic' }[];
  classRefs: string[];
  memberNames?: string[];
  dynamicTypeRefs: string[];
  /** Flow API names referenced from Apex, or null for an unresolved dynamic target. */
  flowRefs?: (string | null)[];
  ops: ApexOp[];
  usesStripInaccessible: boolean;
  /** True when the class source could not be read well enough. */
  partial: boolean;
}

export interface EntryPoint {
  kind: EntryKind;
  /** Where the entry was found, for example a GenAiFunction name. */
  source: string;
  /** Apex class the entry points at. */
  target: string;
  via: string[];
}

export interface Finding {
  class: string;
  file: string;
  apiVersion: number | null;
  score: number;
  level: Level;
  entryKinds: EntryKind[];
  path: string[];
  sharingDeclared: Sharing;
  sharingEffective: 'with' | 'without' | 'unknown';
  dbMode: 'user' | 'system' | 'mixed' | 'none';
  effective: string;
  hasDml: boolean;
  objects: string[];
  unresolvedTypes: string[];
  sensitive: string[];
  inputBound: string[];
  reasons: string[];
  issues: string[];
  fix: string;
  limits: string[];
  ops: { line: number; kind: string; declared: string; effective: string; objects: string[]; text: string }[];
}

export interface AgentInfo { name: string; label: string; type: 'service' | 'employee' | 'unknown'; botUser: string; agentType: string }

export interface TriggerInfo { name: string; object: string; apiVersion: number | null; file: string }

export interface Report {
  tool: 'apexreach';
  version: string;
  entryModes: string[];
  agentTypeDefault: string;
  coverage: {
    apexFiles: number; apexParsed: number; apexMetaFound: number; apexMetaMissing: number;
    xmlFiles: number; xmlParsed: number; xmlFailed: number;
    genAiFunctions: number; genAiPlugins: number; genAiPlannerBundles: number; bots: number; flows: number;
    entryPoints: number; entriesUnresolved: number;
    reachable: number; findings: number; triggers: number;
  };
  agents: AgentInfo[];
  entries: EntryPoint[];
  unresolvedEntries: { source: string; target: string; reason: string }[];
  findings: Finding[];
  warnings: string[];
  limits: string[];
}

export interface ScanOptions {
  entry?: ('invocable' | 'rest' | 'aura')[];
  agentType?: 'service' | 'employee' | 'unknown';
  /** Include test classes. Default false. */
  includeTests?: boolean;
}

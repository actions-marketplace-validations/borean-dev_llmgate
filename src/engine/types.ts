export type RuleId =
  | 'LG001'
  | 'LG002'
  | 'LG003'
  | 'LG004'
  | 'LG005'
  | 'LG006'
  | 'LG007'
  | 'LG008'
  | 'LG009'
  | 'LG010'
  | 'LG011'
  | 'LG012'
  | 'LG013'
  | 'LG014';

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type OwaspId = 'LLM01' | 'LLM02' | 'LLM03' | 'LLM04' | 'LLM05' | 'LLM06' | 'LLM07' | 'LLM08' | 'LLM09' | 'LLM10';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  title: string;
  severity: Severity;
  owasp: OwaspId;
  summary: string;
  why: string;
  fix: string;
  fixCommand: string;
}

export interface Finding {
  rule: RuleId;
  owasp: OwaspId;
  severity: Severity;
  title: string;
  message: string;
  location: string;
  file: string;
  line: number;
  target: string;
  fix: string;
}

export interface FixEntry {
  rule: RuleId;
  title: string;
  command: string;
}

export interface ReportSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rules: RuleId[];
}

export interface HardenedResult {
  summary: string;
  systemPrompt: string;
  prompt: string;
  config: Record<string, unknown>;
  tools: Record<string, unknown>[];
  system_prompt: string;
  changes: string[];
  markdown: string;
}

export interface Report {
  product: 'llmgate';
  version: '1.0.0';
  filename: string;
  inputFormat: string;
  scanned: {
    format: string;
    chars: number;
    lines: number;
    prompts: number;
    tools: number;
  };
  findings: Finding[];
  byRule: Partial<Record<RuleId, number>>;
  summary: ReportSummary;
  fixes: FixEntry[];
  hardened: HardenedResult;
  errors: string[];
}

export type PromptRole = 'system' | 'user' | 'assistant' | 'template' | 'rag' | 'example' | 'unknown';
export type PromptKind = 'system' | 'user' | 'assistant' | 'template' | 'rag' | 'example' | 'unknown';

export interface PromptEntry {
  role: PromptRole;
  kind: PromptKind;
  content: string;
  location: string;
  line: number;
}

export interface RagTemplate {
  content: string;
  location: string;
  line: number;
}

export interface SinkMatch {
  kind: string;
  text: string;
  location: string;
  line: number;
}

export interface ToolInfo {
  name: string;
  description: string;
  schema: unknown;
  strict: boolean;
  requiresApproval: boolean;
  readOnly: boolean;
  allowedDomains: string[];
  allowedPaths: string[];
  location: string;
  index: number;
  raw: unknown;
  line: number;
}

export interface NormalizedInput {
  format: 'json' | 'yaml' | 'prompt';
  raw: string;
  filename: string;
  root: unknown;
  object?: Record<string, unknown>;
  prompts: PromptEntry[];
  systemPrompts: PromptEntry[];
  examples: PromptEntry[];
  ragTemplates: RagTemplate[];
  tools: ToolInfo[];
  piiTexts: PromptEntry[];
  allStrings: { text: string; location: string; line: number }[];
  model: { temperature: number | null; maxTokens: number | null; hasModelConfig: boolean };
  agent: { hasAgentLoop: boolean; maxSteps: number | null };
  output: {
    renderMode: string | null;
    sanitizeTrue: boolean;
    asksJson: boolean;
    hasSchema: boolean;
    sinks: SinkMatch[];
  };
  deterministicHints: string[];
}

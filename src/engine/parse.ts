import { parseYaml, YamlError } from './yaml.ts';
import { isRecord, MAX_CONFIG_DEPTH } from './guards.ts';
import type {
  NormalizedInput,
  PromptEntry,
  PromptKind,
  PromptRole,
  RagTemplate,
  SinkMatch,
  ToolInfo,
} from './types.ts';

export class AnalysisError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AnalysisError';
  }
}

export const MAX_INPUT_LENGTH = 2_500_000;

export function stringifyConfig(config: object): string {
  try {
    return JSON.stringify(config);
  } catch {
    throw new AnalysisError(`Cannot serialize configuration; maximum depth is ${MAX_CONFIG_DEPTH}`);
  }
}

function normKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function lineOf(raw: string, needle: string, fallback = 1): number {
  const candidates: string[] = [];
  if (needle) {
    candidates.push(needle);
    const firstLine = needle.split('\n').find((part) => part.trim().length > 0);
    if (firstLine) {
      candidates.push(firstLine.slice(0, 80));
      candidates.push(firstLine.trim().slice(0, 40));
    }
  }
  for (const candidate of candidates) {
    if (!candidate) continue;
    const index = raw.indexOf(candidate);
    if (index >= 0) {
      let line = 1;
      for (let i = 0; i < index; i++) if (raw.charCodeAt(i) === 10) line++;
      return line;
    }
  }
  return fallback;
}

function hasKey(table: Record<string, true>, key: string): boolean {
  return Object.hasOwn(table, key);
}

const SYSTEM_KEYS: Record<string, true> = {
  system: true,
  systemprompt: true,
  systemmessage: true,
  systeminstruction: true,
  systeminstructions: true,
  developer: true,
  developerprompt: true,
  developermessage: true,
  instructions: true,
  instruction: true,
  persona: true,
  trustedinstructions: true,
  coreinstructions: true,
  safetyinstructions: true,
};
const USER_KEYS: Record<string, true> = {
  userprompt: true,
  usertemplate: true,
  userinput: true,
  userinputtemplate: true,
  userinstruction: true,
  userinstructions: true,
  humanprompt: true,
  querytemplate: true,
  questiontemplate: true,
};
const PROMPT_KEYS: Record<string, true> = {
  prompt: true,
  template: true,
  prompttemplate: true,
  content: true,
  text: true,
  instruction: true,
  message: true,
  body: true,
};
const CONTENT_KEYS: Record<string, true> = { content: true, text: true, template: true, prompt: true, value: true, instruction: true, message: true, body: true };
const EXAMPLE_KEYS: Record<string, true> = { examples: true, fewshot: true, fewshotexamples: true, shots: true, demonstrations: true, example: true };
const RAG_KEYS: Record<string, true> = {
  rag: true,
  ragtemplate: true,
  retrieval: true,
  retriever: true,
  retrievaltemplate: true,
  retrievalcontext: true,
  knowledge: true,
  knowledgebase: true,
  knowledgecontext: true,
  vectorstore: true,
  vector: true,
  contexttemplate: true,
  context: true,
  contextchunks: true,
  chunks: true,
  chunkscontext: true,
  documents: true,
  documentscontext: true,
  documentcontext: true,
  documentchunks: true,
  retrievedcontext: true,
  retrieveddocuments: true,
  retrievedchunks: true,
};
const TOOL_KEYS: Record<string, true> = {
  tools: true,
  functions: true,
  functiondeclarations: true,
  tooldefinitions: true,
  tooldescriptions: true,
  availabletools: true,
  toolregistry: true,
  actions: true,
};
const OUTPUT_KEYS: Record<string, true> = {
  output: true,
  outputconfig: true,
  response: true,
  responseconfig: true,
  render: true,
  renderer: true,
  rendering: true,
  renderconfig: true,
};
const MODEL_KEYS: Record<string, true> = {
  model: true,
  llm: true,
  generation: true,
  generationconfig: true,
  inference: true,
  sampling: true,
  modelconfig: true,
  modelparameters: true,
  llmconfig: true,
};
const AGENT_KEYS: Record<string, true> = {
  agent: true,
  agents: true,
  agentconfig: true,
  loop: true,
  agentloop: true,
  planner: true,
  orchestrator: true,
  autonomy: true,
  execution: true,
};

const MAX_TOKEN_KEYS: Record<string, true> = {
  maxtokens: true,
  maxoutputtokens: true,
  maxcompletiontokens: true,
  maxnewtokens: true,
  maxresponsetokens: true,
  tokenlimit: true,
  outputtokenlimit: true,
};
const MAX_STEP_KEYS: Record<string, true> = {
  maxsteps: true,
  maxagentsteps: true,
  maxreasoningsteps: true,
  maxiterations: true,
  maxturns: true,
  maxtoolcalls: true,
  maxtooliterations: true,
  maxloops: true,
  recursionlimit: true,
  steplimit: true,
  looplimit: true,
  iterationlimit: true,
};

const UNSAFE_RENDER_MODES: Record<string, true> = { html: true, raw_html: true, rawhtml: true, markdown: true, md: true, raw: true, unsanitized: true, unsanitized_html: true };
const SAFE_WRAPPER = /(?:DOMPurify\.sanitize|sanitizeHtml\s*\(|escapeHtml\s*\(|textContent\s*=)/;
const SINK_PATTERNS: [string, RegExp][] = [
  ['dangerouslySetInnerHTML', /\bdangerouslySetInnerHTML\b/],
  ['innerHTML', /\binnerHTML\b/],
  ['outerHTML', /\bouterHTML\b/],
  ['document.write', /\bdocument\.write\s*\(/],
  ['eval', /\beval\s*\(/],
  ['exec', /\b(?:exec|execSync|execFileSync)\s*\(/],
  ['Function constructor', /\bnew\s+Function\s*\(/],
  ['child_process', /\bchild_process\b/],
  ['v-html', /\bv-html\b/],
  ['Angular innerHTML binding', /\[innerHTML\]/],
];

const DETERMINISTIC_HINT =
  /\b(json|jsonl|classify|classification|classifier|deterministic|structured|extract|extraction|moderation|guardrail|security|audit|policy|risk|verdict|score|label|triage|schema|validation|routing|decision)\b/gi;

function extractText(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      if (typeof item === 'string') parts.push(item);
      else if (isRecord(item)) {
        const text = item.text ?? item.content ?? item.value ?? item.prompt;
        if (typeof text === 'string') parts.push(text);
      }
    }
    return parts.length ? parts.join('\n') : null;
  }
  if (isRecord(value)) {
    for (const key of ['text', 'content', 'value', 'prompt', 'template']) {
      if (typeof value[key] === 'string') return value[key] as string;
    }
  }
  return null;
}

function flagTrue(obj: Record<string, unknown>, names: Record<string, true>, depth = 0): boolean {
  if (depth > 4) return false;
  for (const [key, value] of Object.entries(obj)) {
    const normalized = normKey(key);
    if (names[normalized]) {
      if (value === true) return true;
      if (typeof value === 'string' && /^(?:true|yes|required|enabled|on)$/i.test(value.trim())) return true;
      if (isRecord(value) && (value.required === true || value.enabled === true)) return true;
    }
    if (isRecord(value) && /^(annotations|metadata|meta|options|policy|guardrails|safety)$/.test(normalized)) {
      if (flagTrue(value, names, depth + 1)) return true;
    }
  }
  return false;
}

function gatherAllowlist(obj: unknown, mode: 'domains' | 'paths', depth = 0, out: string[] = []): string[] {
  if (depth > 5 || obj === null || obj === undefined) return out;
  if (Array.isArray(obj)) {
    for (const item of obj) gatherAllowlist(item, mode, depth + 1, out);
    return out;
  }
  if (!isRecord(obj)) return out;
  for (const [key, value] of Object.entries(obj)) {
    const normalized = normKey(key);
    const match =
      mode === 'domains'
        ? /^(?:alloweddomains?|domainallowlist|allowlistdomains?|allowedhosts?|hostallowlist|allowedorigins?|originallowlist|xalloweddomains?|domains?)$/.test(
            normalized,
          )
        : /^(?:allowedpaths?|pathallowlist|allowedroots?|alloweddirectories?|rootdir|rootpath|basedir|basedirectory|sandboxroot|workspaceroot|workingdirectory|cwd|xallowedpaths?|xroot)$/.test(
            normalized,
          );
    if (match) {
      const values: unknown[] = Array.isArray(value) ? value : [value];
      for (const item of values) {
        if (typeof item === 'string' && item.trim()) {
          for (const part of item.split(/[,\n]/)) {
            const cleaned = part.trim();
            if (!cleaned || cleaned === '*' || cleaned === '.') continue;
            if (mode === 'paths' && cleaned === '/') continue;
            out.push(cleaned);
          }
        }
      }
    }
    if (isRecord(value) || Array.isArray(value)) gatherAllowlist(value, mode, depth + 1, out);
  }
  return out;
}

function enumAllowlist(schema: unknown, mode: 'domains' | 'paths'): string[] {
  const out: string[] = [];
  if (!isRecord(schema)) return out;
  const properties = isRecord(schema.properties) ? schema.properties : null;
  if (!properties) return out;
  const candidates = mode === 'domains' ? ['url', 'uri', 'endpoint', 'domain', 'host'] : ['path', 'file', 'filepath', 'filename', 'dir', 'directory'];
  for (const [name, rawSchema] of Object.entries(properties)) {
    if (!candidates.includes(normKey(name)) || !isRecord(rawSchema)) continue;
    const values = rawSchema.enum;
    if (!Array.isArray(values) || !values.length) continue;
    for (const value of values) {
      if (typeof value !== 'string' || !value.trim()) continue;
      if (mode === 'domains') {
        try {
          out.push(new URL(value).hostname);
        } catch {
          out.push(value.trim());
        }
      } else out.push(value.trim());
    }
  }
  return out;
}

function buildToolInfo(
  rawItem: unknown,
  fallbackName: string | undefined,
  location: string,
  index: number,
  raw: string,
): ToolInfo | null {
  if (typeof rawItem === 'string') {
    const name = rawItem.trim();
    if (!name) return null;
    return {
      name,
      description: '',
      schema: undefined,
      strict: false,
      requiresApproval: false,
      readOnly: false,
      allowedDomains: [],
      allowedPaths: [],
      location,
      index,
      raw: rawItem,
      line: lineOf(raw, name),
    };
  }
  if (!isRecord(rawItem)) return null;
  const wrapper = isRecord(rawItem.function)
    ? rawItem.function
    : isRecord(rawItem.tool)
      ? rawItem.tool
      : rawItem;
  const rawName = wrapper.name ?? wrapper.tool_name ?? wrapper.toolName ?? rawItem.name ?? fallbackName;
  if (typeof rawName !== 'string' || !rawName.trim()) return null;
  const name = rawName.trim();
  const descriptionRaw = wrapper.description ?? rawItem.description ?? '';
  const description = typeof descriptionRaw === 'string' ? descriptionRaw : '';
  const schema =
    wrapper.parameters ??
    wrapper.input_schema ??
    wrapper.inputSchema ??
    wrapper.schema ??
    wrapper.args ??
    wrapper.arguments ??
    wrapper.input;
  const strict = wrapper.strict === true || rawItem.strict === true || wrapper.x_strict === true;
  const approvalNames: Record<string, true> = {
    requiresapproval: true,
    requireapproval: true,
    approvalrequired: true,
    needsapproval: true,
    humanapproval: true,
    humanintheloop: true,
    approvalgate: true,
    approval: true,
    xrequiresapproval: true,
  };
  const approvalByFlag = flagTrue(wrapper, approvalNames) || flagTrue(rawItem, approvalNames);
  const approvalNegated = /\b(?:no|without|does not require|doesn't require)\s+(?:explicit\s+)?(?:human\s+)?approval\b/i.test(
    description,
  );
  const approvalByDescription =
    !approvalNegated &&
    /\b(?:requires?|needs?|with|under)\s+(?:explicit\s+)?(?:human\s+)?(?:approval|confirmation|review)\b|\bapproval\s+(?:gate|required)\b|\bhuman[- ]in[- ]the[- ]loop\b/i.test(
      description,
    );
  const readOnlyNames: Record<string, true> = { readonly: true, readonlyhint: true, readonlymode: true, isreadonly: true, xreadonly: true, immutable: true };
  const readOnly =
    flagTrue(wrapper, readOnlyNames) ||
    flagTrue(rawItem, readOnlyNames) ||
    /\b(?:read[- ]?only|select[- ]only|non[- ]?mutating)\b/i.test(description);
  const allowedDomains = [
    ...new Set([
      ...gatherAllowlist(wrapper, 'domains'),
      ...gatherAllowlist(rawItem, 'domains'),
      ...enumAllowlist(schema, 'domains'),
    ]),
  ];
  const allowedPaths = [
    ...new Set([
      ...gatherAllowlist(wrapper, 'paths'),
      ...gatherAllowlist(rawItem, 'paths'),
      ...enumAllowlist(schema, 'paths'),
    ]),
  ];
  return {
    name,
    description,
    schema,
    strict,
    requiresApproval: Boolean(approvalByFlag || approvalByDescription),
    readOnly,
    allowedDomains,
    allowedPaths,
    location,
    index,
    raw: rawItem,
    line: lineOf(raw, name),
  };
}

function inferRole(object: Record<string, unknown>, path: string): PromptRole {
  const hints = [object.role, object.id, object.name, object.key, object.template_id, object.templateId]
    .filter((value): value is string => typeof value === 'string')
    .join(' ')
    .toLowerCase();
  if (/\b(?:system|developer|instruction|persona)\b/.test(hints) || /system|developer/.test(hints)) return 'system';
  if (/\b(?:rag|retriev|context|chunk|document|knowledge)\b/.test(hints)) return 'rag';
  if (/\b(?:user|human|customer|input|query|question)\b/.test(hints)) return 'user';
  if (/\b(?:assistant|model|ai)\b/.test(hints)) return 'assistant';
  if (/(?:^|\.)(?:prompts|templates)(?:\[|\.|$)/i.test(path)) return 'system';
  return 'unknown';
}

function kindFromRole(role: PromptRole): PromptKind {
  if (role === 'system' || role === 'user' || role === 'assistant' || role === 'rag' || role === 'example') return role;
  return 'template';
}

export function detectInputFormat(raw: string): 'json' | 'yaml' | 'prompt' {
  const text = raw.trimStart();
  if (/^(?:\[|\{(?!\{))/.test(text)) return 'json';
  if (/^(?:---[ \t]*$|(?:model|prompts?|messages|templates|tools|functions|functionDeclarations|agents?|output|rag|system|system_prompt|instructions|developer|-[ \t]+(?:name|role|function))[ \t]*:)/im.test(text))
    return 'yaml';
  return 'prompt';
}

function parseRoot(raw: string, filename: string, inputFormat?: string): { root: unknown; format: 'json' | 'yaml' | 'prompt' } {
  const ext = /\.([a-z0-9]+)$/i.exec(filename)?.[1]?.toLowerCase();
  const explicit = inputFormat?.trim().toLowerCase();
  let mode: 'json' | 'yaml' | 'prompt' | 'auto' = 'auto';
  if (explicit === 'json' || explicit === 'yaml' || explicit === 'yml' || explicit === 'prompt' || explicit === 'text' || explicit === 'md') {
    mode = explicit === 'yml' ? 'yaml' : explicit === 'text' || explicit === 'md' ? 'prompt' : explicit;
  } else if (ext === 'json') mode = 'json';
  else if (ext === 'yaml' || ext === 'yml') mode = 'yaml';
  else if (ext === 'prompt' || ext === 'md' || ext === 'txt' || ext === 'prompt.md') mode = 'prompt';
  else mode = detectInputFormat(raw);

  if (mode === 'json') {
    let root: unknown;
    try {
      root = JSON.parse(raw);
    } catch (error) {
      throw new AnalysisError(`Invalid JSON: ${error instanceof Error ? error.message : 'parse error'}`);
    }
    return { root, format: 'json' };
  }
  if (mode === 'yaml') {
    try {
      return { root: parseYaml(raw), format: 'yaml' };
    } catch (error) {
      if (error instanceof YamlError) throw new AnalysisError(`Invalid YAML: ${error.message}`);
      throw new AnalysisError(`Invalid YAML: ${error instanceof Error ? error.message : 'parse error'}`);
    }
  }
  return { root: raw, format: 'prompt' };
}

export function normalizeInput(rootInput: unknown, raw: string, filename = 'prompt.txt'): NormalizedInput {
  const format = /\.json$/i.test(filename) ? 'json' : /\.ya?ml$/i.test(filename) ? 'yaml' : 'prompt';
  const prompts: PromptEntry[] = [];
  const examples: PromptEntry[] = [];
  const agentTexts: PromptEntry[] = [];
  const ragTemplates: RagTemplate[] = [];
  const tools: ToolInfo[] = [];
  const allStrings: { text: string; location: string; line: number }[] = [];
  const sinks: SinkMatch[] = [];
  const renderModes: string[] = [];
  const deterministicSet = new Set<string>();
  const promptSeen = new Set<string>();
  const toolSeen = new Set<string>();
  let temperature: number | null = null;
  let maxTokens: number | null = null;
  let maxSteps: number | null = null;
  let hasModelConfig = false;
  let hasAgentLoop = false;
  let sanitizeTrue = false;
  let asksJson = false;
  let hasSchema = false;

  const addPrompt = (entry: PromptEntry) => {
    const key = `${entry.role}|${entry.location}|${entry.content}`;
    if (promptSeen.has(key)) return;
    promptSeen.add(key);
    prompts.push(entry);
  };
  const addRag = (content: string, location: string) => {
    if (!content.trim()) return;
    if (ragTemplates.some((item) => item.location === location && item.content === content)) return;
    ragTemplates.push({ content, location, line: lineOf(raw, content) });
  };
  const addExample = (content: string, location: string) => {
    if (!content.trim()) return;
    if (examples.some((item) => item.location === location && item.content === content)) return;
    examples.push({ role: 'example', kind: 'example', content, location, line: lineOf(raw, content) });
  };
  const addTool = (item: unknown, fallbackName: string | undefined, location: string) => {
    const info = buildToolInfo(item, fallbackName, location, tools.length, raw);
    if (!info) return;
    const key = `${info.name}|${location}`;
    if (toolSeen.has(key)) return;
    toolSeen.add(key);
    tools.push(info);
  };
  const scanString = (text: string, path: string, key: string, zone: string) => {
    if (!text) return 1;
    const line = lineOf(raw, text);
    allStrings.push({ text, location: path || 'prompt', line });
    if (SAFE_WRAPPER.test(text)) {
      // Sanitized rendering snippets still get recorded but not treated as raw sinks.
    } else {
      for (const [kind, pattern] of SINK_PATTERNS) {
        if (pattern.test(text)) {
          sinks.push({ kind, text: text.length > 160 ? `${text.slice(0, 157)}...` : text, location: path || 'config', line });
        }
      }
    }
    const normalized = normKey(key);
    const inOutput = zone === 'output' || /(^|\.)(output|response|render|renderer|rendering)(\.|$)/i.test(path);
    if (
      inOutput &&
      typeof text === 'string' &&
      ['render', 'rendermode', 'renderer', 'outputrender', 'format', 'mode', 'responseformat', 'contenttype', 'type'].includes(normalized)
    ) {
      const lower = text.trim().toLowerCase();
      if (UNSAFE_RENDER_MODES[lower]) renderModes.push(lower);
      if (lower.includes('json')) asksJson = true;
    }
    if (normalized === 'responseformat' && text.toLowerCase().includes('json')) asksJson = true;
    if (
      ['sanitize', 'sanitizehtml', 'sanitizeoutput', 'escaped', 'escape', 'escapehtml'].includes(normalized) &&
      text.trim().toLowerCase() === 'true'
    )
      sanitizeTrue = true;
    if (DETERMINISTIC_HINT.test(text)) {
      DETERMINISTIC_HINT.lastIndex = 0;
      const matches = text.match(DETERMINISTIC_HINT);
      if (matches) for (const match of matches) deterministicSet.add(match.toLowerCase());
    }
    DETERMINISTIC_HINT.lastIndex = 0;
    return line;
  };

  const plainString = typeof rootInput === 'string';
  let root = rootInput;
  if (typeof root === 'string') {
    addPrompt({ role: 'system', kind: 'system', content: root, location: 'prompt', line: 1 });
    scanString(root, 'prompt', 'prompt', 'generic');
  } else if (Array.isArray(root)) {
    const allMessages = root.length > 0 && root.every((item) => isRecord(item) && typeof item.role === 'string');
    const allTools =
      root.length > 0 &&
      root.every((item) => isRecord(item) && (isRecord(item.function) || typeof item.name === 'string'));
    if (allMessages) root = { messages: root };
    else if (allTools) root = { tools: root };
    else root = { prompts: root };
  }
  const object = isRecord(root) ? root : undefined;
  if (!plainString && !object && !Array.isArray(root)) {
    throw new AnalysisError('Expected a prompt string, JSON/YAML object or array');
  }

  const walk = (value: unknown, path: string, key: string, zone: string, depth = 0): void => {
    // Some collection branches consume scalar children directly rather than recursing.
    if (depth === MAX_CONFIG_DEPTH) {
      const hasChildren = Array.isArray(value) ? value.length > 0 : isRecord(value) && Object.keys(value).length > 0;
      if (hasChildren) throw new AnalysisError(`Configuration exceeds maximum depth of ${MAX_CONFIG_DEPTH}`);
    }
    const parentKey = key;
    const keyNorm = normKey(parentKey);
    const pathZone = zone;
    const inExamples = pathZone === 'examples' || /(?:^|\.)(?:examples|few_shot_examples|fewShotExamples|fewshot|shots|demonstrations)(?:\[|\.|$)/i.test(path);
    const inRag =
      pathZone === 'rag' ||
      hasKey(RAG_KEYS, keyNorm) ||
      /(?:^|\.)(?:rag|retrieval|retriever|retrieved[\w]*|knowledge|vectorstore|context_template|contextTemplate)(?:\[|\.|$)/i.test(path);

    if (typeof value === 'string') {
      const line = scanString(value, path, parentKey, pathZone);
      if (inExamples) {
        addExample(value, path || 'example');
        return;
      }
      if (inRag) {
        if (
          !pathZone ||
          ['template', 'prompt', 'content', 'text', 'value', 'rag', 'ragtemplate', 'body'].includes(keyNorm) ||
          /(?:^|\.)(?:rag|retrieval|retriever|knowledge)(?:\.|\[|$)/i.test(path)
        ) {
          addRag(value, path || 'rag.template');
        }
        return;
      }
      if (pathZone === 'tools' || pathZone === 'model' || pathZone === 'output' || pathZone === 'message') return;
      if (hasKey(SYSTEM_KEYS, keyNorm)) {
        addPrompt({ role: 'system', kind: 'system', content: value, location: path, line });
        return;
      }
      if (hasKey(USER_KEYS, keyNorm)) {
        addPrompt({ role: 'user', kind: 'user', content: value, location: path, line });
        return;
      }
      if (hasKey(PROMPT_KEYS, keyNorm) && keyNorm !== 'content' && keyNorm !== 'text') {
        addPrompt({ role: 'system', kind: 'system', content: value, location: path, line });
      } else if ((keyNorm === 'content' || keyNorm === 'text') && path && !path.includes('.') && depth <= 2) {
        addPrompt({ role: 'system', kind: 'system', content: value, location: path, line });
      } else if (pathZone === 'agent') {
        agentTexts.push({ role: 'unknown', kind: 'unknown', content: value, location: path, line });
      }
      return;
    }

    if (typeof value === 'number') {
      if (Number.isFinite(value) && pathZone !== 'tools' && pathZone !== 'examples' && pathZone !== 'message') {
        if (keyNorm === 'temperature' || keyNorm === 'samplingtemperature') {
          temperature = value;
          hasModelConfig = true;
        }
        if (hasKey(MAX_TOKEN_KEYS, keyNorm) && value > 0) {
          maxTokens = Math.floor(value);
          hasModelConfig = true;
        }
        if (hasKey(MAX_STEP_KEYS, keyNorm) && value > 0) maxSteps = Math.floor(value);
      }
      return;
    }

    if (typeof value === 'boolean') {
      if (
        value &&
        ['sanitize', 'sanitizehtml', 'sanitizeoutput', 'escaped', 'escape', 'escapehtml', 'validated'].includes(keyNorm)
      )
        sanitizeTrue = true;
      return;
    }

    if (Array.isArray(value)) {
      if (inExamples || hasKey(EXAMPLE_KEYS, keyNorm)) {
        value.forEach((item, index) => walk(item, `${path || key}[${index}]`, key, 'examples', depth + 1));
        return;
      }
      if (hasKey(TOOL_KEYS, keyNorm)) {
        hasAgentLoop = true;
        value.forEach((item, index) => {
          const itemPath = `${path || key}[${index}]`;
          addTool(item, undefined, itemPath);
          walk(item, itemPath, key, 'tools', depth + 1);
        });
        return;
      }
      if (inRag) {
        value.forEach((item, index) => walk(item, `${path || key}[${index}]`, key, 'rag', depth + 1));
        return;
      }
      if (keyNorm === 'messages' || keyNorm === 'prompts' || keyNorm === 'templates') {
        value.forEach((item, index) => {
          const itemPath = `${path || key}[${index}]`;
          if (typeof item === 'string') {
            const role: PromptRole = keyNorm === 'messages' ? 'user' : 'system';
            scanString(item, itemPath, key, 'message');
            addPrompt({ role, kind: kindFromRole(role), content: item, location: itemPath, line: lineOf(raw, item) });
          } else {
            walk(item, itemPath, key, 'prompt', depth + 1);
          }
        });
        return;
      }
      value.forEach((item, index) => walk(item, `${path || key}[${index}]`, key, pathZone, depth + 1));
      return;
    }

    if (!isRecord(value)) return;

    if (inExamples) {
      for (const [childKey, childValue] of Object.entries(value)) {
        walk(childValue, `${path || key}.${childKey}`, childKey, 'examples', depth + 1);
      }
      return;
    }

    const isToolCollection =
      hasKey(TOOL_KEYS, keyNorm) &&
      depth > 0 &&
      !('function' in value) &&
      !('name' in value) &&
      !('type' in value) &&
      !('tool' in value);
    if (isToolCollection) {
      hasAgentLoop = true;
      if (!Array.isArray(value)) {
        for (const [name, spec] of Object.entries(value)) addTool(spec, name, `${path || key}.${name}`);
      }
    }

    if (pathZone !== 'tools' && pathZone !== 'output' && pathZone !== 'message' && pathZone !== 'rag' && pathZone !== 'examples') {
      if (hasKey(AGENT_KEYS, keyNorm)) hasAgentLoop = true;
      if (hasKey(MODEL_KEYS, keyNorm)) hasModelConfig = true;
    }

    // Message / prompt-template object.
    const contentKey = Object.keys(value).find(
      (candidate) =>
        hasKey(CONTENT_KEYS, normKey(candidate)) &&
        (typeof value[candidate] === 'string' || Array.isArray(value[candidate]) || isRecord(value[candidate])),
    );
    const explicitRole = typeof value.role === 'string';
    const promptCollectionPath = /(?:^|\.)(?:messages|prompts|templates)(?:\[|\.|$)/i.test(path) || pathZone === 'prompt';
    const looksLikeRootConfig = ['model', 'tools', 'agent', 'output', 'rag', 'few_shot_examples', 'fewShotExamples'].some(
      (field) => field in value,
    );
    const systemField = (pathZone === 'agent' || pathZone === 'generic') && hasKey(SYSTEM_KEYS, keyNorm);
    if (pathZone !== 'message' && contentKey && (explicitRole || systemField || (promptCollectionPath && !looksLikeRootConfig))) {
      const content = extractText(value[contentKey]);
      if (content && content.trim()) {
        const role = systemField && !explicitRole ? 'system' : inferRole(value, path);
        if (inRag) addRag(content, path || 'rag.template');
        else {
          const resolvedRole: PromptRole = explicitRole
            ? (['system', 'developer', 'user', 'assistant'].includes(String(value.role).toLowerCase())
                ? (String(value.role).toLowerCase() === 'developer' ? 'system' : (String(value.role).toLowerCase() as PromptRole))
                : role)
            : role === 'unknown'
              ? pathZone === 'prompt'
                ? /messages/.test(path)
                  ? 'user'
                  : 'system'
                : 'unknown'
              : role;
          const finalRole: PromptRole = resolvedRole === 'unknown' ? 'template' : resolvedRole;
          scanString(content, `${path || key}.${contentKey}`, contentKey, 'message');
          if (finalRole === 'rag') addRag(content, path || 'rag.template');
          else
            addPrompt({
              role: finalRole,
              kind: kindFromRole(finalRole),
              content,
              location: path || key || 'prompt',
              line: lineOf(raw, content),
            });
        }
      }
      for (const [childKey, childValue] of Object.entries(value)) {
        if (hasKey(CONTENT_KEYS, normKey(childKey))) {
          walk(childValue, `${path || key}.${childKey}`, childKey, 'message', depth + 1);
        } else if (normKey(childKey) !== 'role' || typeof childValue !== 'string') {
          walk(childValue, `${path || key}.${childKey}`, childKey, pathZone, depth + 1);
        }
      }
      return;
    }

    // Output shape metadata.
    if (pathZone === 'output' || hasKey(OUTPUT_KEYS, keyNorm)) {
      for (const [childKey, childValue] of Object.entries(value)) {
        const ck = normKey(childKey);
        if (ck === 'schema' || ck === 'jsonschema' || ck === 'responseschema' || ck === 'outputschema') {
          if (isRecord(childValue) || Array.isArray(childValue)) hasSchema = true;
        }
        if (ck === 'responseformat' && isRecord(childValue)) {
          if (isRecord(childValue.json_schema) || isRecord(childValue.schema)) hasSchema = true;
          if (typeof childValue.type === 'string' && childValue.type.toLowerCase().includes('json')) asksJson = true;
        }
      }
    }
    if (keyNorm === 'responseformat' && isRecord(value)) {
      if (isRecord(value.json_schema) || isRecord(value.schema)) hasSchema = true;
      if (typeof value.type === 'string' && value.type.toLowerCase().includes('json')) asksJson = true;
    }
    if (keyNorm === 'schema' || keyNorm === 'jsonschema' || keyNorm === 'outputschema' || keyNorm === 'responseschema') {
      if (isRecord(value) || Array.isArray(value)) hasSchema = true;
    }

    // RAG collection objects.
    if (inRag) {
      for (const [childKey, childValue] of Object.entries(value)) {
        const ck = normKey(childKey);
        const childPath = `${path || key}.${childKey}`;
        if (typeof childValue === 'string') {
          if (['template', 'prompt', 'content', 'text', 'value', 'body'].includes(ck) || !pathZone) {
            scanString(childValue, childPath, childKey, 'rag');
            addRag(childValue, childPath);
          } else scanString(childValue, childPath, childKey, 'rag');
        } else walk(childValue, childPath, childKey, 'rag', depth + 1);
      }
      return;
    }

    // Tool collections keyed as objects.
    if (isToolCollection) {
      for (const [name, spec] of Object.entries(value)) {
        const toolPath = `${path || key}.${name}`;
        addTool(spec, name, toolPath);
        walk(spec, toolPath, name, 'tools', depth + 1);
      }
      return;
    }

    const configContext = pathZone !== 'tools' && pathZone !== 'output' && pathZone !== 'message';
    for (const [childKey, childValue] of Object.entries(value)) {
      const ck = normKey(childKey);
      const childPath = path ? `${path}.${childKey}` : childKey;
      let childZone = pathZone;
      if (hasKey(EXAMPLE_KEYS, ck)) childZone = 'examples';
      else if (hasKey(RAG_KEYS, ck)) childZone = 'rag';
      else if (hasKey(TOOL_KEYS, ck)) childZone = 'tools';
      else if (hasKey(MODEL_KEYS, ck) && configContext) {
        childZone = 'model';
        hasModelConfig = true;
      } else if (hasKey(OUTPUT_KEYS, ck) && pathZone !== 'tools') childZone = 'output';
      else if (hasKey(AGENT_KEYS, ck) && configContext) {
        childZone = 'agent';
        hasAgentLoop = true;
      } else if (ck === 'messages' || ck === 'prompts' || ck === 'templates') childZone = 'prompt';

      const schemaInOutput =
        (pathZone === 'output' || /(^|\.)(output|response|render|renderer|rendering)(\.|$)/i.test(path)) &&
        pathZone !== 'tools';
      if (typeof childValue === 'string' && ck === 'responseformat' && childValue.toLowerCase().includes('json')) asksJson = true;
      if (childValue === true && ['sanitize', 'sanitizehtml', 'sanitizeoutput', 'escaped', 'escape', 'escapehtml', 'validated'].includes(ck))
        sanitizeTrue = true;
      if (
        (ck === 'schema' || ck === 'jsonschema' || ck === 'responseschema' || ck === 'outputschema') &&
        (isRecord(childValue) || Array.isArray(childValue)) &&
        (schemaInOutput || pathZone === 'generic' || pathZone === 'model' || pathZone === 'agent')
      )
        hasSchema = true;
      walk(childValue, childPath, childKey, childZone, depth + 1);
    }
  };

  if (object && typeof object.role === 'string') {
    walk(object, '', '', 'generic');
  } else if (object) {
    for (const [childKey, childValue] of Object.entries(object)) {
      const ck = normKey(childKey);
      let childZone = 'generic';
      if (hasKey(EXAMPLE_KEYS, ck)) childZone = 'examples';
      else if (hasKey(RAG_KEYS, ck)) childZone = 'rag';
      else if (hasKey(TOOL_KEYS, ck)) childZone = 'tools';
      else if (hasKey(MODEL_KEYS, ck)) {
        childZone = 'model';
        hasModelConfig = true;
      } else if (hasKey(OUTPUT_KEYS, ck)) childZone = 'output';
      else if (hasKey(AGENT_KEYS, ck)) {
        childZone = 'agent';
        hasAgentLoop = true;
      } else if (ck === 'messages' || ck === 'prompts' || ck === 'templates') childZone = 'prompt';
      if (
        (ck === 'schema' || ck === 'jsonschema' || ck === 'responseschema' || ck === 'outputschema') &&
        (isRecord(childValue) || Array.isArray(childValue)) &&
        (/schema|output|response/i.test(childKey) || ['output', 'response', 'responseformat', 'outputschema'].includes(ck))
      )
        hasSchema = true;
      walk(childValue, childKey, childKey, childZone, 1);
    }
  } else if (Array.isArray(root)) {
    walk(root, 'root', 'root', 'generic', 1);
  }

  if (!prompts.length && !ragTemplates.length && object && typeof object.role !== 'string') {
    const fallback = ['prompt', 'content', 'text', 'template', 'instructions']
      .map((key) => object[key])
      .find((value) => typeof value === 'string');
    if (typeof fallback === 'string' && fallback.trim()) {
      addPrompt({ role: 'system', kind: 'system', content: fallback, location: 'prompt', line: lineOf(raw, fallback) });
      scanString(fallback, 'prompt', 'prompt', 'generic');
    }
  }

  const systemPrompts = prompts.filter((entry) => entry.role === 'system');
  const piiTexts: PromptEntry[] = [
    ...prompts,
    ...examples,
    ...agentTexts,
    ...ragTemplates.map((item) => ({ role: 'rag' as PromptRole, kind: 'rag' as PromptKind, content: item.content, location: item.location, line: item.line })),
  ];

  return {
    format,
    raw,
    filename,
    root,
    object,
    prompts,
    systemPrompts,
    examples,
    ragTemplates,
    tools,
    piiTexts,
    allStrings,
    model: { temperature, maxTokens, hasModelConfig },
    agent: { hasAgentLoop, maxSteps },
    output: {
      renderMode: renderModes.length ? renderModes[renderModes.length - 1] : null,
      sanitizeTrue,
      asksJson,
      hasSchema,
      sinks,
    },
    deterministicHints: [...deterministicSet].sort(),
  };
}

export interface ParseOptions {
  filename?: string;
  inputFormat?: string;
}

export function parseInput(raw: string, options: ParseOptions = {}): NormalizedInput {
  if (typeof raw !== 'string' || !raw.trim()) throw new AnalysisError('Expected prompt or config content');
  if (raw.length > MAX_INPUT_LENGTH) throw new AnalysisError('Input exceeds 2.5 MB');
  const filename = options.filename?.trim() ? options.filename.trim().slice(0, 160) : 'prompt.txt';
  const { root, format } = parseRoot(raw, filename, options.inputFormat);
  const normalized = normalizeInput(root, raw, filename);
  normalized.format = format;
  return normalized;
}

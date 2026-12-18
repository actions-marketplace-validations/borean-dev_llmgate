import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { auditPrompt } from './engine/rules.ts';
import { AnalysisError, detectInputFormat, MAX_INPUT_LENGTH, stringifyConfig } from './engine/parse.ts';
import { isRecord } from './engine/guards.ts';

const protocols = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];

const commonProperties = {
  config: {
    description: 'LLM prompt or agent configuration as a JSON/YAML string or an object',
    oneOf: [{ type: 'object' }, { type: 'string' }],
  },
  content: { type: 'string', description: 'Raw prompt, JSON or YAML content' },
  prompt: { type: 'string', description: 'Raw system prompt or prompt template text' },
  template: { type: 'string', description: 'Prompt template text (alias for prompt)' },
  yaml: { type: 'string', description: 'YAML prompt/tool configuration' },
  json: { type: 'string', description: 'JSON prompt/tool configuration' },
  filename: { type: 'string', description: 'Virtual filename used for format detection and finding locations' },
};

const tools = [
  {
    name: 'audit_llm_prompt_config',
    description:
      'Audit an LLM system prompt, prompt template, JSON/YAML prompt config or OpenAI/Anthropic/Gemini agent tool definitions for 14 deterministic OWASP LLM Top 10 rules (LG001-LG014): prompt injection boundaries, missing delimiters, prompt-secrecy reliance, hardcoded credentials/PII, unsafe output rendering, excessive-agency tools, SSRF/path-traversal tools, missing consumption limits, strict schema validation, invisible Unicode, overbroad temperature, RAG source tagging and refusal boundaries. Returns findings, SARIF-ready rule metadata and a hardened XML-delimited prompt + scoped tool rewrite. Credentials and PII are redacted.',
    inputSchema: {
      type: 'object',
      properties: commonProperties,
    },
  },
  {
    name: 'harden_prompt_template',
    description:
      'Generate a hardened rewrite of an LLM prompt or agent config: XML-delimited system prompt with untrusted-input boundaries, PII/credential redaction, explicit refusal/fallback boundary, strict output schema, max_tokens/max_steps limits, and scoped strict tool schemas with domain/path allowlists and approval gates for dangerous tools.',
    inputSchema: {
      type: 'object',
      properties: commonProperties,
    },
  },
];

interface ExtractedInput {
  raw: string;
  filename: string;
  inputFormat?: string;
}

function finiteString(value: unknown, max: number): string | undefined {
  if (typeof value !== 'string' || !value.trim() || value.length > max) return undefined;
  return value.trim();
}

function extractInput(args: Record<string, unknown>): ExtractedInput | null {
  let raw: string | undefined;
  let inputFormat: string | undefined;
  const suppliedName = finiteString(args.filename, 200)?.slice(0, 120);
  const config = args.config ?? args.prompt_config ?? args.promptConfig ?? args.agent;
  if (isRecord(config) || Array.isArray(config)) {
    raw = stringifyConfig(config);
    inputFormat = 'json';
  } else if (typeof config === 'string' && config.trim()) {
    raw = config;
    inputFormat = detectInputFormat(raw);
  } else {
    for (const key of ['yaml', 'json', 'content', 'prompt', 'template', 'text', 'system_prompt', 'systemPrompt', 'raw', 'source']) {
      const value = args[key];
      if (typeof value !== 'string' || !value.trim()) continue;
      raw = value;
      if (key === 'yaml' || key === 'json') inputFormat = key;
      else if (key === 'content' && !suppliedName) inputFormat = detectInputFormat(raw);
      break;
    }
  }
  if (!raw || raw.length > MAX_INPUT_LENGTH) return null;
  const filename = suppliedName ?? (inputFormat === 'yaml' || inputFormat === 'json' ? `agent.${inputFormat}` : 'prompt.prompt');
  return { raw, filename, inputFormat };
}

function textResult(value: unknown): { content: { type: 'text'; text: string }[] } {
  return { content: [{ type: 'text', text: JSON.stringify(value) }] };
}

function errorResult(message: string): { isError: true; content: { type: 'text'; text: string }[] } {
  return { isError: true, content: [{ type: 'text', text: message }] };
}

function runTool(name: string, args: Record<string, unknown>): { isError?: true; content: { type: 'text'; text: string }[] } {
  try {
    const input = extractInput(args);
    if (!input) return errorResult('Invalid arguments: provide config, content, prompt, yaml or json (max 2.5 MB)');
    const report = auditPrompt(input.raw, input);
    if (name === 'audit_llm_prompt_config') return textResult(report);
    const hardened = report.hardened;
    const after = auditPrompt(JSON.stringify(hardened.config), { filename: 'hardened-config.json', inputFormat: 'json' });
    return textResult({
      product: 'llmgate',
      version: '1.0.0',
      filename: input.filename,
      system_prompt: hardened.systemPrompt,
      hardened_prompt: hardened.systemPrompt,
      prompt: hardened.systemPrompt,
      hardened_config: hardened.config,
      config: hardened.config,
      tools: hardened.tools,
      changes: hardened.changes,
      hardening_changes: hardened.changes,
      markdown: hardened.markdown,
      findings_before: report.summary,
      remaining_findings: after.findings,
    });
  } catch (err) {
    if (err instanceof AnalysisError) return errorResult(err.message);
    return errorResult(err instanceof Error ? err.message : 'Invalid arguments');
  }
}

export function rpc(line: string): Record<string, unknown> | undefined {
  let request: unknown;
  try {
    request = JSON.parse(line);
  } catch {
    return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  }
  if (
    !isRecord(request) ||
    request.jsonrpc !== '2.0' ||
    typeof request.method !== 'string' ||
    ('id' in request && request.id !== null && !['number', 'string'].includes(typeof request.id))
  ) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
  }
  if (!('id' in request)) return undefined;
  const id = request.id as string | number | null;
  const base = { jsonrpc: '2.0', id };
  const error = (code: number, message: string) => ({ ...base, error: { code, message } });
  const params = isRecord(request.params) ? request.params : {};
  if (request.method === 'initialize') {
    const requested = params.protocolVersion;
    return {
      ...base,
      result: {
        protocolVersion: typeof requested === 'string' && protocols.includes(requested) ? requested : '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'llmgate', version: '1.0.0' },
      },
    };
  }
  if (request.method === 'ping') return { ...base, result: {} };
  if (request.method === 'tools/list') return { ...base, result: { tools } };
  if (request.method !== 'tools/call') return error(-32601, 'Method not found');
  const args = isRecord(params.arguments) ? params.arguments : {};
  const name = params.name;
  if (name !== 'audit_llm_prompt_config' && name !== 'harden_prompt_template') return error(-32602, 'Unknown tool');
  if (!Object.keys(args).length) return error(-32602, 'Invalid tool arguments');
  const result = runTool(name, args);
  return { ...base, result };
}

// A JSON escape can use six characters per input code unit. Discard oversized
// frames through the next newline without buffering the rest of the request.
async function* requestLines(): AsyncGenerator<string | null> {
  const maxFrame = MAX_INPUT_LENGTH * 6 + 65_536;
  let line: string | null = '';
  for await (const chunk of process.stdin.setEncoding('utf8')) {
    let start = 0;
    while (start < chunk.length) {
      const newline = chunk.indexOf('\n', start);
      const end = newline < 0 ? chunk.length : newline;
      if (line !== null) {
        line = line.length + end - start > maxFrame ? null : line + chunk.slice(start, end);
      }
      if (newline < 0) break;
      yield line;
      line = '';
      start = newline + 1;
    }
  }
  if (line !== '') yield line;
}

export async function serveMcp(): Promise<void> {
  for await (const line of requestLines()) {
    if (line !== null && !line.trim()) continue;
    const reply = line === null
      ? { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request too large' } }
      : rpc(line);
    if (reply && !process.stdout.write(JSON.stringify(reply) + '\n')) await once(process.stdout, 'drain');
  }
}
export const mcp = serveMcp;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await serveMcp();

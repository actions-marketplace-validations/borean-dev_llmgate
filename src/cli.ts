#!/usr/bin/env bun
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { auditPrompt, rules, RULE_IDS } from './engine/rules.ts';
import { formats, render, type Format } from './engine/export.ts';
import { AnalysisError, detectInputFormat, MAX_INPUT_LENGTH } from './engine/parse.ts';
import type { Finding } from './engine/types.ts';
import { serveMcp } from './mcp.ts';

const usage = `llmgate check <prompt-or-config|-> [--format text|json|markdown|sarif|annotations] [--fail-on critical|high|medium|low|none] [--input-format json|yaml|prompt] [--content <text>] [-o report] [--summary file.md]
llmgate rules
llmgate mcp`;

async function readText(path: string, label: string): Promise<string> {
  const data = await readFile(path);
  if (data.byteLength > MAX_INPUT_LENGTH) throw new Error(`${label} exceeds 2.5 MB`);
  return data.toString('utf8');
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buffer.byteLength;
    if (total > MAX_INPUT_LENGTH) throw new Error('Input exceeds 2.5 MB');
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | true> } {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  const valueFlags: Record<string, true> = {
    '--format': true,
    '--fail-on': true,
    '--input-format': true,
    '--from': true,
    '--content': true,
    '--prompt': true,
    '-o': true,
    '--output': true,
    '--summary': true,
  };
  const boolFlags: Record<string, true> = { '--help': true, '-h': true };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith('-') && arg !== '-') {
      if (boolFlags[arg]) {
        flags.set(arg, true);
        continue;
      }
      if (!valueFlags[arg] || i + 1 >= args.length || flags.has(arg)) throw new Error(usage);
      flags.set(arg, args[++i]);
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

const severityRank: Record<Finding['severity'], number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function failOnRank(raw: string): number {
  const key = raw.trim().toLowerCase();
  if (key === 'none' || key === 'never' || key === 'off') return Number.POSITIVE_INFINITY;
  if (key === 'critical') return 4;
  if (key === 'high') return 3;
  if (key === 'medium') return 2;
  if (key === 'low') return 1;
  if (key === 'info') return 0;
  throw new Error(`Unknown --fail-on level: ${raw}`);
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    console.log(usage);
    return command ? 0 : 2;
  }
  if (command === 'mcp') {
    await serveMcp();
    return 0;
  }
  if (command === 'rules') {
    for (const id of RULE_IDS) {
      const rule = rules[id];
      console.log(`${rule.id} ${rule.severity.toUpperCase()} ${rule.owasp} ${rule.title} — ${rule.summary}`);
    }
    return 0;
  }
  if (command !== 'check') throw new Error(usage);
  const { positional, flags } = parseFlags(rest);
  if (flags.has('--help') || flags.has('-h')) {
    console.log(usage);
    return 0;
  }
  const format = (flags.get('--format') as Format | undefined) ?? 'text';
  if (!formats.includes(format)) throw new Error(`Unknown format: ${String(format)}`);
  const threshold = failOnRank((flags.get('--fail-on') as string | undefined) ?? 'high');
  const inputFormat = (flags.get('--input-format') ?? flags.get('--from')) as string | undefined;
  if (positional.length > 1) throw new Error(usage);

  let raw: string | undefined;
  let filename = 'inline.prompt';
  const inline = (flags.get('--content') ?? flags.get('--prompt')) as string | undefined;
  if (inline !== undefined) {
    raw = inline;
    filename = `inline.${detectInputFormat(raw)}`;
  }
  const path = positional[0];
  if (path !== undefined) {
    if (inline !== undefined) throw new Error('Use either a file path or --content/--prompt, not both');
    raw = path === '-' ? await readStdin() : await readText(path, 'Input file');
    filename = path === '-' ? `inline.${detectInputFormat(raw)}` : basename(path);
  }
  if (raw === undefined) throw new Error('Expected an input file, --content, --prompt or -');
  if (!raw.trim()) throw new Error('Input is empty');

  let report;
  try {
    report = auditPrompt(raw, { filename, inputFormat });
  } catch (error) {
    if (error instanceof AnalysisError) throw new Error(error.message);
    throw error;
  }

  const result = render(report, format);
  const outputPath = (flags.get('-o') ?? flags.get('--output')) as string | undefined;
  if (outputPath) await writeFile(outputPath, result + '\n');
  else console.log(result);
  const summaryPath = flags.get('--summary') as string | undefined;
  if (summaryPath) await writeFile(summaryPath, render(report, 'markdown') + '\n');
  const failed = report.findings.some((finding) => severityRank[finding.severity] >= threshold);
  return failed ? 1 : 0;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  console.error('llmgate:', error instanceof Error ? error.message.replace(/[\r\n]+/g, ' ') : 'Command failed');
  process.exitCode = 2;
}

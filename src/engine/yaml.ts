/**
 * Small, dependency-free YAML 1.2 subset parser for prompt and agent configs.
 * Supports nested mappings/sequences, flow collections, quoted scalars,
 * comments and literal/folded block scalars.
 */

import { MAX_CONFIG_DEPTH } from './guards.ts';

export class YamlError extends Error {
  line: number | undefined;
  constructor(message: string, line?: number) {
    super(line ? `${message} (line ${line})` : message);
    this.name = 'YamlError';
    this.line = line;
  }
}

interface YLine {
  indent: number;
  text: string;
  raw: string;
  rawContent: string;
  number: number;
  blank: boolean;
  comment: boolean;
}

interface Cursor {
  i: number;
}

function stripComment(text: string): string {
  let quote: "'" | '"' | null = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (ch === '\\') i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'" && text[i + 1] === "'") i++;
      else if (ch === "'") quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === '#' && depth === 0 && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i).trimEnd();
    }
  }
  return text.trimEnd();
}

function tokenize(source: string): YLine[] {
  const rawLines = source.replace(/\r\n?/g, '\n').split('\n');
  const lines: YLine[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const match = /^([ \t]*)/.exec(raw)!;
    const whitespace = match[1];
    if (whitespace.includes('\t')) throw new YamlError('Tabs are not allowed for YAML indentation', i + 1);
    const indent = whitespace.length;
    const rawContent = raw.slice(indent);
    const trimmed = rawContent.trim();
    const comment = trimmed.startsWith('#');
    const text = comment ? '' : stripComment(rawContent).trim();
    lines.push({
      indent,
      text,
      raw,
      rawContent,
      number: i + 1,
      blank: trimmed === '' || comment,
      comment,
    });
  }
  return lines;
}

function nextContent(lines: YLine[], from: number, minIndent = 0): number {
  let i = from;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.blank) {
      if (line.text === '---' && line.indent === 0) {
        i++;
        continue;
      }
      if (line.text === '...' && line.indent === 0) return -1;
      if (line.indent >= minIndent) return i;
      return -1;
    }
    i++;
  }
  return -1;
}

function findColon(text: string): number {
  let quote: "'" | '"' | null = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (ch === '\\') i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'" && text[i + 1] === "'") i++;
      else if (ch === "'") quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ':' && depth === 0) {
      const next = text[i + 1];
      if (next === undefined || /\s/.test(next)) return i;
    }
  }
  return -1;
}

function splitTopLevel(text: string, separator = ','): string[] {
  const parts: string[] = [];
  let quote: "'" | '"' | null = null;
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (ch === '\\') i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'" && text[i + 1] === "'") i++;
      else if (ch === "'") quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{' || ch === '(') depth++;
    else if (ch === ']' || ch === '}' || ch === ')') depth--;
    else if (ch === separator && depth === 0) {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = text.slice(start).trim();
  if (tail || parts.length) parts.push(tail);
  return parts;
}

function unquoteDouble(text: string, lineNo?: number): string {
  try {
    return JSON.parse(text) as string;
  } catch {
    const inner = text.slice(1, -1);
    let out = '';
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (ch !== '\\') {
        out += ch;
        continue;
      }
      const next = inner[++i];
      if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else if (next === 'b') out += '\b';
      else if (next === 'f') out += '\f';
      else if (next === '"') out += '"';
      else if (next === '\\') out += '\\';
      else if (next === '/') out += '/';
      else if (next === 'u') {
        const hex = inner.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new YamlError('Invalid unicode escape', lineNo);
        out += String.fromCharCode(parseInt(hex, 16));
        i += 4;
      } else if (next === 'x') {
        const hex = inner.slice(i + 1, i + 3);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new YamlError('Invalid hex escape', lineNo);
        out += String.fromCharCode(parseInt(hex, 16));
        i += 2;
      } else out += next;
    }
    return out;
  }
}

function parseScalarOrFlow(raw: string, lineNo?: number, depth = 0): unknown {
  if (depth > MAX_CONFIG_DEPTH) throw new YamlError(`Configuration exceeds maximum depth of ${MAX_CONFIG_DEPTH}`, lineNo);
  const text = raw.trim();
  if (text === '') return null;
  if (text.startsWith('[')) {
    if (!text.endsWith(']')) throw new YamlError('Unterminated flow sequence', lineNo);
    const inner = text.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner).map((part) => parseScalarOrFlow(part, lineNo, depth + 1));
  }
  if (text.startsWith('{')) {
    if (!text.endsWith('}')) throw new YamlError('Unterminated flow mapping', lineNo);
    const inner = text.slice(1, -1).trim();
    const out: Record<string, unknown> = {};
    if (!inner) return out;
    for (const part of splitTopLevel(inner)) {
      if (!part) continue;
      const colon = findColon(part);
      if (colon < 0) throw new YamlError('Invalid flow mapping entry', lineNo);
      const key = scalarKey(part.slice(0, colon).trim(), lineNo, depth + 1);
      out[key] = parseScalarOrFlow(part.slice(colon + 1).trim(), lineNo, depth + 1);
    }
    return out;
  }
  if (text.startsWith('"')) {
    if (text.length < 2 || !text.endsWith('"')) throw new YamlError('Unterminated double-quoted string', lineNo);
    return unquoteDouble(text, lineNo);
  }
  if (text.startsWith("'")) {
    if (text.length < 2 || !text.endsWith("'")) throw new YamlError('Unterminated single-quoted string', lineNo);
    return text.slice(1, -1).replaceAll("''", "'");
  }
  const lower = text.toLowerCase();
  if (lower === 'null' || text === '~') return null;
  if (lower === 'true') return true;
  if (lower === 'false') return false;
  if (/^[-+]?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][-+]?\d+)?$/.test(text)) {
    const num = Number(text);
    if (Number.isFinite(num)) return num;
  }
  if (/^0x[0-9a-fA-F]+$/.test(text)) return parseInt(text, 16);
  return text;
}

function scalarKey(raw: string, lineNo?: number, depth = 0): string {
  const value = parseScalarOrFlow(raw, lineNo, depth);
  return value === null ? 'null' : String(value);
}

function parseBlockScalar(
  lines: YLine[],
  cursor: Cursor,
  parentIndent: number,
  header: string,
): string {
  const style = header[0] === '>' ? 'folded' : 'literal';
  const chomp = header.includes('-') ? 'strip' : header.includes('+') ? 'keep' : 'clip';
  let i = cursor.i;
  let blockIndent: number | null = null;
  while (i < lines.length) {
    const line = lines[i];
    if (line.blank) {
      i++;
      continue;
    }
    if (line.indent <= parentIndent) break;
    blockIndent = line.indent;
    break;
  }
  cursor.i = i;
  const collected: string[] = [];
  if (blockIndent === null) return '';
  while (cursor.i < lines.length) {
    const line = lines[cursor.i];
    if (line.blank) {
      collected.push('');
      cursor.i++;
      continue;
    }
    if (line.indent < blockIndent) break;
    collected.push(line.raw.slice(blockIndent));
    cursor.i++;
  }
  let result: string;
  if (style === 'literal') {
    result = collected.join('\n');
  } else {
    let out = '';
    for (let index = 0; index < collected.length; index++) {
      const current = collected[index];
      const prev = index > 0 ? collected[index - 1] : '';
      if (index === 0) out = current;
      else if (current === '' || prev === '') out += '\n' + current;
      else if (/^[ \t]/.test(current) || /^[ \t]/.test(prev)) out += '\n' + current;
      else out += ' ' + current;
    }
    result = out;
  }
  if (chomp === 'strip') return result.replace(/\n+$/, '');
  if (chomp === 'keep') return result + '\n';
  return result.replace(/\n+$/, '') + (result ? '\n' : '');
}

function isBlockHeader(text: string): boolean {
  return /^[|>][+-]?\d*$/.test(text);
}

function parseMapping(
  lines: YLine[],
  cursor: Cursor,
  indent: number,
  virtualFirst?: YLine,
): Record<string, unknown> {
  const obj: Record<string, unknown> = {};
  let first: YLine | undefined = virtualFirst;
  while (true) {
    let line: YLine;
    if (first) {
      line = first;
      first = undefined;
    } else {
      const index = nextContent(lines, cursor.i, indent);
      if (index < 0) break;
      line = lines[index];
      if (line.indent !== indent) break;
      if (line.text === '-' || line.text.startsWith('- ')) break;
      cursor.i = index + 1;
    }
    const colon = findColon(line.text);
    if (colon < 0) throw new YamlError('Expected a mapping key', line.number);
    const key = scalarKey(line.text.slice(0, colon).trim(), line.number);
    if (Object.prototype.hasOwnProperty.call(obj, key))
      throw new YamlError(`Duplicate mapping key "${key}"`, line.number);
    const valueText = line.text.slice(colon + 1).trim();
    if (valueText === '') {
      const nextIndex = nextContent(lines, cursor.i, indent);
      if (nextIndex >= 0) {
        const nextLine = lines[nextIndex];
        if (nextLine.indent > indent) {
          cursor.i = nextIndex;
          obj[key] = parseNode(lines, cursor, nextLine.indent);
        } else if (nextLine.indent === indent && (nextLine.text === '-' || nextLine.text.startsWith('- '))) {
          cursor.i = nextIndex;
          obj[key] = parseSequence(lines, cursor, indent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = null;
      }
    } else if (isBlockHeader(valueText)) {
      obj[key] = parseBlockScalar(lines, cursor, indent, valueText);
    } else {
      obj[key] = parseScalarOrFlow(valueText, line.number);
    }
  }
  return obj;
}

function parseSequence(lines: YLine[], cursor: Cursor, indent: number): unknown[] {
  const out: unknown[] = [];
  while (true) {
    const index = nextContent(lines, cursor.i, indent);
    if (index < 0) break;
    const line = lines[index];
    if (line.indent !== indent) break;
    if (!(line.text === '-' || line.text.startsWith('- '))) break;
    cursor.i = index + 1;
    const afterDash = line.text.slice(1);
    const trimmedStart = afterDash.trimStart();
    const extraSpaces = afterDash.length - trimmedStart.length;
    if (trimmedStart === '') {
      const nextIndex = nextContent(lines, cursor.i, indent + 1);
      if (nextIndex >= 0 && lines[nextIndex].indent > indent) {
        cursor.i = nextIndex;
        out.push(parseNode(lines, cursor, lines[nextIndex].indent));
      } else {
        out.push(null);
      }
      continue;
    }
    if (isBlockHeader(trimmedStart)) {
      out.push(parseBlockScalar(lines, cursor, indent, trimmedStart));
      continue;
    }
    const contentIndent = indent + 1 + extraSpaces;
    if (findColon(trimmedStart) >= 0 && !trimmedStart.startsWith('{') && !trimmedStart.startsWith('[')) {
      const virtual: YLine = {
        indent: contentIndent,
        text: trimmedStart,
        raw: line.raw,
        rawContent: trimmedStart,
        number: line.number,
        blank: false,
        comment: false,
      };
      out.push(parseMapping(lines, cursor, contentIndent, virtual));
      continue;
    }
    if (trimmedStart === '-' || trimmedStart.startsWith('- ')) {
      // Inline nested sequence such as "- - a". Parse via a synthetic line list.
      const inner = parseScalarOrFlow(trimmedStart.startsWith('- ') ? `[${trimmedStart.slice(2)}]` : '[]', line.number);
      out.push(inner);
      continue;
    }
    out.push(parseScalarOrFlow(trimmedStart, line.number));
  }
  return out;
}

function parseNode(lines: YLine[], cursor: Cursor, indent: number): unknown {
  const index = nextContent(lines, cursor.i, indent);
  if (index < 0) return null;
  const line = lines[index];
  cursor.i = index;
  if (line.indent < indent) return null;
  if (line.text === '-' || line.text.startsWith('- ')) return parseSequence(lines, cursor, line.indent);
  if (findColon(line.text) >= 0) return parseMapping(lines, cursor, line.indent);
  cursor.i++;
  return parseScalarOrFlow(line.text, line.number);
}

export function parseYaml(source: string): unknown {
  if (typeof source !== 'string') throw new YamlError('YAML input must be a string');
  const lines = tokenize(source);
  const cursor: Cursor = { i: 0 };
  let index = nextContent(lines, 0, 0);
  if (index < 0) return {};
  while (index >= 0 && lines[index].text === '---' && lines[index].indent === 0) {
    cursor.i = index + 1;
    index = nextContent(lines, cursor.i, 0);
  }
  if (index < 0) return {};
  const line = lines[index];
  cursor.i = index;
  let value: unknown;
  if (line.text === '-' || line.text.startsWith('- ')) value = parseSequence(lines, cursor, line.indent);
  else if (findColon(line.text) >= 0) value = parseMapping(lines, cursor, line.indent);
  else {
    cursor.i = index + 1;
    value = parseScalarOrFlow(line.text, line.number);
  }
  const trailing = nextContent(lines, cursor.i, 0);
  if (trailing >= 0 && lines[trailing].text !== '...')
    throw new YamlError('Unexpected trailing YAML content', lines[trailing].number);
  return value;
}

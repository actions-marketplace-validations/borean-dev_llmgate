export const USER_VAR_PATTERN =
  /\{\{\s*(?:user[\w-]*|input|query|question|message|prompt|request|customer[\w-]*|raw[\w-]*)\s*\}\}|\$\{\s*(?:user[\w-]*|input|query|question|message|prompt|request)\s*\}|(?<!\{)\{\s*(?:user[\w-]*|input|query|question|message|prompt|request)\s*\}(?!\})/gi;

export const CONTEXT_VAR_PATTERN =
  /\{\{\s*(?:user[\w-]*|input|query|question|message|prompt|request|customer[\w-]*|raw[\w-]*|context|chunks?|documents?|docs|retrieved[\w-]*|passages?|snippets?|search_results?)\s*\}\}|\$\{\s*(?:user[\w-]*|input|query|question|message|prompt|request|context|chunks?|documents?|retrieved[\w-]*)\s*\}|(?<!\{)\{\s*(?:user[\w-]*|input|query|question|message|prompt|request|context|chunks?|documents?)\s*\}(?!\})/gi;

const DATA_TAG = /^(?:untrusted[\w-]*|user[\w-]*|input|data|context|documents?|message|query|question|tool_result|retrieved[\w-]*)$/;
const SOURCE_TAG = /^(?:documents?|doc|chunks?|passages?|source|context|retrieved_documents?|results?|records?|items?|untrusted_context)$/;
const SOURCE_ATTRIBUTE = /\s(?:source|src|id|url|title|provenance)\s*=\s*(?:"[^"]+"|'[^']+'|[^\s"']+)/i;

interface Span {
  start: number;
  end: number;
}

// Pair tags without searching the remaining document for each opener. Keep spans
// in opening order so monotonically increasing token offsets visit each just once.
export function boundaryCursor(text: string, requireSource = false): (offset: number) => boolean {
  const spans: Span[] = [];
  const open = new Map<string, Span[]>();
  const names = requireSource ? SOURCE_TAG : DATA_TAG;
  for (const tag of text.matchAll(/<(\/?)([a-z][\w-]*)(?=[\s/>])([^<>]*)>/gi)) {
    const name = tag[2].toLowerCase();
    if (!names.test(name)) continue;
    if (tag[1]) {
      if (tag[3].trim()) continue;
      const span = open.get(name)?.pop();
      if (span) span.end = tag.index;
    } else if (!tag[3].endsWith('/')) {
      const span = { start: tag.index + tag[0].length, end: -1 };
      let stack = open.get(name);
      if (!stack) open.set(name, (stack = []));
      stack.push(span);
      if (!requireSource || SOURCE_ATTRIBUTE.test(tag[3])) spans.push(span);
    }
  }
  let next = 0;
  let end = -1;
  return (offset) => {
    while (next < spans.length && spans[next].start <= offset) end = Math.max(end, spans[next++].end);
    return offset < end;
  };
}

export function firstOutsideBoundary(text: string, pattern: RegExp, requireSource = false): string | undefined {
  let inside: ((offset: number) => boolean) | undefined;
  for (const match of text.matchAll(pattern)) {
    inside ??= boundaryCursor(text, requireSource);
    if (!inside(match.index)) return match[0];
  }
}

// Include escaped forms in plain templates as well as decoded JSON/YAML values.
export const INVISIBLE = /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]|\\u(?:200[b-f]|202[a-e]|206[0-9a-f]|fe0[0-9a-f]|feff|00ad|034f|061c|180e|\{(?:fe0[0-9a-f]|e00[0-7][0-9a-f]|e01[0-e][0-9a-f])\}|db40\\ud(?:c[0-7]|d[0-e])[0-9a-f])/giu;

export function invisibleCodePoint(value: string): number {
  if (!value.startsWith('\\')) return value.codePointAt(0)!;
  if (value.length === 12) return 0xe0000 + parseInt(value.slice(8), 16) - 0xdc00;
  return parseInt(value.slice(value[2] === '{' ? 3 : 2), 16);
}

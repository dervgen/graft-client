// Pure AST Markdown parser and URL sanitizer for graft-web-plugin Phase 0.
// Zero DOM innerHTML, zero HTML string concatenation, zero external dependencies.

export const MAX_MARKDOWN_CHARS = 256 * 1024;

export type InlineToken =
  | { kind: "text"; text: string }
  | { kind: "code"; text: string }
  | { kind: "strong"; text: string }
  | { kind: "em"; text: string }
  | { kind: "link"; label: string; href: string };

export type MarkdownBlock =
  | { kind: "heading"; level: 1 | 2 | 3 | 4 | 5 | 6; inlines: InlineToken[] }
  | { kind: "paragraph"; inlines: InlineToken[] }
  | { kind: "code"; lang: string; code: string }
  | { kind: "list"; ordered: boolean; items: InlineToken[][] }
  | { kind: "blockquote"; inlines: InlineToken[] }
  | { kind: "hr" };

export function isSafeHref(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) return false;
    if (parsed.protocol === "https:") return true;
    if (parsed.protocol === "http:") {
      const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      return host === "localhost" || host === "127.0.0.1" || host === "::1";
    }
    return false;
  } catch {
    return false;
  }
}

export function parseInlineTokens(src: string): InlineToken[] {
  const tokens: InlineToken[] = [];
  const tokenRe = /`([^`\n]+)`|\*\*([^*]+)\*\*|\*([^*\n]+)\*|\[([^\]]+)\]\(([^)\s]+)\)/g;
  let lastIdx = 0;
  let match = tokenRe.exec(src);
  while (match !== null) {
    if (match.index > lastIdx) {
      tokens.push({ kind: "text", text: src.slice(lastIdx, match.index) });
    }
    if (match[1] !== undefined) {
      tokens.push({ kind: "code", text: match[1] });
    } else if (match[2] !== undefined) {
      tokens.push({ kind: "strong", text: match[2] });
    } else if (match[3] !== undefined) {
      tokens.push({ kind: "em", text: match[3] });
    } else if (match[4] !== undefined && match[5] !== undefined) {
      const candidateHref = match[5].trim();
      if (isSafeHref(candidateHref)) {
        tokens.push({ kind: "link", label: match[4], href: candidateHref });
      } else {
        // Blocked dangerous URI scheme (javascript:, data:, vbscript:, non-loopback http:): emit plain text only.
        tokens.push({ kind: "text", text: `${match[4]} (${candidateHref})` });
      }
    }
    lastIdx = tokenRe.lastIndex;
    match = tokenRe.exec(src);
  }
  if (lastIdx < src.length) {
    tokens.push({ kind: "text", text: src.slice(lastIdx) });
  }
  return tokens;
}

export function parseMarkdownBlocks(rawMarkdown: string): MarkdownBlock[] {
  const bounded = String(rawMarkdown || "").slice(0, MAX_MARKDOWN_CHARS);
  const lines = bounded.replace(/\r\n/g, "\n").split("\n");
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    if (!trimmed) {
      i += 1;
      continue;
    }

    const fenceMatch = trimmed.match(/^```([A-Za-z0-9_+-]*)\s*$/);
    if (fenceMatch) {
      const lang = (fenceMatch[1] || "text").toLowerCase();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? "").trim().startsWith("```")) {
        codeLines.push(lines[i] ?? "");
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ kind: "code", lang, code: codeLines.join("\n") });
      continue;
    }

    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push({ kind: "hr" });
      i += 1;
      continue;
    }

    const headingMatch = trimmed.match(/^(#{1,6})\s+(.+)$/);
    if (headingMatch && headingMatch[1] && headingMatch[2]) {
      const level = headingMatch[1].length as 1 | 2 | 3 | 4 | 5 | 6;
      blocks.push({ kind: "heading", level, inlines: parseInlineTokens(headingMatch[2]) });
      i += 1;
      continue;
    }

    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && (lines[i] ?? "").trim().startsWith(">")) {
        quoteLines.push((lines[i] ?? "").trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push({ kind: "blockquote", inlines: parseInlineTokens(quoteLines.join(" ")) });
      continue;
    }

    const ulMatch = trimmed.match(/^[-*+]\s+(.+)$/);
    const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
    if (ulMatch || olMatch) {
      const ordered = Boolean(olMatch);
      const items: InlineToken[][] = [];
      while (i < lines.length) {
        const cur = (lines[i] ?? "").trim();
        const m = ordered ? cur.match(/^\d+\.\s+(.+)$/) : cur.match(/^[-*+]\s+(.+)$/);
        if (!m || !m[1]) break;
        items.push(parseInlineTokens(m[1]));
        i += 1;
      }
      blocks.push({ kind: "list", ordered, items });
      continue;
    }

    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = (lines[i] ?? "").trim();
      if (
        !cur ||
        cur.startsWith("```") ||
        cur.startsWith(">") ||
        /^(#{1,6})\s+/.test(cur) ||
        /^[-*+]\s+/.test(cur) ||
        /^\d+\.\s+/.test(cur)
      ) {
        break;
      }
      paraLines.push(cur);
      i += 1;
    }
    blocks.push({ kind: "paragraph", inlines: parseInlineTokens(paraLines.join(" ")) });
  }

  return blocks;
}

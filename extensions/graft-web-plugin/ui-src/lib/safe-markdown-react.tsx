// Pure React-compatible AST Markdown renderer for graft-web-plugin Phase 0.
// Strictly maps parseMarkdownBlocks() AST to element descriptors with ZERO HTML string
// interpolation and ZERO raw DOM injection.

import { parseMarkdownBlocks, type InlineToken, type MarkdownBlock } from "./safe-markdown-ast.ts";

export interface VNodeDescriptor {
  readonly tag: string;
  readonly props: Readonly<Record<string, string>>;
  readonly children: readonly (VNodeDescriptor | string)[];
}

export type ElementFactory<TElement> = (
  tag: string,
  props: Readonly<Record<string, string>>,
  ...children: (TElement | string)[]
) => TElement;

function renderInlines<TElement>(
  createEl: ElementFactory<TElement>,
  tokens: readonly InlineToken[],
): (TElement | string)[] {
  return tokens.map((tok, idx): TElement | string => {
    switch (tok.kind) {
      case "text":
        return tok.text;
      case "code":
        return createEl("code", { key: `c-${idx}`, className: "tk-wb-md-code" }, tok.text);
      case "strong":
        return createEl("strong", { key: `s-${idx}` }, tok.text);
      case "em":
        return createEl("em", { key: `e-${idx}` }, tok.text);
      case "link":
        return createEl(
          "a",
          {
            key: `a-${idx}`,
            className: "tk-wb-md-link",
            href: tok.href,
            target: "_blank",
            rel: "noopener noreferrer",
          },
          tok.label,
        );
    }
  });
}

function renderBlock<TElement>(
  createEl: ElementFactory<TElement>,
  block: MarkdownBlock,
  idx: number,
): TElement {
  switch (block.kind) {
    case "heading":
      return createEl(
        `h${block.level}`,
        { key: `h-${idx}` },
        ...renderInlines(createEl, block.inlines),
      );
    case "paragraph":
      return createEl("p", { key: `p-${idx}` }, ...renderInlines(createEl, block.inlines));
    case "blockquote":
      return createEl(
        "blockquote",
        { key: `q-${idx}` },
        ...renderInlines(createEl, block.inlines),
      );
    case "hr":
      return createEl("hr", { key: `hr-${idx}` });
    case "code":
      return createEl(
        "pre",
        { key: `pre-${idx}`, "data-lang": block.lang },
        createEl("code", { key: `code-${idx}` }, block.code),
      );
    case "list":
      return createEl(
        block.ordered ? "ol" : "ul",
        { key: `list-${idx}` },
        ...block.items.map((item, itemIdx) =>
          createEl("li", { key: `li-${idx}-${itemIdx}` }, ...renderInlines(createEl, item)),
        ),
      );
  }
}

export function renderMarkdownWithFactory<TElement>(
  rawMarkdown: string,
  createEl: ElementFactory<TElement>,
): TElement {
  const blocks = parseMarkdownBlocks(rawMarkdown);
  return createEl(
    "div",
    { className: "tk-wb-md-body" },
    ...blocks.map((block, idx) => renderBlock(createEl, block, idx)),
  );
}

export function buildSafeMarkdownTree(rawMarkdown: string): VNodeDescriptor {
  return renderMarkdownWithFactory<VNodeDescriptor>(rawMarkdown, (tag, props, ...children) => ({
    tag,
    props,
    children,
  }));
}

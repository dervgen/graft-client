(function initGraftSafeMarkdown(root) {
  "use strict";

  // Zero-innerHTML, zero-network Markdown and code DOM renderer for Workbench.
  // Uses createElement/createTextNode exclusively and blocks unsafe URL schemes
  // (javascript:, data:, vbscript:, file:).
  const MAX_MARKDOWN_CHARS = 256 * 1024;
  const FILE_PATH_TOKEN_RE =
    /(?:^|[\s(`"'])((?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]+\.(?:md|go|ts|tsx|js|mjs|json|yaml|yml|toml|sql|sh|css|html|py|rs|cc|cpp|h))(?:$|[\s)`"',.:;])/g;

  function isSafeHref(rawUrl) {
    if (typeof rawUrl !== "string") return false;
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
    } catch (_err) {
      return false;
    }
  }

  function appendInlineNodes(doc, container, text) {
    const src = String(text || "");
    const tokenRe = /`([^`\n]+)`|\*\*([^*]+)\*\*|\*([^*\n]+)\*|\[([^\]]+)\]\(([^)\s]+)\)/g;
    let lastIdx = 0;
    let match = tokenRe.exec(src);
    while (match !== null) {
      if (match.index > lastIdx) {
        container.append(doc.createTextNode(src.slice(lastIdx, match.index)));
      }
      if (match[1] !== undefined) {
        const code = doc.createElement("code");
        code.className = "wb-md-inline-code";
        code.textContent = match[1];
        container.append(code);
      } else if (match[2] !== undefined) {
        const strong = doc.createElement("strong");
        strong.textContent = match[2];
        container.append(strong);
      } else if (match[3] !== undefined) {
        const em = doc.createElement("em");
        em.textContent = match[3];
        container.append(em);
      } else if (match[4] !== undefined && match[5] !== undefined) {
        if (isSafeHref(match[5])) {
          const a = doc.createElement("a");
          a.className = "wb-md-link";
          a.setAttribute("href", match[5].trim());
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener noreferrer");
          a.textContent = match[4];
          container.append(a);
        } else {
          container.append(doc.createTextNode(`${match[4]} (${match[5]})`));
        }
      }
      lastIdx = tokenRe.lastIndex;
      match = tokenRe.exec(src);
    }
    if (lastIdx < src.length) {
      container.append(doc.createTextNode(src.slice(lastIdx)));
    }
  }

  function parseTableCells(line) {
    const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
    return trimmed.split("|").map((c) => c.trim());
  }

  function isTableDivider(line) {
    const trimmed = line.trim();
    return /^\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$/.test(trimmed);
  }

  function renderMarkdownToFragment(doc, rawMarkdown, options = {}) {
    if (!doc || typeof doc.createElement !== "function") {
      throw new Error("DOM document is required");
    }
    const root = doc.createElement("div");
    root.className = "wb-md-body";
    const bounded = String(rawMarkdown || "").slice(0, MAX_MARKDOWN_CHARS);
    const lines = bounded.replace(/\r\n/g, "\n").split("\n");
    const onOpenArtifact = typeof options.onOpenArtifact === "function" ? options.onOpenArtifact : null;

    let i = 0;
    let fenceIdx = 0;
    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i += 1;
        continue;
      }

      // Fenced code block
      const fenceMatch = trimmed.match(/^```([A-Za-z0-9_+-]*)\s*$/);
      if (fenceMatch) {
        const lang = (fenceMatch[1] || "text").toLowerCase();
        const codeLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1;
        const codeText = codeLines.join("\n");
        const blockIdx = fenceIdx++;

        const wrap = doc.createElement("div");
        wrap.className = "wb-md-code-wrap";
        const head = doc.createElement("div");
        head.className = "wb-md-code-head";
        const langBadge = doc.createElement("span");
        langBadge.className = "wb-md-code-lang";
        langBadge.textContent = lang;
        head.append(langBadge);

        if (onOpenArtifact && (lang === "markdown" || lang === "md" || codeLines.length >= 6)) {
          const openBtn = doc.createElement("button");
          openBtn.type = "button";
          openBtn.className = "wb-btn-xs";
          openBtn.textContent = options.openReaderLabel || "Open in Reader";
          openBtn.addEventListener("click", () => {
            onOpenArtifact({
              id: `fence_${blockIdx}`,
              title: `${lang} snippet #${blockIdx + 1}`,
              language: lang,
              content: codeText,
              isMarkdown: lang === "markdown" || lang === "md",
            });
          });
          head.append(openBtn);
        }

        const pre = doc.createElement("pre");
        pre.className = "wb-md-pre";
        const codeEl = doc.createElement("code");
        codeEl.textContent = codeText;
        pre.append(codeEl);
        wrap.append(head, pre);
        root.append(wrap);
        continue;
      }

      // Horizontal rule
      if (/^(?:-{3,}|\*{3,})$/.test(trimmed)) {
        const hr = doc.createElement("hr");
        hr.className = "wb-md-hr";
        root.append(hr);
        i += 1;
        continue;
      }

      // Headings (# .. ####)
      const headingMatch = line.match(/^(#{1,4})\s+(.+)$/);
      if (headingMatch) {
        const level = headingMatch[1].length;
        const h = doc.createElement(`h${Math.min(4, level + 1)}`);
        h.className = "wb-md-heading";
        appendInlineNodes(doc, h, headingMatch[2].trim());
        root.append(h);
        i += 1;
        continue;
      }

      // GFM pipe table
      if (trimmed.includes("|") && i + 1 < lines.length && isTableDivider(lines[i + 1])) {
        const headers = parseTableCells(line);
        i += 2;
        const tableWrap = doc.createElement("div");
        tableWrap.className = "wb-md-table-wrap";
        const table = doc.createElement("table");
        table.className = "wb-md-table";
        const thead = doc.createElement("thead");
        const headRow = doc.createElement("tr");
        for (const col of headers) {
          const th = doc.createElement("th");
          appendInlineNodes(doc, th, col);
          headRow.append(th);
        }
        thead.append(headRow);
        const tbody = doc.createElement("tbody");
        while (i < lines.length && lines[i].trim().includes("|")) {
          const cells = parseTableCells(lines[i]);
          const tr = doc.createElement("tr");
          for (let c = 0; c < headers.length; c += 1) {
            const td = doc.createElement("td");
            appendInlineNodes(doc, td, cells[c] || "");
            tr.append(td);
          }
          tbody.append(tr);
          i += 1;
        }
        table.append(thead, tbody);
        tableWrap.append(table);
        root.append(tableWrap);
        continue;
      }

      // Blockquote
      if (trimmed.startsWith(">")) {
        const quoteLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i += 1;
        }
        const bq = doc.createElement("blockquote");
        bq.className = "wb-md-quote";
        appendInlineNodes(doc, bq, quoteLines.join(" "));
        root.append(bq);
        continue;
      }

      // Unordered list
      if (/^[-*+]\s+/.test(trimmed)) {
        const ul = doc.createElement("ul");
        ul.className = "wb-md-list";
        while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
          const li = doc.createElement("li");
          appendInlineNodes(doc, li, lines[i].trim().replace(/^[-*+]\s+/, ""));
          ul.append(li);
          i += 1;
        }
        root.append(ul);
        continue;
      }

      // Ordered list
      if (/^\d+\.\s+/.test(trimmed)) {
        const ol = doc.createElement("ol");
        ol.className = "wb-md-list";
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          const li = doc.createElement("li");
          appendInlineNodes(doc, li, lines[i].trim().replace(/^\d+\.\s+/, ""));
          ol.append(li);
          i += 1;
        }
        root.append(ol);
        continue;
      }

      // Paragraph
      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== "" &&
        !lines[i].trim().startsWith("```") &&
        !lines[i].trim().startsWith(">") &&
        !/^(#{1,4})\s+/.test(lines[i]) &&
        !/^[-*+]\s+/.test(lines[i].trim()) &&
        !/^\d+\.\s+/.test(lines[i].trim())
      ) {
        paraLines.push(lines[i].trim());
        i += 1;
      }
      const p = doc.createElement("p");
      p.className = "wb-md-para";
      appendInlineNodes(doc, p, paraLines.join(" "));
      root.append(p);
    }

    return root;
  }

  function extractArtifactsFromTurns(turns) {
    if (!Array.isArray(turns)) return [];
    const artifacts = [];
    const seenPaths = new Set();

    for (let tIdx = 0; tIdx < turns.length; tIdx += 1) {
      const turn = turns[tIdx];
      const text = turn && typeof turn.text === "string" ? turn.text : "";
      if (!text) continue;

      const fenceRe = /```([A-Za-z0-9_+-]*)\n([\s\S]*?)```/g;
      let fm = fenceRe.exec(text);
      let localIdx = 0;
      while (fm !== null) {
        const lang = (fm[1] || "text").toLowerCase();
        const content = fm[2].replace(/\n$/, "");
        if (content.trim()) {
          const isMd = lang === "md" || lang === "markdown" || /^#\s+/m.test(content);
          artifacts.push({
            id: `turn_${tIdx}_fence_${localIdx}`,
            kind: isMd ? "markdown" : "code",
            title: isMd ? `Markdown doc #${artifacts.length + 1}` : `${lang} block #${artifacts.length + 1}`,
            language: lang,
            content,
            isMarkdown: isMd,
            turnIndex: tIdx,
          });
          localIdx += 1;
        }
        fm = fenceRe.exec(text);
      }

      FILE_PATH_TOKEN_RE.lastIndex = 0;
      let pm = FILE_PATH_TOKEN_RE.exec(text);
      while (pm !== null) {
        const filePath = pm[1];
        if (!seenPaths.has(filePath)) {
          seenPaths.add(filePath);
          const isMd = filePath.toLowerCase().endsWith(".md");
          artifacts.push({
            id: `path_${filePath}`,
            kind: isMd ? "markdown_path" : "file_path",
            title: filePath,
            path: filePath,
            language: isMd ? "markdown" : filePath.split(".").pop() || "text",
            content: "",
            isMarkdown: isMd,
            turnIndex: tIdx,
          });
        }
        pm = FILE_PATH_TOKEN_RE.exec(text);
      }
    }
    return artifacts.slice(0, 64);
  }

  const exported = Object.freeze({
    MAX_MARKDOWN_CHARS,
    isSafeHref,
    renderMarkdownToFragment,
    extractArtifactsFromTurns,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftSafeMarkdown = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);

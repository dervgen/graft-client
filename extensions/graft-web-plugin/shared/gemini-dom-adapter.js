(function initGraftGeminiDomAdapter(root) {
  "use strict";

  // Tolerant, versioned read-only DOM adapter for gemini.google.com conversation turns.
  // 100% network-free with zero RPC/cookie/network access.
  // Degrades gracefully with { degraded: true, turns: [] } whenever Gemini DOM selectors change.
  const SCHEMA_VERSION = 1;
  const MAX_TURNS = 120;
  const MAX_TURN_CHARS = 32 * 1024;
  const MAX_TOTAL_CHARS = 256 * 1024;

  const PRIMARY_TURN_SELECTORS = [
    "user-query",
    "model-response",
    "[data-message-author-role]",
  ];

  const FALLBACK_TURN_SELECTORS = [
    ".conversation-container message-content",
    "main message-content",
    "[role=\"main\"] article",
  ];

  const SKIP_TAGS = new Set([
    "SCRIPT",
    "STYLE",
    "NOSCRIPT",
    "SVG",
    "BUTTON",
    "MAT-ICON",
  ]);

  function inferRole(el, idx) {
    if (!el) return idx % 2 === 0 ? "user" : "model";
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "USER-QUERY") return "user";
    if (tag === "MODEL-RESPONSE") return "model";
    const roleAttr = el.getAttribute && el.getAttribute("data-message-author-role");
    if (roleAttr === "user" || roleAttr === "human") return "user";
    if (roleAttr === "model" || roleAttr === "assistant") return "model";
    const cls = String(el.className || "").toLowerCase();
    if (cls.includes("user") || cls.includes("query")) return "user";
    if (cls.includes("model") || cls.includes("response")) return "model";
    return idx % 2 === 0 ? "user" : "model";
  }

  function serializeNodeToMarkdown(node, depth = 0) {
    if (!node || depth > 32) return "";
    if (node.nodeType === 3) {
      return String(node.nodeValue || "");
    }
    if (node.nodeType !== 1) return "";
    const tag = String(node.tagName || "").toUpperCase();
    if (SKIP_TAGS.has(tag)) return "";
    if (node.hasAttribute && (node.hasAttribute("hidden") || node.hasAttribute("inert"))) {
      return "";
    }
    if (node.getAttribute && node.getAttribute("aria-hidden") === "true") {
      return "";
    }

    if (tag === "PRE") {
      const codeChild = node.querySelector ? node.querySelector("code") : null;
      let lang = "";
      if (codeChild && codeChild.className) {
        const lm = String(codeChild.className).match(/language-([A-Za-z0-9_+-]+)/);
        if (lm) lang = lm[1];
      }
      const rawCode = String((codeChild || node).textContent || "").replace(/\n+$/, "");
      return `\n\`\`\`${lang}\n${rawCode}\n\`\`\`\n`;
    }

    const parts = [];
    for (const child of node.childNodes || []) {
      parts.push(serializeNodeToMarkdown(child, depth + 1));
    }
    const inner = parts.join("");

    if (tag === "CODE") {
      const clean = inner.trim();
      if (!clean) return "";
      return clean.includes("\n") ? `\n\`\`\`\n${clean}\n\`\`\`\n` : `\`${clean}\``;
    }
    if (tag === "STRONG" || tag === "B") {
      return inner.trim() ? `**${inner.trim()}**` : "";
    }
    if (tag === "H1" || tag === "H2" || tag === "H3" || tag === "H4") {
      const hashes = "#".repeat(Number(tag.slice(1)));
      return `\n${hashes} ${inner.trim()}\n`;
    }
    if (tag === "LI") {
      return `\n- ${inner.trim()}`;
    }
    if (tag === "BR") {
      return "\n";
    }
    if (tag === "P" || tag === "DIV" || tag === "SECTION" || tag === "ARTICLE" || tag === "BLOCKQUOTE") {
      return `\n${inner}\n`;
    }
    return inner;
  }

  function normalizeMarkdownText(raw) {
    return String(raw || "")
      .replace(/\r\n/g, "\n")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim()
      .slice(0, MAX_TURN_CHARS);
  }

  function filterTopLevelNodes(nodes) {
    const set = new Set(nodes);
    return nodes.filter((el) => {
      let cur = el.parentElement;
      while (cur) {
        if (set.has(cur)) return false;
        cur = cur.parentElement;
      }
      return true;
    });
  }

  function extractConversationSnapshot(doc, meta = {}) {
    try {
      if (!doc || typeof doc.querySelectorAll !== "function") {
        return {
          schemaVersion: SCHEMA_VERSION,
          degraded: true,
          reason: "document_unavailable",
          turns: [],
        };
      }

      let matchedNodes = [];
      let tier = "primary";
      const primaryQuery = PRIMARY_TURN_SELECTORS.join(", ");
      matchedNodes = filterTopLevelNodes(Array.from(doc.querySelectorAll(primaryQuery)));

      if (matchedNodes.length === 0) {
        tier = "fallback";
        for (const sel of FALLBACK_TURN_SELECTORS) {
          const found = filterTopLevelNodes(Array.from(doc.querySelectorAll(sel)));
          if (found.length > 0) {
            matchedNodes = found;
            break;
          }
        }
      }

      if (matchedNodes.length === 0) {
        const hasMain = Boolean(doc.querySelector && doc.querySelector("main, [role=\"main\"], chat-window"));
        return {
          schemaVersion: SCHEMA_VERSION,
          degraded: !hasMain,
          reason: hasMain ? "empty_conversation" : "layout_unrecognized",
          selectorTier: "none",
          cid: meta.cid || "",
          title: meta.title || "",
          url: meta.url || "",
          turns: [],
        };
      }

      const turns = [];
      let totalChars = 0;
      const sliced = matchedNodes.slice(-MAX_TURNS);
      for (let i = 0; i < sliced.length; i += 1) {
        const el = sliced[i];
        const text = normalizeMarkdownText(serializeNodeToMarkdown(el, 0));
        if (!text) continue;
        if (totalChars + text.length > MAX_TOTAL_CHARS) break;
        totalChars += text.length;
        turns.push({
          id: `turn_${i}`,
          role: inferRole(el, turns.length),
          text,
        });
      }

      return {
        schemaVersion: SCHEMA_VERSION,
        degraded: false,
        reason: "",
        selectorTier: tier,
        cid: meta.cid || "",
        title: meta.title || "",
        url: meta.url || "",
        turns,
      };
    } catch (err) {
      return {
        schemaVersion: SCHEMA_VERSION,
        degraded: true,
        reason: `adapter_error: ${String((err && err.message) || err).slice(0, 120)}`,
        cid: meta.cid || "",
        title: meta.title || "",
        url: meta.url || "",
        turns: [],
      };
    }
  }

  function locateComposer(doc) {
    if (!doc || typeof doc.querySelector !== "function") return null;
    const input =
      doc.querySelector("rich-textarea [contenteditable=\"true\"]") ||
      doc.querySelector("[role=\"textbox\"][contenteditable=\"true\"]") ||
      doc.querySelector("textarea");
    if (!input) return null;
    const sendButton =
      doc.querySelector("button[aria-label*=\"Send\" i]") ||
      doc.querySelector("button[aria-label*=\"发送\"]") ||
      doc.querySelector("button.send-button");
    return { input, sendButton };
  }

  const exported = Object.freeze({
    SCHEMA_VERSION,
    MAX_TURNS,
    extractConversationSnapshot,
    locateComposer,
    serializeNodeToMarkdown,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftGeminiDomAdapter = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);

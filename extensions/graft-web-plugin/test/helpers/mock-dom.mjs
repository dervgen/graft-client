export const DEFAULT_COMPUTED_STYLE = Object.freeze({
  display: "block",
  visibility: "visible",
  opacity: "1",
  pointerEvents: "auto",
  fontSize: "14px",
});

export function makeElement(tagName, opts = {}) {
  const attrs = new Map(Object.entries(opts.attrs || {}));
  const style = opts.style || DEFAULT_COMPUTED_STYLE;
  const el = {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    childNodes: [],
    parentElement: null,
    isConnected: opts.isConnected !== false,
    disabled: opts.disabled === true,
    isContentEditable: opts.isContentEditable === true,
    shadowRoot: null,
    _rootNode: null,
    value: opts.value || "",
    _style: style,
    _rect: opts.rect || { width: 120, height: 32 },
    _clicked: 0,
    _onClick: opts.onClick || null,
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null;
    },
    hasAttribute(name) {
      return attrs.has(name);
    },
    setAttribute(name, val) {
      attrs.set(name, String(val));
    },
    removeAttribute(name) {
      attrs.delete(name);
    },
    matches(selector) {
      return selector.split(",").some((part) => {
        const s = part.trim();
        if (s === "*") return true;
        if (s === '[role="dialog"]') return attrs.get("role") === "dialog";
        if (s === '[role="alertdialog"]') return attrs.get("role") === "alertdialog";
        if (s === '[role="button"]') return attrs.get("role") === "button";
        if (s === '[role="main"]') return attrs.get("role") === "main";
        if (s === "mat-dialog-container") return el.tagName === "MAT-DIALOG-CONTAINER";
        if (s === "mat-bottom-sheet-container") return el.tagName === "MAT-BOTTOM-SHEET-CONTAINER";
        if (s === "dialog[open]") return el.tagName === "DIALOG" && attrs.has("open");
        if (s === "button") return el.tagName === "BUTTON";
        if (s === 'input[type="button"]') return el.tagName === "INPUT" && attrs.get("type") === "button";
        if (s === 'input[type="submit"]') return el.tagName === "INPUT" && attrs.get("type") === "submit";
        if (s === 'input[type="text"]') return el.tagName === "INPUT" && attrs.get("type") === "text";
        if (s === '[contenteditable="true"]') return attrs.get("contenteditable") === "true";
        if (s === '[contenteditable=""]') return attrs.get("contenteditable") === "";
        if (s === '[contenteditable="plaintext-only"]') return attrs.get("contenteditable") === "plaintext-only";
        if (s === "[hidden]") return attrs.has("hidden");
        if (s === "[inert]") return attrs.has("inert");
        if (s === '[aria-hidden="true"]') return attrs.get("aria-hidden") === "true";
        return el.tagName === s.toUpperCase();
      });
    },
    closest(selector) {
      let cur = el;
      while (cur) {
        if (cur.matches && cur.matches(selector)) return cur;
        cur = cur.parentElement;
      }
      return null;
    },
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const child of node.childNodes || []) {
          if (child.nodeType === 1) {
            if (child.matches(selector)) out.push(child);
            walk(child);
          }
        }
      };
      walk(el);
      return out;
    },
    querySelector(selector) {
      return el.querySelectorAll(selector)[0] || null;
    },
    getRootNode() {
      let cur = el;
      while (cur.parentElement) cur = cur.parentElement;
      return cur._rootNode || cur;
    },
    getBoundingClientRect() {
      return el._rect;
    },
    append(...children) {
      for (const c of children) {
        if (typeof c === "string") {
          el.childNodes.push({ nodeType: 3, nodeValue: c, parentElement: el });
        } else {
          c.parentElement = el;
          el.childNodes.push(c);
        }
      }
      return el;
    },
    replaceChildren(...children) {
      el.childNodes = [];
      el.append(...children);
    },
    click() {
      el._clicked += 1;
      if (el._onClick) el._onClick();
    },
    get textContent() {
      return el.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
    },
    get innerText() {
      return el.textContent;
    },
  };
  return el;
}

export function attachShadow(host, children) {
  const sr = {
    nodeType: 11,
    host,
    childNodes: [],
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const child of node.childNodes || []) {
          if (child.nodeType === 1) {
            if (child.matches(selector)) out.push(child);
            walk(child);
          }
        }
      };
      walk(sr);
      return out;
    },
  };
  for (const c of children) {
    c.parentElement = null;
    c._rootNode = sr;
    sr.childNodes.push(c);
  }
  host.shadowRoot = sr;
  return sr;
}

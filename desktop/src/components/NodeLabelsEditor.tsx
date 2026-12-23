import { useMemo, useState } from "react";
import type React from "react";
import type { AgentStatus } from "../types";

export const MAX_NODE_LABELS = 32;
export const NODE_LABEL_ROLE_PREFIX = "node-role.graft.somlab.top/";

const SYSTEM_PROBE_KEYS = new Set<string>([
  "graft.somlab.top/os",
  "graft.somlab.top/arch",
  "graft.somlab.top/sandbox",
  "graft.somlab.top/cpu-cores",
  "graft.somlab.top/memory-gb",
  "graft.somlab.top/gpu",
  "graft.somlab.top/gpu-vendor",
  "graft.somlab.top/gpu-model",
]);

export interface RolePreset {
  slug: string;
  key: string;
  title: string;
  desc: string;
}

export const STANDARD_ROLE_PRESETS: RolePreset[] = [
  {
    slug: "light-dev",
    key: `${NODE_LABEL_ROLE_PREFIX}light-dev`,
    title: "light-dev",
    desc: "Recommended for low-spec machines: read/write/review/PR/merge OK, avoid heavy builds or compute. Set max_mode to write to hard-block exec.",
  },
  {
    slug: "dev",
    key: `${NODE_LABEL_ROLE_PREFIX}dev`,
    title: "dev",
    desc: "General development workstation for editing, reviews, and moderate builds/tests.",
  },
  {
    slug: "compute",
    key: `${NODE_LABEL_ROLE_PREFIX}compute`,
    title: "compute",
    desc: "High-CPU machine suited for full builds, heavy test suites, and benchmarks.",
  },
  {
    slug: "gpu",
    key: `${NODE_LABEL_ROLE_PREFIX}gpu`,
    title: "gpu",
    desc: "GPU-accelerated host for rendering, CUDA, ML, or visual verification tasks.",
  },
  {
    slug: "build",
    key: `${NODE_LABEL_ROLE_PREFIX}build`,
    title: "build",
    desc: "Dedicated compilation and release packaging host.",
  },
  {
    slug: "review",
    key: `${NODE_LABEL_ROLE_PREFIX}review`,
    title: "review",
    desc: "Dedicated code review and static inspection host.",
  },
  {
    slug: "pr",
    key: `${NODE_LABEL_ROLE_PREFIX}pr`,
    title: "pr",
    desc: "Git/PR delivery host with credentials for rebasing, PR creation, and merging.",
  },
];

const STANDARD_ROLE_KEY_SET = new Set(STANDARD_ROLE_PRESETS.map((r) => r.key));
const TOKEN_RE = /^[a-z0-9](?:[-a-z0-9_.]{0,61}[a-z0-9])?$/;
const DNS_SEGMENT_RE = /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/;

export function isSystemNodeLabelKey(key: string): boolean {
  return SYSTEM_PROBE_KEYS.has(key);
}

export function validateNodeLabelKey(raw: string): string | null {
  const key = raw.trim();
  if (!key) return "Label key is required.";
  if (key.toLowerCase().startsWith("tag:")) {
    return "Security tag:* keys are control-plane only and forbidden in node labels.";
  }
  if (isSystemNodeLabelKey(key)) {
    return `Read-only system probe key "${key}" is auto-reported and cannot be overridden.`;
  }
  const parts = key.split("/");
  if (parts.length > 2) {
    return "Label key may contain at most one '/'.";
  }
  if (parts.length === 2) {
    const [prefix, name] = parts;
    if (!prefix || prefix.length > 253) {
      return "DNS subdomain prefix must be 1–253 characters.";
    }
    const segs = prefix.split(".");
    for (const seg of segs) {
      if (!DNS_SEGMENT_RE.test(seg)) {
        return `Invalid DNS prefix segment "${seg}" (use lowercase a-z, 0-9, and '-').`;
      }
    }
    if (!TOKEN_RE.test(name)) {
      return "Label name must be 1–63 lowercase alphanumeric chars (internal '-', '_', '.' allowed).";
    }
    return null;
  }
  if (!TOKEN_RE.test(parts[0])) {
    return "Label key must be 1–63 lowercase alphanumeric chars (internal '-', '_', '.' allowed).";
  }
  return null;
}

export function validateNodeLabelValue(raw: string): string | null {
  const val = raw.trim();
  if (!val) return null;
  if (val.length > 63 || !TOKEN_RE.test(val)) {
    return "Label value must be empty or 1–63 lowercase alphanumeric chars (internal '-', '_', '.' allowed).";
  }
  return null;
}

export interface NodeLabelsEditorProps {
  nodeLabels: Record<string, string>;
  status: AgentStatus;
  saving: boolean;
  onChange: (next: Record<string, string>) => void;
  onSave: () => void;
}

export function NodeLabelsEditor({
  nodeLabels,
  status,
  saving,
  onChange,
  onSave,
}: NodeLabelsEditorProps): React.JSX.Element {
  const [newKey, setNewKey] = useState("");
  const [newVal, setNewVal] = useState("");
  const [inputErr, setInputErr] = useState<string | null>(null);

  const labelCount = Object.keys(nodeLabels).length;

  const customEntries = useMemo(() => {
    return Object.entries(nodeLabels)
      .filter(([k]) => !STANDARD_ROLE_KEY_SET.has(k))
      .sort(([a], [b]) => a.localeCompare(b));
  }, [nodeLabels]);

  const systemLabels = useMemo(() => {
    const eff = status.effective_labels ?? {};
    const entries = Object.entries(eff)
      .filter(([k]) => isSystemNodeLabelKey(k))
      .sort(([a], [b]) => a.localeCompare(b));
    if (entries.length > 0) return entries;
    const fallback: Array<[string, string]> = [];
    if (status.os) fallback.push(["graft.somlab.top/os", status.os.toLowerCase()]);
    if (status.arch) fallback.push(["graft.somlab.top/arch", status.arch.toLowerCase()]);
    if (status.sandbox_tier) fallback.push(["graft.somlab.top/sandbox", status.sandbox_tier.toLowerCase()]);
    return fallback;
  }, [status.effective_labels, status.os, status.arch, status.sandbox_tier]);

  const toggleRole = (roleKey: string) => {
    setInputErr(null);
    const next = { ...nodeLabels };
    if (Object.prototype.hasOwnProperty.call(next, roleKey)) {
      delete next[roleKey];
      onChange(next);
      return;
    }
    if (Object.keys(next).length >= MAX_NODE_LABELS) {
      setInputErr(`Maximum ${MAX_NODE_LABELS} labels reached. Remove an existing label first.`);
      return;
    }
    next[roleKey] = "true";
    onChange(next);
  };

  const handleAddCustom = () => {
    const k = newKey.trim();
    const v = newVal.trim();
    const kErr = validateNodeLabelKey(k);
    if (kErr) {
      setInputErr(kErr);
      return;
    }
    const vErr = validateNodeLabelValue(v);
    if (vErr) {
      setInputErr(vErr);
      return;
    }
    const exists = Object.prototype.hasOwnProperty.call(nodeLabels, k);
    if (!exists && labelCount >= MAX_NODE_LABELS) {
      setInputErr(`Maximum ${MAX_NODE_LABELS} labels reached.`);
      return;
    }
    setInputErr(null);
    onChange({ ...nodeLabels, [k]: v });
    setNewKey("");
    setNewVal("");
  };

  const handleRemoveCustom = (key: string) => {
    setInputErr(null);
    const next = { ...nodeLabels };
    delete next[key];
    onChange(next);
  };

  const hw = status.hardware_summary;
  const gpuText = hw?.gpu
    ? `${[hw.gpu_vendor, hw.gpu_model].filter(Boolean).join(" ") || "Detected"}${hw.vram_mb ? ` (${hw.vram_mb} MB VRAM)` : ""}`
    : "None detected";

  return (
    <form
      className="card"
      aria-labelledby="node-labels-heading"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        onSave();
      }}
    >
      <div className="card-header">
        <div className="card-header-copy">
          <h2 id="node-labels-heading">Roles, Node Labels &amp; Hardware Profile</h2>
          <p className="muted">
            Kubernetes-style scheduling hints for multi-agent selection. Labels never grant permissions or override{" "}
            <code className="inline-code">max_mode</code> or control-plane <code className="inline-code">tag:*</code> ACLs.
          </p>
        </div>
      </div>

      <div className="card-body">
        <fieldset className="fieldset">
          <legend className="fieldset-legend">Standard Role Presets</legend>
          <div className="radio-grid">
            {STANDARD_ROLE_PRESETS.map((role) => {
              const checked = Object.prototype.hasOwnProperty.call(nodeLabels, role.key);
              return (
                <label className="radio-card" key={role.slug} htmlFor={`role-${role.slug}`}>
                  <input
                    id={`role-${role.slug}`}
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleRole(role.key)}
                  />
                  <span className="radio-card-copy">
                    <span className="radio-card-title">{role.title}</span>
                    <span className="radio-card-desc">{role.desc}</span>
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <fieldset className="fieldset">
          <legend className="fieldset-legend">Custom Labels (k=v)</legend>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="custom-label-key" className="field-label">
                Label Key
              </label>
              <input
                id="custom-label-key"
                type="text"
                value={newKey}
                placeholder="e.g. team or topology.graft.somlab.top/region"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-invalid={inputErr ? "true" : undefined}
                onChange={(e) => {
                  setInputErr(null);
                  setNewKey(e.target.value);
                }}
              />
            </div>
            <div className="field">
              <label htmlFor="custom-label-value" className="field-label">
                Label Value
              </label>
              <div className="row">
                <input
                  id="custom-label-value"
                  type="text"
                  value={newVal}
                  placeholder="e.g. rendering or us-west"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  onChange={(e) => {
                    setInputErr(null);
                    setNewVal(e.target.value);
                  }}
                />
                <button type="button" className="btn btn-sm" onClick={handleAddCustom}>
                  Add Label
                </button>
              </div>
            </div>
          </div>
          {inputErr ? (
            <p className="field-error" role="alert">
              {inputErr}
            </p>
          ) : (
            <p className="field-hint">
              Lowercase K8s syntax only. <code className="inline-code">tag:*</code> and read-only{" "}
              <code className="inline-code">graft.somlab.top/*</code> keys are rejected.
            </p>
          )}

          {customEntries.length > 0 ? (
            <div className="path-list">
              {customEntries.map(([k, v]) => (
                <div className="path-row" key={k}>
                  <div className="path-meta">
                    <code className="path-code">{v ? `${k}=${v}` : k}</code>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger-ghost"
                    aria-label={`Remove label ${k}`}
                    onClick={() => handleRemoveCustom(k)}
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <p className="muted">No custom labels configured.</p>
          )}
        </fieldset>

        <fieldset className="fieldset">
          <legend className="fieldset-legend">Auto-Detected Hardware &amp; System Labels (Read-Only)</legend>
          <div className="kv-grid">
            <div className="kv-item">
              <span className="kv-label">CPU Cores</span>
              <span className="kv-value mono">{hw?.cpu_cores ? `${hw.cpu_cores} logical` : "Unknown"}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">System Memory</span>
              <span className="kv-value mono">{hw?.memory_gb ? `${hw.memory_gb} GB` : "Unknown"}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">GPU</span>
              <span className="kv-value mono">{gpuText}</span>
            </div>
          </div>
          {systemLabels.length > 0 ? (
            <div className="chip-list" aria-label="Read-only system labels">
              {systemLabels.map(([k, v]) => (
                <span className="chip mono" key={k}>
                  {k}={v}
                </span>
              ))}
            </div>
          ) : null}
        </fieldset>
      </div>

      <div className="card-footer">
        <span className="muted">
          {labelCount}/{MAX_NODE_LABELS} user labels configured
        </span>
        <button type="submit" className="btn btn-primary" disabled={saving}>
          {saving ? "Saving..." : "Save Labels"}
        </button>
      </div>
    </form>
  );
}

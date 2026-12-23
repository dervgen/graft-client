package agent

import (
	"errors"
	"fmt"
	"maps"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/dervgen/graft-client/protocol"
)

// RFC-0023 Plan-A compat helpers matching github.com/dervgen/graft-common/nodelabels
// (to be switched to direct graft-common/nodelabels imports once v0.8.0 is tagged).
const (
	NodeLabelMaxLabels    = 32
	NodeLabelMaxPrefixLen = 253
	NodeLabelMaxNameLen   = 63
	NodeLabelMaxValueLen  = 63

	NodeLabelKeyOS        = "graft.somlab.top/os"
	NodeLabelKeyArch      = "graft.somlab.top/arch"
	NodeLabelKeySandbox   = "graft.somlab.top/sandbox"
	NodeLabelKeyCPUCores  = "graft.somlab.top/cpu-cores"
	NodeLabelKeyMemoryGB  = "graft.somlab.top/memory-gb"
	NodeLabelKeyGPU       = "graft.somlab.top/gpu"
	NodeLabelKeyGPUVendor = "graft.somlab.top/gpu-vendor"
	NodeLabelKeyGPUModel  = "graft.somlab.top/gpu-model"

	NodeLabelRolePrefix     = "node-role.graft.somlab.top/"
	NodeLabelKeyTopologyEnv = "topology.graft.somlab.top/env"
	NodeLabelLegacyPrefix   = "legacy.graft.somlab.top/"
)

var nodeLabelSystemKeys = map[string]bool{
	NodeLabelKeyOS:        true,
	NodeLabelKeyArch:      true,
	NodeLabelKeySandbox:   true,
	NodeLabelKeyCPUCores:  true,
	NodeLabelKeyMemoryGB:  true,
	NodeLabelKeyGPU:       true,
	NodeLabelKeyGPUVendor: true,
	NodeLabelKeyGPUModel:  true,
}

var nodeLabelStandardRoles = map[string]bool{
	"light-dev": true,
	"dev":       true,
	"compute":   true,
	"gpu":       true,
	"build":     true,
	"review":    true,
	"pr":        true,
}

var nodeLabelStandardTopologyEnvs = map[string]bool{
	"home":   true,
	"office": true,
	"cloud":  true,
	"colab":  true,
	"hosted": true,
}

// StandardNodeRoles returns the sorted list of well-known node role names.
func StandardNodeRoles() []string {
	return []string{"build", "compute", "dev", "gpu", "light-dev", "pr", "review"}
}

// IsStandardNodeRole reports whether role is one of the well-known role slugs.
func IsStandardNodeRole(role string) bool {
	return nodeLabelStandardRoles[strings.ToLower(strings.TrimSpace(role))]
}

// IsSystemNodeLabelKey reports whether key is a read-only system/hardware probe label.
func IsSystemNodeLabelKey(key string) bool {
	return nodeLabelSystemKeys[key]
}

// ValidateNodeLabelKey validates a Kubernetes-style label key and rejects "tag:*" prefixes.
func ValidateNodeLabelKey(key string) error {
	if key == "" {
		return errors.New("node_labels: key must not be empty")
	}
	if strings.HasPrefix(strings.ToLower(key), "tag:") {
		return fmt.Errorf("node_labels: security tag prefix is forbidden in labels: %q", key)
	}
	parts := strings.Split(key, "/")
	if len(parts) > 2 {
		return fmt.Errorf("node_labels: key must contain at most one '/': %q", key)
	}
	name := parts[0]
	if len(parts) == 2 {
		if err := validateNodeLabelDNSSubdomain(parts[0]); err != nil {
			return fmt.Errorf("node_labels: invalid key prefix %q: %w", parts[0], err)
		}
		name = parts[1]
	}
	if err := validateNodeLabelToken(name, NodeLabelMaxNameLen, false); err != nil {
		return fmt.Errorf("node_labels: invalid key name %q: %w", name, err)
	}
	return nil
}

// ValidateNodeLabelValue validates a Kubernetes-style label value.
func ValidateNodeLabelValue(val string) error {
	if err := validateNodeLabelToken(val, NodeLabelMaxValueLen, true); err != nil {
		return fmt.Errorf("node_labels: invalid value %q: %w", val, err)
	}
	return nil
}

// SanitizeUserNodeLabels validates user-configured node_labels and rejects system keys and "tag:*".
func SanitizeUserNodeLabels(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > NodeLabelMaxLabels {
		return nil, fmt.Errorf("node_labels: too many labels (%d > max %d)", len(in), NodeLabelMaxLabels)
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]string, len(in))
	for _, k := range keys {
		if err := ValidateNodeLabelKey(k); err != nil {
			return nil, err
		}
		if IsSystemNodeLabelKey(k) {
			return nil, fmt.Errorf("node_labels: cannot set read-only system probe key %q", k)
		}
		v := in[k]
		if err := ValidateNodeLabelValue(v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// BuildSystemHardwareLabels synthesizes read-only graft.somlab.top/* system/hardware probe labels.
func BuildSystemHardwareLabels(osName, arch, sandbox string, hw *protocol.HardwareSummary) map[string]string {
	out := make(map[string]string, 8)
	if v := normalizeNodeLabelSlug(osName); v != "" {
		out[NodeLabelKeyOS] = v
	}
	if v := normalizeNodeLabelSlug(arch); v != "" {
		out[NodeLabelKeyArch] = v
	}
	if v := normalizeNodeLabelSlug(sandbox); v != "" {
		out[NodeLabelKeySandbox] = v
	}
	if hw != nil {
		if hw.CPUCores > 0 {
			out[NodeLabelKeyCPUCores] = strconv.Itoa(hw.CPUCores)
		}
		if hw.MemoryGB > 0 {
			out[NodeLabelKeyMemoryGB] = strconv.Itoa(hw.MemoryGB)
		}
		if hw.GPU {
			out[NodeLabelKeyGPU] = "true"
			if v := normalizeNodeLabelSlug(hw.GPUVendor); v != "" {
				out[NodeLabelKeyGPUVendor] = v
			}
			if v := normalizeNodeLabelSlug(hw.GPUModel); v != "" {
				out[NodeLabelKeyGPUModel] = v
			}
		} else {
			out[NodeLabelKeyGPU] = "false"
		}
	}
	return out
}

// MergeEffectiveNodeLabels merges legacy flat labels, user node_labels, and system probe labels
// with strict precedence: sys > user > legacy (never emitting "tag:*").
func MergeEffectiveNodeLabels(legacy []string, user map[string]string, sys map[string]string) map[string]string {
	out := make(map[string]string, len(legacy)+len(user)+len(sys))
	for _, raw := range legacy {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		lower := strings.ToLower(item)
		if strings.HasPrefix(lower, "tag:") {
			continue
		}
		if nodeLabelStandardRoles[lower] {
			out[NodeLabelRolePrefix+lower] = "true"
			continue
		}
		if nodeLabelStandardTopologyEnvs[lower] {
			out[NodeLabelKeyTopologyEnv] = lower
			continue
		}
		if k, v, ok := strings.Cut(lower, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if ValidateNodeLabelKey(k) == nil && ValidateNodeLabelValue(v) == nil && !IsSystemNodeLabelKey(k) {
				out[k] = v
			}
			continue
		}
		if ValidateNodeLabelValue(lower) == nil && lower != "" {
			out[NodeLabelLegacyPrefix+lower] = "true"
		}
	}
	for k, v := range user {
		if ValidateNodeLabelKey(k) != nil || ValidateNodeLabelValue(v) != nil || IsSystemNodeLabelKey(k) {
			continue
		}
		out[k] = v
	}
	for k, v := range sys {
		if ValidateNodeLabelKey(k) != nil || ValidateNodeLabelValue(v) != nil {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// EffectiveNodeLabels computes the combined effective labels for doctor/status output.
func EffectiveNodeLabels(cfg Config, tier protocol.SandboxTier, hw *protocol.HardwareSummary) map[string]string {
	sys := BuildSystemHardwareLabels(runtime.GOOS, runtime.GOARCH, string(tier), hw)
	return MergeEffectiveNodeLabels(cfg.Labels, cfg.NodeLabels, sys)
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}

func normalizeNodeLabelSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isLowerAlnumByte(c) {
			b.WriteByte(c)
			prevDash = false
		} else if c == '_' || c == '.' || c == '-' {
			if b.Len() > 0 && !prevDash {
				b.WriteByte(c)
				prevDash = c == '-'
			}
		} else if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.TrimRight(b.String(), "-_.")
	if len(res) > NodeLabelMaxValueLen {
		res = strings.TrimRight(res[:NodeLabelMaxValueLen], "-_.")
	}
	if res == "" || ValidateNodeLabelValue(res) != nil {
		return ""
	}
	return res
}

func validateNodeLabelDNSSubdomain(prefix string) error {
	if prefix == "" || len(prefix) > NodeLabelMaxPrefixLen {
		return fmt.Errorf("length must be 1..%d", NodeLabelMaxPrefixLen)
	}
	for _, seg := range strings.Split(prefix, ".") {
		if seg == "" || len(seg) > NodeLabelMaxNameLen {
			return fmt.Errorf("DNS label %q length must be 1..%d", seg, NodeLabelMaxNameLen)
		}
		if !isLowerAlnumByte(seg[0]) || !isLowerAlnumByte(seg[len(seg)-1]) {
			return fmt.Errorf("DNS label %q must start and end with [a-z0-9]", seg)
		}
		for i := 1; i < len(seg)-1; i++ {
			c := seg[i]
			if !isLowerAlnumByte(c) && c != '-' {
				return fmt.Errorf("DNS label %q contains invalid char %q", seg, c)
			}
		}
	}
	return nil
}

func validateNodeLabelToken(s string, maxLen int, allowEmpty bool) error {
	if s == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("must not be empty")
	}
	if len(s) > maxLen {
		return fmt.Errorf("length %d exceeds max %d", len(s), maxLen)
	}
	if !isLowerAlnumByte(s[0]) || !isLowerAlnumByte(s[len(s)-1]) {
		return errors.New("must start and end with [a-z0-9]")
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if !isLowerAlnumByte(c) && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("contains invalid char %q", c)
		}
	}
	return nil
}

func isLowerAlnumByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

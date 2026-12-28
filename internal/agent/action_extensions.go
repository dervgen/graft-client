package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	extensionsDirName       = "extensions"
	maxExtensionManifestSz  = 64 * 1024
	maxLoadedHostExtensions = 64
)

var (
	validExtIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,47}$`)
	validExtFlagRe = regexp.MustCompile(`^--[a-z][a-z0-9-]{0,31}$`)
	validExtCatSet = map[string]bool{
		"deploy":  true,
		"release": true,
		"test":    true,
		"build":   true,
		"ops":     true,
		"cloud":   true,
		"diag":    true,
	}
)

// ExtensionEntrypoint declares the host command and immutable fixed args for a local extension.
type ExtensionEntrypoint struct {
	Command   string   `json:"command"`
	FixedArgs []string `json:"fixed_args,omitempty"`
}

// HostExtension represents a validated local extension manifest loaded from `<DataDir>/extensions/*.{json,yaml}`.
type HostExtension struct {
	SecretEnv      map[string]string       `json:"secret_env,omitempty"`
	Entrypoint     ExtensionEntrypoint     `json:"entrypoint"`
	ID             string                  `json:"id"`
	DisplayName    string                  `json:"display_name,omitempty"`
	Category       string                  `json:"category"`
	Description    string                  `json:"description,omitempty"`
	RiskTier       string                  `json:"risk_tier"`
	Network        string                  `json:"network,omitempty"`
	ConfirmFlag    string                  `json:"confirm_flag,omitempty"`
	SourcePath     string                  `json:"-"`
	Params         []tools.ActionParamSpec `json:"params,omitempty"`
	AllowedEnvKeys []string                `json:"allowed_env_keys,omitempty"`
	SchemaVersion  int                     `json:"schema_version"`
	TimeoutSeconds int                     `json:"timeout_seconds,omitempty"`
	DefaultDryRun  bool                    `json:"default_dry_run,omitempty"`
	Destructive    bool                    `json:"destructive,omitempty"`
}

// ExtensionLoadError records one rejected extension file during startup or validation.
type ExtensionLoadError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// ToActionExtensionSpec converts HostExtension to the tools.ActionExtensionSpec DTO.
func (e HostExtension) ToActionExtensionSpec() tools.ActionExtensionSpec {
	return tools.ActionExtensionSpec{
		ID:             e.ID,
		DisplayName:    e.DisplayName,
		Category:       e.Category,
		Description:    e.Description,
		RiskTier:       e.RiskTier,
		DefaultDryRun:  e.DefaultDryRun,
		Destructive:    e.Destructive,
		Network:        e.Network,
		TimeoutSeconds: e.TimeoutSeconds,
		Command:        e.Entrypoint.Command,
		FixedArgs:      append([]string(nil), e.Entrypoint.FixedArgs...),
		ConfirmFlag:    e.ConfirmFlag,
		Params:         append([]tools.ActionParamSpec(nil), e.Params...),
		SecretEnv:      cloneStringMap(e.SecretEnv),
		AllowedEnvKeys: append([]string(nil), e.AllowedEnvKeys...),
	}
}

// ToActionDescriptor returns a sanitized protocol.ActionDescriptor suitable for heartbeat reporting.
func (e HostExtension) ToActionDescriptor(qualifiedID string) protocol.ActionDescriptor {
	return tools.BuildExtensionDescriptor(e.ToActionExtensionSpec(), qualifiedID)
}

// ExtensionsDir returns `<dataDir>/extensions`.
func ExtensionsDir(dataDir string) string {
	return filepath.Join(strings.TrimSpace(dataDir), extensionsDirName)
}

// LoadHostExtensions scans `<dataDir>/extensions/*.{json,yaml,yml}`, enforcing 0700 dir / 0600 file permissions
// (on Unix), rejecting symlinks, plaintext secrets, bare shells, Windows shims, and tier downgrades.
func LoadHostExtensions(dataDir string) ([]HostExtension, []ExtensionLoadError) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, nil
	}
	dir := ExtensionsDir(dataDir)
	dirInfo, statErr := os.Lstat(dir)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, []ExtensionLoadError{{Path: dir, Error: statErr.Error()}}
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, []ExtensionLoadError{{Path: dir, Error: "extensions directory must be a regular non-symlink directory"}}
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm()&0o077 != 0 {
		return nil, []ExtensionLoadError{{Path: dir, Error: fmt.Sprintf("extensions directory permissions %04o too permissive (require 0700)", dirInfo.Mode().Perm())}}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, []ExtensionLoadError{{Path: dir, Error: err.Error()}}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var (
		exts []HostExtension
		errs []ExtensionLoadError
		seen = make(map[string]bool)
	)
	for _, ent := range entries {
		if len(exts) >= maxLoadedHostExtensions {
			break
		}
		if ent.IsDir() {
			continue
		}
		extLower := strings.ToLower(filepath.Ext(ent.Name()))
		if extLower != ".json" && extLower != ".yaml" && extLower != ".yml" {
			continue
		}
		fullPath := filepath.Join(dir, ent.Name())
		ext, loadErr := loadSingleHostExtension(fullPath, extLower != ".json")
		if loadErr != nil {
			errs = append(errs, ExtensionLoadError{Path: fullPath, Error: loadErr.Error()})
			continue
		}
		if seen[ext.ID] {
			errs = append(errs, ExtensionLoadError{Path: fullPath, Error: fmt.Sprintf("duplicate extension id %q", ext.ID)})
			continue
		}
		seen[ext.ID] = true
		exts = append(exts, ext)
	}
	return exts, errs
}

func loadSingleHostExtension(fullPath string, isYAML bool) (HostExtension, error) {
	info, err := os.Lstat(fullPath)
	if err != nil {
		return HostExtension{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return HostExtension{}, errors.New("extension manifest must be a regular non-symlink file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return HostExtension{}, fmt.Errorf("extension manifest permissions %04o too permissive (require 0600)", info.Mode().Perm())
	}
	raw, err := atomicfile.ReadFileNoFollow(fullPath, maxExtensionManifestSz)
	if err != nil {
		return HostExtension{}, err
	}
	var rawMap map[string]any
	if isYAML {
		parsed, yErr := parseExtensionYAML(string(raw))
		if yErr != nil {
			return HostExtension{}, fmt.Errorf("parse YAML extension manifest: %w", yErr)
		}
		m, ok := parsed.(map[string]any)
		if !ok {
			return HostExtension{}, errors.New("YAML extension manifest root must be a mapping")
		}
		rawMap = m
	} else {
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			return HostExtension{}, fmt.Errorf("parse JSON extension manifest: %w", err)
		}
	}
	if err := validateExtensionRawNoSecrets(rawMap); err != nil {
		return HostExtension{}, fmt.Errorf("plaintext secret rejected in extension manifest: %w", err)
	}

	normalizedJSON, err := json.Marshal(rawMap)
	if err != nil {
		return HostExtension{}, fmt.Errorf("normalize extension manifest: %w", err)
	}
	var ext HostExtension
	if err := json.Unmarshal(normalizedJSON, &ext); err != nil {
		return HostExtension{}, fmt.Errorf("decode extension manifest: %w", err)
	}
	if err := ValidateHostExtension(&ext); err != nil {
		return HostExtension{}, err
	}
	ext.SourcePath = fullPath
	return ext, nil
}

// validateExtensionRawNoSecrets runs configspec.ValidateNoSecrets while allowing the
// documented opt-in GRAFT_SECRET_<NAME> host env var namespace inside secret_env
// (still rejecting plaintext credential material and all other protected env keys).
func validateExtensionRawNoSecrets(rawMap map[string]any) error {
	if rawMap == nil {
		return nil
	}
	checkMap := make(map[string]any, len(rawMap))
	for k, v := range rawMap {
		if strings.EqualFold(strings.TrimSpace(k), "secret_env") {
			seMap, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: secret_env must be an object mapping target key to host env var name", configspec.ErrSecretPolicyBlocked)
			}
			cleanSE := make(map[string]any, len(seMap))
			for ck, hv := range seMap {
				hostVar, ok := hv.(string)
				if !ok {
					return fmt.Errorf("%w: secret_env.%s must be a host env var name string", configspec.ErrSecretPolicyBlocked, ck)
				}
				trimmedHost := strings.TrimSpace(hostVar)
				if configspec.ContainsSecretMaterial(trimmedHost) || !validEnvKeyRe.MatchString(trimmedHost) || isProtectedPluginHostSecretEnvKey(trimmedHost) {
					return fmt.Errorf("%w: secret_env.%s references disallowed or secret-like value", configspec.ErrSecretPolicyBlocked, ck)
				}
				if strings.HasPrefix(strings.ToUpper(trimmedHost), "GRAFT_SECRET_") {
					// Substitute a safe placeholder host var name for configspec structural checks.
					cleanSE[ck] = "HOST_" + trimmedHost[len("GRAFT_SECRET_"):]
				} else {
					cleanSE[ck] = trimmedHost
				}
			}
			checkMap[k] = cleanSE
			continue
		}
		checkMap[k] = v
	}
	return configspec.ValidateNoSecrets(checkMap)
}

// ValidateHostExtension validates all RFC-0030 §4.1 security invariants for one HostExtension.
func ValidateHostExtension(ext *HostExtension) error {
	if ext == nil {
		return errors.New("extension is nil")
	}
	if ext.SchemaVersion != 0 && ext.SchemaVersion != 1 {
		return fmt.Errorf("unsupported extension schema_version %d (expected 1)", ext.SchemaVersion)
	}
	ext.SchemaVersion = 1
	ext.ID = strings.ToLower(strings.TrimSpace(ext.ID))
	if !validExtIDRe.MatchString(ext.ID) {
		return fmt.Errorf("invalid extension id %q", ext.ID)
	}
	ext.Category = strings.ToLower(strings.TrimSpace(ext.Category))
	if !validExtCatSet[ext.Category] {
		return fmt.Errorf("invalid extension category %q", ext.Category)
	}
	baseTier := strings.ToUpper(strings.TrimSpace(ext.RiskTier))
	if baseTier != "A" && baseTier != "B" && baseTier != "C" {
		return fmt.Errorf("invalid risk_tier %q (expected A, B, or C)", ext.RiskTier)
	}
	ext.RiskTier = baseTier
	if ext.Destructive && baseTier != "C" {
		return fmt.Errorf("destructive extension %q must declare risk_tier C", ext.ID)
	}

	netMode := strings.ToLower(strings.TrimSpace(ext.Network))
	if netMode == "" {
		netMode = "offline"
	}
	if netMode != "offline" && netMode != "host" {
		return fmt.Errorf("invalid network mode %q (expected offline or host)", ext.Network)
	}
	ext.Network = netMode

	if ext.TimeoutSeconds < 0 || ext.TimeoutSeconds > 1800 {
		return fmt.Errorf("timeout_seconds %d out of bounds (0..1800)", ext.TimeoutSeconds)
	}
	if err := tools.ValidateActionCommandEntrypoint(ext.Entrypoint.Command); err != nil {
		return fmt.Errorf("entrypoint.command rejected: %w", err)
	}
	for i, arg := range ext.Entrypoint.FixedArgs {
		if strings.ContainsRune(arg, '\x00') || strings.ContainsAny(arg, "\r\n") {
			return fmt.Errorf("entrypoint.fixed_args[%d] contains forbidden control characters", i)
		}
	}
	ext.ConfirmFlag = strings.TrimSpace(ext.ConfirmFlag)
	if ext.ConfirmFlag != "" && !validExtFlagRe.MatchString(ext.ConfirmFlag) {
		return fmt.Errorf("invalid confirm_flag %q", ext.ConfirmFlag)
	}

	if len(ext.Params) > 12 {
		return fmt.Errorf("params exceeds maximum 12 entries (got %d)", len(ext.Params))
	}
	baseRank := riskTierRank(baseTier)
	seenParams := make(map[string]bool, len(ext.Params))
	seenFlags := make(map[string]string, len(ext.Params)*2)
	claimParamFlag := func(flagVal, paramName string) error {
		if flagVal == "" {
			return nil
		}
		if prev, exists := seenFlags[flagVal]; exists && prev != paramName {
			return fmt.Errorf("param %q flag %q collides with param %q", paramName, flagVal, prev)
		}
		seenFlags[flagVal] = paramName
		return nil
	}
	for i := range ext.Params {
		p := &ext.Params[i]
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" || strings.ContainsAny(p.Name, "\x00\r\n ") {
			return fmt.Errorf("params[%d] has invalid name %q", i, p.Name)
		}
		if seenParams[p.Name] {
			return fmt.Errorf("duplicate param %q", p.Name)
		}
		seenParams[p.Name] = true
		p.Flag = strings.TrimSpace(p.Flag)
		if p.Flag != "" && !validExtFlagRe.MatchString(p.Flag) {
			return fmt.Errorf("param %q has invalid flag %q", p.Name, p.Flag)
		}
		p.FlagTrue = strings.TrimSpace(p.FlagTrue)
		if p.FlagTrue != "" && !validExtFlagRe.MatchString(p.FlagTrue) {
			return fmt.Errorf("param %q has invalid flag_true %q", p.Name, p.FlagTrue)
		}
		if p.Flag != "" && p.FlagTrue != "" && p.Flag == p.FlagTrue {
			return fmt.Errorf("param %q flag_true %q must differ from flag", p.Name, p.FlagTrue)
		}
		p.FlagFalse = strings.TrimSpace(p.FlagFalse)
		if p.FlagFalse != "" {
			if !validExtFlagRe.MatchString(p.FlagFalse) {
				return fmt.Errorf("param %q has invalid flag_false %q", p.Name, p.FlagFalse)
			}
			if !strings.EqualFold(strings.TrimSpace(p.Type), "bool") {
				return fmt.Errorf("param %q declares flag_false on non-bool type %q", p.Name, p.Type)
			}
			if p.FlagFalse == p.FlagTrue || (p.Flag != "" && p.FlagFalse == p.Flag) {
				return fmt.Errorf("param %q flag_false %q must differ from flag/flag_true", p.Name, p.FlagFalse)
			}
		}
		if err := claimParamFlag(p.Flag, p.Name); err != nil {
			return err
		}
		if err := claimParamFlag(p.FlagTrue, p.Name); err != nil {
			return err
		}
		if err := claimParamFlag(p.FlagFalse, p.Name); err != nil {
			return err
		}
		if ext.ConfirmFlag != "" && (ext.ConfirmFlag == p.Flag || ext.ConfirmFlag == p.FlagTrue || ext.ConfirmFlag == p.FlagFalse) {
			return fmt.Errorf("confirm_flag %q collides with param %q flag", ext.ConfirmFlag, p.Name)
		}
		switch strings.ToLower(strings.TrimSpace(p.Type)) {
		case "string":
			if p.Pattern != "" {
				if _, err := regexp.Compile(p.Pattern); err != nil {
					return fmt.Errorf("param %q has invalid regex pattern: %w", p.Name, err)
				}
			}
		case "enum":
			if len(p.Values) == 0 {
				return fmt.Errorf("enum param %q must declare non-empty values", p.Name)
			}
		case "int":
			if p.Min != nil && p.Max != nil && *p.Min > *p.Max {
				return fmt.Errorf("int param %q min %d > max %d", p.Name, *p.Min, *p.Max)
			}
		case "bool", "relpath":
		default:
			return fmt.Errorf("param %q has unsupported type %q", p.Name, p.Type)
		}
		// Reject any tier downgrade in tier_overrides (RFC-0030 §1.4 #4, §4.1).
		for val, ovTierRaw := range p.TierOverrides {
			ovTier := strings.ToUpper(strings.TrimSpace(ovTierRaw))
			if ovTier != "A" && ovTier != "B" && ovTier != "C" {
				return fmt.Errorf("param %q tier_overrides[%q] invalid tier %q", p.Name, val, ovTierRaw)
			}
			if riskTierRank(ovTier) < baseRank {
				return fmt.Errorf("param %q tier_overrides[%q] cannot downgrade base risk_tier %s to %s", p.Name, val, baseTier, ovTier)
			}
		}
	}

	for childKey, hostKey := range ext.SecretEnv {
		ck := strings.TrimSpace(childKey)
		hk := strings.TrimSpace(hostKey)
		if !validEnvKeyRe.MatchString(ck) || configspec.IsProtectedEnvKey(ck) {
			return fmt.Errorf("secret_env key %q is invalid or protected", childKey)
		}
		if !validEnvKeyRe.MatchString(hk) || isProtectedPluginHostSecretEnvKey(hk) {
			return fmt.Errorf("secret_env[%q] host var %q is invalid or protected", childKey, hostKey)
		}
	}
	for _, k := range ext.AllowedEnvKeys {
		kk := strings.TrimSpace(k)
		if !validEnvKeyRe.MatchString(kk) || configspec.IsProtectedEnvKey(kk) {
			return fmt.Errorf("allowed_env_keys entry %q is invalid or protected", k)
		}
	}

	desc := ext.ToActionDescriptor("host:" + ext.ID)
	if err := protocol.ValidateActionDescriptor(desc); err != nil {
		return err
	}
	return nil
}

// parseExtensionYAML parses clean indented YAML subset (maps, sequences, inline arrays/scalars)
// without introducing third-party YAML dependencies.
func parseExtensionYAML(src string) (any, error) {
	type yamlLine struct {
		text   string
		indent int
	}
	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for _, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		lines = append(lines, yamlLine{indent: indent, text: stripInlineYAMLComment(trimmed)})
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}

	var parseBlock func(idx, minIndent int) (any, int, error)
	parseBlock = func(idx, minIndent int) (any, int, error) {
		if idx >= len(lines) {
			return nil, idx, nil
		}
		if strings.HasPrefix(lines[idx].text, "- ") || lines[idx].text == "-" {
			var arr []any
			seqIndent := lines[idx].indent
			for idx < len(lines) && lines[idx].indent == seqIndent && (strings.HasPrefix(lines[idx].text, "- ") || lines[idx].text == "-") {
				rest := strings.TrimSpace(strings.TrimPrefix(lines[idx].text, "-"))
				idx++
				if rest == "" {
					child, nextIdx, err := parseBlock(idx, seqIndent+1)
					if err != nil {
						return nil, idx, err
					}
					arr = append(arr, child)
					idx = nextIdx
					continue
				}
				if k, v, ok := splitYAMLKeyVal(rest); ok {
					item := map[string]any{}
					if v == "" {
						child, nextIdx, err := parseBlock(idx, seqIndent+2)
						if err != nil {
							return nil, idx, err
						}
						item[k] = child
						idx = nextIdx
					} else {
						item[k] = parseYAMLScalarOrFlow(v)
					}
					for idx < len(lines) && lines[idx].indent > seqIndent {
						subIndent := lines[idx].indent
						sk, sv, sok := splitYAMLKeyVal(lines[idx].text)
						if !sok {
							break
						}
						idx++
						if sv == "" {
							child, nextIdx, err := parseBlock(idx, subIndent+1)
							if err != nil {
								return nil, idx, err
							}
							item[sk] = child
							idx = nextIdx
						} else {
							item[sk] = parseYAMLScalarOrFlow(sv)
						}
					}
					arr = append(arr, item)
					continue
				}
				arr = append(arr, parseYAMLScalarOrFlow(rest))
			}
			return arr, idx, nil
		}

		obj := map[string]any{}
		mapIndent := lines[idx].indent
		if mapIndent < minIndent {
			return obj, idx, nil
		}
		for idx < len(lines) && lines[idx].indent == mapIndent {
			k, v, ok := splitYAMLKeyVal(lines[idx].text)
			if !ok {
				return nil, idx, fmt.Errorf("invalid YAML mapping line %q", lines[idx].text)
			}
			idx++
			if v == "" {
				if idx < len(lines) && lines[idx].indent > mapIndent {
					child, nextIdx, err := parseBlock(idx, mapIndent+1)
					if err != nil {
						return nil, idx, err
					}
					obj[k] = child
					idx = nextIdx
				} else {
					obj[k] = map[string]any{}
				}
			} else {
				obj[k] = parseYAMLScalarOrFlow(v)
			}
		}
		return obj, idx, nil
	}

	val, _, err := parseBlock(0, 0)
	return val, err
}

func stripInlineYAMLComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || s[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

func splitYAMLKeyVal(line string) (key, val string, ok bool) {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case ':':
			if !inSingle && !inDouble && (i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t') {
				k := strings.TrimSpace(line[:i])
				k = strings.Trim(k, `"'`)
				v := strings.TrimSpace(line[i+1:])
				return k, v, k != ""
			}
		}
	}
	return "", "", false
}

func parseYAMLScalarOrFlow(raw string) any {
	s := strings.TrimSpace(raw)
	if s == "" || s == "null" || s == "~" {
		return nil
	}
	if (strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")) ||
		(strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")) {
		var v any
		if err := json.Unmarshal([]byte(s), &v); err == nil {
			return v
		}
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		if uq, err := strconv.Unquote(s); err == nil {
			return uq
		}
		return s[1 : len(s)-1]
	}
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2 {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return s
}

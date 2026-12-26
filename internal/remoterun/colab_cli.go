package remoterun

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParseColabSessions extracts active session names and base accelerator models from `colab sessions`.
func ParseColabSessions(stdout string) []colabParsedSession {
	sessions, _ := parseColabSessionsVerified(stdout)
	return sessions
}

func isLikelyJSONArray(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "[") {
		return false
	}
	rest := strings.TrimSpace(trimmed[1:])
	if rest == "" {
		return true
	}
	switch rest[0] {
	case ']', '{', '"':
		return true
	default:
		return false
	}
}

func parseColabSessionsVerified(stdout string) ([]colabParsedSession, bool) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, false
	}
	if isLikelyJSONArray(trimmed) {
		var jsonRows []struct {
			Name        string `json:"name"`
			Session     string `json:"session"`
			ID          string `json:"id"`
			Accelerator string `json:"accelerator"`
			GPU         string `json:"gpu"`
		}
		if err := json.Unmarshal([]byte(trimmed), &jsonRows); err == nil {
			out := make([]colabParsedSession, 0, len(jsonRows))
			seen := make(map[string]bool, len(jsonRows))
			for _, row := range jsonRows {
				name := strings.TrimSpace(row.Name)
				if name == "" {
					name = strings.TrimSpace(row.Session)
				}
				if name == "" {
					name = strings.TrimSpace(row.ID)
				}
				if !sessionNameSafeRe.MatchString(name) {
					// Unknown schema or malformed session row -> fail closed as unreliable.
					return nil, false
				}
				if seen[name] {
					continue
				}
				seen[name] = true
				model := "UNKNOWN"
				accel := strings.TrimSpace(row.Accelerator)
				if accel == "" {
					accel = strings.TrimSpace(row.GPU)
				}
				if accel != "" {
					model = ColabGPUBaseModel(accel)
				}
				out = append(out, colabParsedSession{Name: name, BaseModel: model})
			}
			return out, true
		}
		return nil, false
	}
	var out []colabParsedSession
	seen := make(map[string]bool)
	sawNoActive := false
	sawUnparsedLine := false
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "=") ||
			strings.HasPrefix(line, "NAME") || strings.HasPrefix(line, "Session") {
			continue
		}
		lowLine := strings.ToLower(line)
		if strings.Contains(lowLine, "no active sessions") {
			if strings.Contains(lowLine, "warning") || strings.Contains(lowLine, "error") ||
				strings.Contains(lowLine, "deprecated") || strings.Contains(lowLine, "note:") ||
				strings.Contains(lowLine, "?") {
				sawUnparsedLine = true
				continue
			}
			sawNoActive = true
			continue
		}
		if strings.HasPrefix(lowLine, "[colab]") {
			if strings.Contains(lowLine, "error") || strings.Contains(lowLine, "warning") ||
				strings.Contains(lowLine, "failed") || strings.Contains(lowLine, "traceback") ||
				strings.Contains(lowLine, "unauthorized") || strings.Contains(lowLine, "forbidden") {
				sawUnparsedLine = true
			}
			continue
		}
		name := ""
		rest := line
		hasBracket := false
		if bm := bracketTokenRegex.FindStringSubmatch(line); len(bm) == 3 {
			tok := strings.TrimSpace(bm[1])
			rest = strings.TrimSpace(bm[2])
			if tok != "+" && tok != "*" && tok != "-" && tok != "?" {
				name = tok
				hasBracket = true
			}
		}
		fields := strings.Fields(strings.ReplaceAll(rest, "|", " "))
		if name == "" {
			if len(fields) == 0 {
				continue
			}
			name = fields[0]
		}
		if !sessionNameSafeRe.MatchString(name) {
			sawUnparsedLine = true
			continue
		}
		low := strings.ToLower(name)
		if low == "active" || low == "total" || low == "name" || low == "id" ||
			low == "warning" || low == "error" || low == "deprecated" || low == "note" || low == "info" {
			sawUnparsedLine = true
			continue
		}
		if seen[name] {
			continue
		}
		metaText := rest
		if !hasBracket {
			if len(fields) > 1 {
				metaText = strings.Join(fields[1:], " ")
			} else {
				metaText = ""
			}
		}
		hasGPU := sessionGPUModelRe.MatchString(metaText)
		hasTableSep := strings.Contains(line, "|")
		hasValidPrefix := strings.HasPrefix(low, "graft-") && len(fields) >= 2 && !strings.Contains(lowLine, "missing") && !strings.Contains(lowLine, "not found")
		if !hasBracket && !hasValidPrefix && (!hasGPU || len(fields) < 2) && (!hasTableSep || len(fields) < 3) {
			sawUnparsedLine = true
			continue
		}
		seen[name] = true
		model := "UNKNOWN"
		if gm := sessionGPUModelRe.FindStringSubmatch(metaText); len(gm) == 2 {
			model = ColabGPUBaseModel(gm[1])
		}
		out = append(out, colabParsedSession{Name: name, BaseModel: model})
	}
	if sawNoActive && len(out) == 0 && !sawUnparsedLine {
		return nil, true
	}
	return out, len(out) > 0 && !sawUnparsedLine
}

type colabParsedSession struct {
	Name      string
	BaseModel string
}

// ParseColabUsageCU extracts the numeric Compute Units balance from `colab usage`.
func ParseColabUsageCU(stdout string) *float64 {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			for _, key := range []string{"balance", "cu_balance", "compute_units", "remaining", "available"} {
				raw, ok := obj[key]
				if !ok || raw == nil {
					continue
				}
				switch v := raw.(type) {
				case float64:
					if !math.IsNaN(v) && !math.IsInf(v, 0) {
						return &v
					}
				case string:
					if parsed, pErr := strconv.ParseFloat(strings.TrimSpace(v), 64); pErr == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
						return &parsed
					}
				}
			}
			// Never fall through to raw-JSON text regex once valid JSON decoding succeeded.
			return nil
		}
	}
	var body []string
	for _, line := range strings.Split(stdout, "\n") {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "[colab]") {
			body = append(body, line)
		}
	}
	m := cuBalanceRegex.FindStringSubmatch(strings.Join(body, "\n"))
	if len(m) != 2 {
		return nil
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return nil
	}
	return &val
}

// ColabExitSentinelPrefixForRun returns the per-run exit sentinel prefix emitted by the wrapper script.
func ColabExitSentinelPrefixForRun(runID string) string {
	return colabRunSentinelPrefix + strings.TrimSpace(runID) + "="
}

// ExtractColabRunIDFromCmd extracts the embedded run_<hex> identifier from a prepared colab exec command.
func ExtractColabRunIDFromCmd(cmd *exec.Cmd) string {
	if cmd == nil {
		return ""
	}
	for _, arg := range cmd.Args {
		if m := colabScriptRunIDRe.FindStringSubmatch(arg); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

// ParseColabExitSentinelForRun strictly parses the trailing per-run `GRAFT_EXIT_CODE_<runID>=<n>` marker.
func ParseColabExitSentinelForRun(output, runID string) (exitCode int, found bool) {
	cleanRun := strings.TrimSpace(runID)
	if cleanRun == "" {
		return -1, false
	}
	if !colabRunIDValidRe.MatchString(cleanRun) {
		return -1, false
	}
	prefix := ColabExitSentinelPrefixForRun(cleanRun)
	end := len(output)
	for end > 0 {
		nl := strings.LastIndexByte(output[:end], '\n')
		line := strings.TrimSuffix(output[nl+1:end], "\r")
		if strings.HasPrefix(line, prefix) {
			num := line[len(prefix):]
			if num != "" {
				code, err := strconv.Atoi(num)
				if err == nil {
					return code, true
				}
			}
		}
		if nl < 0 {
			break
		}
		end = nl
	}
	return -1, false
}

// ParseColabExitSentinel parses the trailing `GRAFT_EXIT_CODE=<n>` marker from `colab_exec` output.
func ParseColabExitSentinel(output string) (exitCode int, found bool) {
	matches := colabSentinelLineRe.FindAllStringSubmatch(output, -1)
	if len(matches) == 0 {
		return -1, false
	}
	last := matches[len(matches)-1]
	code, err := strconv.Atoi(last[1])
	if err != nil {
		return -1, false
	}
	return code, true
}

func isColabQuotaError(combined string) bool {
	low := strings.ToLower(combined)
	if colabHTTP412Re.MatchString(low) || colabHTTP403Re.MatchString(low) || colabHTTP503Re.MatchString(low) {
		return true
	}
	for _, marker := range []string{
		"toomanyassignments", "too many assignments",
		"precondition failed", "allocation refused",
		"too many active sessions", "rejected accelerator",
		"entitlement", "quota", "insufficient compute",
		"service unavailable",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func (s *Store) prepareColabCLI(rec colabAccountRecord) ([]string, []string, func(), error) {
	if err := os.MkdirAll(s.tmpDir, 0o700); err != nil {
		return nil, nil, nil, err
	}
	accountStateDir := filepath.Join(s.dataDir, "state", "colab", rec.Summary.Alias)
	cloudsdkDir := filepath.Join(accountStateDir, "cloudsdk")
	sessionsCfg := filepath.Join(accountStateDir, "sessions.json")
	if err := os.MkdirAll(cloudsdkDir, 0o700); err != nil {
		return nil, nil, nil, err
	}

	adcFile, err := os.CreateTemp(s.tmpDir, ".graft-adc-*.json")
	if err != nil {
		return nil, nil, nil, err
	}
	adcPath := adcFile.Name()
	if _, wErr := adcFile.WriteString(rec.CredentialsJSON); wErr != nil {
		_ = adcFile.Close()
		_ = os.Remove(adcPath)
		return nil, nil, nil, wErr
	}
	if cErr := adcFile.Close(); cErr != nil {
		_ = os.Remove(adcPath)
		return nil, nil, nil, cErr
	}
	if chErr := os.Chmod(adcPath, 0o600); chErr != nil {
		_ = os.Remove(adcPath)
		return nil, nil, nil, chErr
	}

	cleanup := func() {
		_ = os.Remove(adcPath)
	}

	env := append(sanitizedSubprocessEnv(),
		"CLOUDSDK_CONFIG="+cloudsdkDir,
		"GOOGLE_APPLICATION_CREDENTIALS="+adcPath,
		"COLAB_CLI_REQUEST_TIMEOUT=40",
		"COLAB_CLI_ASSIGN_RETRIES=1",
		"COLAB_CLI_RETRY_BACKOFF=2",
	)
	prefixArgs := []string{"--auth=adc", "--config", sessionsCfg}
	return env, prefixArgs, cleanup, nil
}

//nolint:unparam // explicit timeout parameter preserves per-caller deadline control
func (s *Store) runColabWithTimeout(ctx context.Context, timeout time.Duration, env []string, colabBin string, args ...string) ([]byte, []byte, int, error) {
	cCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return s.runner(cCtx, env, nil, colabBin, args...)
}

func (s *Store) stopColabSessionBestEffort(ctx context.Context, rec colabAccountRecord, sessionName string) error {
	colabBin := s.ColabBinary()
	if colabBin == "" {
		return fmt.Errorf("colab binary not found; cannot stop session %s", sessionName)
	}
	env, prefixArgs, cleanup, err := s.prepareColabCLI(rec)
	if err != nil {
		return err
	}
	defer cleanup()
	stOut, stErrOut, stRC, runErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, append(slices.Clone(prefixArgs), "stop", "-s", sessionName)...)
	if runErr != nil || stRC != 0 {
		msg := sanitizeSecrets(strings.TrimSpace(string(stOut)+"\n"+string(stErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)
		if runErr != nil {
			if msg != "" {
				return fmt.Errorf("colab stop failed (rc=%d, %s): %w", stRC, msg, runErr)
			}
			return fmt.Errorf("colab stop failed (rc=%d): %w", stRC, runErr)
		}
		if msg == "" {
			msg = "non-zero exit code"
		}
		return fmt.Errorf("colab stop failed (rc=%d): %s", stRC, msg)
	}
	return nil
}

func buildColabWrapperScript(runID string, hasArchive bool, remoteTarPath, primaryMount, subdir, pythonEnv string, argv []string) (string, error) {
	return buildColabWrapperScriptWithArtifacts(runID, hasArchive, remoteTarPath, false, "", primaryMount, subdir, pythonEnv, argv)
}

func buildColabWrapperScriptWithArtifacts(runID string, hasArchive bool, remoteTarPath string, hasArtifacts bool, remoteArtPath, primaryMount, subdir, pythonEnv string, argv []string) (string, error) {
	cfg := struct {
		RunID               string   `json:"run_id"`
		RemoteTarPath       string   `json:"remote_tar_path"`
		RemoteArtifactsPath string   `json:"remote_artifacts_path"`
		PrimaryMount        string   `json:"primary_mount"`
		Subdir              string   `json:"subdir"`
		PythonEnv           string   `json:"python_env"`
		Argv                []string `json:"argv"`
		HasArchive          bool     `json:"has_archive"`
		HasArtifacts        bool     `json:"has_artifacts"`
	}{
		RunID:               runID,
		HasArchive:          hasArchive,
		RemoteTarPath:       remoteTarPath,
		HasArtifacts:        hasArtifacts,
		RemoteArtifactsPath: remoteArtPath,
		PrimaryMount:        primaryMount,
		Subdir:              subdir,
		PythonEnv:           strings.ToLower(strings.TrimSpace(pythonEnv)),
		Argv:                argv,
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	cfgB64 := base64.StdEncoding.EncodeToString(cfgBytes)
	return fmt.Sprintf(`import base64, json, os, pathlib, shutil, subprocess, sys, tarfile, tempfile

CFG = json.loads(base64.b64decode("%s").decode("utf-8"))
rc = 1
ended_with_nl = True
run_root = pathlib.Path(tempfile.mkdtemp(prefix="graft_run_", dir="/tmp"))
work_dir = run_root / "work"
work_dir.mkdir(parents=True, exist_ok=True)

def _is_sensitive_rel(name_str):
    norm = name_str.replace("\\", "/")
    for seg in norm.split("/"):
        if not seg or seg == ".":
            continue
        low = seg.lower()
        if low in (".git", ".env", ".npmrc", ".netrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".git-credentials", "master.key"):
            return True
        if low.startswith(".env.") or "secret" in low:
            return True
        if "credentials" in low and low.endswith(".json"):
            return True
        if low.endswith((".pem", ".key", ".p12", ".pfx")):
            return True
    return False

def _safe_extract(tar_path_str, dst_dir):
    tp = pathlib.Path(tar_path_str)
    max_files = 50000
    max_bytes = 512 * 1024 * 1024
    count = 0
    total = 0
    with tarfile.open(tp, "r:gz") as tf:
        safe_members = []
        resolved_root = dst_dir.resolve()
        for member in tf.getmembers():
            raw_name = member.name.replace("\\", "/")
            if not raw_name or "\x00" in raw_name or raw_name.startswith("/"):
                raise RuntimeError(f"Unsafe tar member path: {member.name}")
            parts = [p for p in raw_name.split("/") if p and p != "."]
            if any(p == ".." for p in parts):
                raise RuntimeError(f"Unsafe tar member path: {member.name}")
            if _is_sensitive_rel(raw_name):
                continue
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                continue
            if not (member.isdir() or member.isreg()):
                continue
            if member.isdir() or member.isreg():
                count += 1
            if member.isreg():
                total += max(0, int(member.size))
            if count > max_files or total > max_bytes:
                raise RuntimeError("Tar archive exceeds safety limits")
            mpath = (dst_dir / raw_name).resolve()
            try:
                mpath.relative_to(resolved_root)
            except ValueError:
                raise RuntimeError(f"Unsafe tar member path: {member.name}")
            safe_members.append(member)
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dst_dir, members=safe_members, filter="data")
        else:
            tf.extractall(dst_dir, members=safe_members)
    tp.unlink(missing_ok=True)

try:
    if CFG["has_archive"]:
        _safe_extract(CFG["remote_tar_path"], work_dir)
    pm = (CFG.get("primary_mount") or "").strip()
    if pm and ("/" in pm or "\\" in pm or ".." in pm or pm == "."):
        raise RuntimeError(f"Unsafe primary_mount: {pm}")
    primary_dir = (work_dir / pm).resolve() if pm else work_dir.resolve()
    primary_dir.relative_to(work_dir.resolve())
    primary_dir.mkdir(parents=True, exist_ok=True)
    if CFG.get("has_artifacts"):
        _safe_extract(CFG["remote_artifacts_path"], primary_dir)
    sub = (CFG.get("subdir") or ".").strip()
    if sub and sub != ".":
        norm_sub = sub.replace("\\", "/")
        if norm_sub.startswith("/") or any(p == ".." for p in norm_sub.split("/")):
            raise RuntimeError(f"Unsafe subdir: {sub}")
        cwd = (primary_dir / norm_sub).resolve()
        cwd.relative_to(primary_dir)
    else:
        cwd = primary_dir
    cwd.mkdir(parents=True, exist_ok=True)
    argv = list(CFG["argv"])
    py_mode = CFG["python_env"] or "auto"
    if argv and py_mode in ("auto", "venv312"):
        base_cmd = pathlib.Path(argv[0]).name
        if base_cmd in ("python", "python3", "pytest"):
            for venv_dir in ("/content/.cache/venv312/bin", "/content/venv312/bin"):
                cand = pathlib.Path(venv_dir) / base_cmd
                if cand.is_file():
                    argv[0] = str(cand)
                    break
    proc = None
    try:
        proc = subprocess.Popen(argv, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
        if proc.stdout is not None:
            for line in proc.stdout:
                print(line, end="", flush=True)
                ended_with_nl = line.endswith("\n")
        rc = proc.wait()
    except BaseException:
        if proc is not None and proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
        raise
except Exception as exc:
    print(f"[graft-colab-runner error] {exc}", file=sys.stderr, flush=True)
    rc = 1
finally:
    if CFG["has_archive"]:
        pathlib.Path(CFG["remote_tar_path"]).unlink(missing_ok=True)
    if CFG.get("has_artifacts"):
        pathlib.Path(CFG["remote_artifacts_path"]).unlink(missing_ok=True)
    shutil.rmtree(run_root, ignore_errors=True)
    if not ended_with_nl:
        print("", flush=True)
    print(f"GRAFT_EXIT_CODE_{CFG['run_id']}={rc}", flush=True)
`, cfgB64), nil
}

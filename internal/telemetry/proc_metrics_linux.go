//go:build linux

package telemetry

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const linuxClockTicksPerSec = 100.0

func renderProcessMetrics(buf *bytes.Buffer) {
	if raw, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 2 {
			if rssPages, pErr := strconv.ParseUint(fields[1], 10, 64); pErr == nil {
				rssBytes := rssPages * uint64(os.Getpagesize())
				fmt.Fprintf(buf, "# HELP process_resident_memory_bytes Resident memory size in bytes.\n# TYPE process_resident_memory_bytes gauge\nprocess_resident_memory_bytes %d\n", rssBytes)
			}
		}
	}

	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		fmt.Fprintf(buf, "# HELP process_open_fds Number of open file descriptors.\n# TYPE process_open_fds gauge\nprocess_open_fds %d\n", len(ents))
	}

	if raw, err := os.ReadFile("/proc/self/limits"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(line, "Max open files") {
				continue
			}
			fields := strings.Fields(strings.TrimPrefix(line, "Max open files"))
			if len(fields) >= 1 {
				if maxFDs, pErr := strconv.ParseUint(fields[0], 10, 64); pErr == nil {
					fmt.Fprintf(buf, "# HELP process_max_fds Maximum number of open file descriptors.\n# TYPE process_max_fds gauge\nprocess_max_fds %d\n", maxFDs)
				}
			}
			break
		}
	}

	if raw, err := os.ReadFile("/proc/self/stat"); err == nil {
		// comm (field 2) can contain spaces and parentheses; anchor on the last ')'.
		if idx := bytes.LastIndexByte(raw, ')'); idx >= 0 && idx+2 < len(raw) {
			fields := strings.Fields(string(raw[idx+2:]))
			// Field indices after comm: state(0), ..., utime(11), stime(12), ..., starttime(19).
			if len(fields) > 19 {
				utime, uErr := strconv.ParseUint(fields[11], 10, 64)
				stime, sErr := strconv.ParseUint(fields[12], 10, 64)
				if uErr == nil && sErr == nil {
					cpuSec := float64(utime+stime) / linuxClockTicksPerSec
					fmt.Fprintf(buf, "# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total %.2f\n", cpuSec)
				}
				if startTicks, stErr := strconv.ParseUint(fields[19], 10, 64); stErr == nil {
					if btime, ok := readProcBootTime(); ok {
						startSec := float64(btime) + float64(startTicks)/linuxClockTicksPerSec
						fmt.Fprintf(buf, "# HELP process_start_time_seconds Start time of the process since unix epoch in seconds.\n# TYPE process_start_time_seconds gauge\nprocess_start_time_seconds %.2f\n", startSec)
					}
				}
			}
		}
	}

	// Linux cgroup v2 total memory (daemon + child bwrap processes + /tmp tmpfs).
	// Under systemd VMs without private cgroup namespaces, memory.current lives at
	// /sys/fs/cgroup/<slice>/<unit>/memory.current rather than /sys/fs/cgroup/memory.current.
	if cgBytes, ok := readCgroupV2MemoryCurrent("/proc/self/cgroup", "/sys/fs/cgroup"); ok {
		fmt.Fprintf(buf, "# HELP graft_cgroup_memory_current_bytes Current cgroup v2 memory usage including bwrap children and tmpfs.\n# TYPE graft_cgroup_memory_current_bytes gauge\ngraft_cgroup_memory_current_bytes %d\n", cgBytes)
	}
}

func readCgroupV2MemoryCurrent(procCgroupPath, cgroupRoot string) (uint64, bool) {
	rawCG, err := os.ReadFile(procCgroupPath)
	if err != nil {
		return 0, false
	}
	relPath := ""
	for _, line := range strings.Split(string(rawCG), "\n") {
		if strings.HasPrefix(line, "0::") {
			relPath = strings.TrimSpace(strings.TrimPrefix(line, "0::"))
			break
		}
	}
	if relPath == "" {
		return 0, false
	}
	cleanRel := filepath.Clean(strings.TrimPrefix(relPath, "/"))
	if cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) {
		return 0, false
	}
	memPath := filepath.Join(cgroupRoot, "memory.current")
	if cleanRel != "." {
		memPath = filepath.Join(cgroupRoot, cleanRel, "memory.current")
	}
	raw, err := os.ReadFile(memPath)
	if err != nil {
		return 0, false
	}
	cgBytes, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false
	}
	return cgBytes, true
}

func readProcBootTime() (uint64, bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "btime ") {
			continue
		}
		val, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
		if err == nil {
			return val, true
		}
	}
	return 0, false
}

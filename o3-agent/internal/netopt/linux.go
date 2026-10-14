package netopt

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var ErrUnsupported = errors.New("sysctl is unsupported")

type IO interface {
	ReadFacts(context.Context) (Facts, error)
	ReadSysctl(context.Context, string) (string, error)
	WriteSysctl(context.Context, string, string) error
	WriteBaseline(context.Context, map[string]string) error
}

type LinuxIO struct{ ProcRoot, SysRoot, ModulesRoot, BaselinePath string }

func NewLinuxIO(stateDir string) *LinuxIO {
	return &LinuxIO{ProcRoot: "/proc", SysRoot: "/sys", ModulesRoot: "/lib/modules", BaselinePath: filepath.Join(stateDir, "network-profile.conf")}
}

func (l *LinuxIO) proc(parts ...string) string {
	root := l.ProcRoot
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(append([]string{root}, parts...)...)
}
func (l *LinuxIO) sys(parts ...string) string {
	root := l.SysRoot
	if root == "" {
		root = "/sys"
	}
	return filepath.Join(append([]string{root}, parts...)...)
}
func sysctlParts(key string) []string { return append([]string{"sys"}, strings.Split(key, ".")...) }
func readTrimmed(path string) (string, error) {
	b, e := os.ReadFile(path)
	return strings.TrimSpace(string(b)), e
}

func parseOnlineCPU(raw string) (int, error) {
	total := 0
	for _, part := range strings.Split(strings.TrimSpace(raw), ",") {
		bounds := strings.SplitN(part, "-", 2)
		low, e := strconv.Atoi(bounds[0])
		if e != nil {
			return 0, e
		}
		high := low
		if len(bounds) == 2 {
			high, e = strconv.Atoi(bounds[1])
			if e != nil || high < low {
				return 0, errors.New("invalid online CPU range")
			}
		}
		total += high - low + 1
	}
	if total < 1 {
		return 0, errors.New("no online CPUs")
	}
	return total, nil
}

func (l *LinuxIO) cpuCount() (int, error) {
	raw, e := readTrimmed(l.sys("devices", "system", "cpu", "online"))
	if e == nil {
		return parseOnlineCPU(raw)
	}
	f, fe := os.Open(l.proc("stat"))
	if fe != nil {
		return 0, errors.Join(e, fe)
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 0 && strings.HasPrefix(fields[0], "cpu") && fields[0] != "cpu" {
			if _, pe := strconv.Atoi(strings.TrimPrefix(fields[0], "cpu")); pe == nil {
				count++
			}
		}
	}
	if count == 0 {
		return 0, errors.New("cannot determine online CPU count")
	}
	return count, scanner.Err()
}

func (l *LinuxIO) ReadSysctl(_ context.Context, key string) (string, error) {
	v, e := readTrimmed(l.proc(sysctlParts(key)...))
	if errors.Is(e, os.ErrNotExist) {
		return "", fmt.Errorf("%w: %s", ErrUnsupported, key)
	}
	return v, e
}
func (l *LinuxIO) WriteSysctl(_ context.Context, key, value string) error {
	path := l.proc(sysctlParts(key)...)
	if _, e := os.Stat(path); errors.Is(e, os.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrUnsupported, key)
	} else if e != nil {
		return e
	}
	return os.WriteFile(path, []byte(value+"\n"), 0)
}
func parseUintFile(path string) uint64 {
	raw, e := readTrimmed(path)
	if e != nil {
		return 0
	}
	f := strings.Fields(raw)
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseUint(f[0], 10, 64)
	return v
}

func (l *LinuxIO) ReadFacts(ctx context.Context) (Facts, error) {
	cpu, e := l.cpuCount()
	if e != nil {
		return Facts{}, e
	}
	f, e := os.Open(l.proc("meminfo"))
	if e != nil {
		return Facts{}, e
	}
	defer f.Close()
	var ram uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			ram, _ = strconv.ParseUint(fields[1], 10, 64)
			ram *= KiB
			break
		}
	}
	if ram == 0 {
		return Facts{}, errors.New("cannot determine total RAM")
	}
	kernel, e := readTrimmed(l.proc("sys", "kernel", "osrelease"))
	if e != nil {
		return Facts{}, e
	}
	fileNR, _ := readTrimmed(l.proc("sys", "fs", "file-nr"))
	var allocated uint64
	fields := strings.Fields(fileNR)
	if len(fields) > 0 {
		allocated, _ = strconv.ParseUint(fields[0], 10, 64)
	}
	controls, _ := l.ReadSysctl(ctx, "net.ipv4.tcp_available_congestion_control")
	currentQDisc, _ := l.ReadSysctl(ctx, "net.core.default_qdisc")
	zram, _ := filepath.Glob(l.sys("block", "zram*"))
	modules := l.ModulesRoot
	if modules == "" {
		modules = "/lib/modules"
	}
	fq := currentQDisc == "fq"
	if _, se := os.Stat(l.sys("module", "sch_fq")); se == nil {
		fq = true
	} else if !fq {
		matches, _ := filepath.Glob(filepath.Join(modules, kernel, "kernel", "net", "sched", "sch_fq.ko*"))
		fq = len(matches) > 0
	}
	return Facts{CPUCount: cpu, RAMBytes: ram, Kernel: kernel, ZRAMPresent: len(zram) > 0, FileHandlesAllocated: allocated, ConntrackCount: parseUintFile(l.proc("sys", "net", "netfilter", "nf_conntrack_count")), ConntrackMax: parseUintFile(l.proc("sys", "net", "netfilter", "nf_conntrack_max")), AvailableCongestionControls: strings.Fields(controls), FQSupported: fq}, scanner.Err()
}

func renderBaseline(values map[string]string) []byte {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Managed by o3-agent; local changes are reconciled.\n")
	for _, k := range keys {
		b.WriteString(k + " = " + values[k] + "\n")
	}
	return []byte(b.String())
}
func (l *LinuxIO) WriteBaseline(_ context.Context, values map[string]string) error {
	path := l.BaselinePath
	if path == "" {
		return errors.New("network profile baseline path is empty")
	}
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if e := os.WriteFile(tmp, renderBaseline(values), 0600); e != nil {
		return e
	}
	f, e := os.Open(tmp)
	if e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

package netopt

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

const AlgorithmVersion = "o3-net-v1"

const (
	KiB = uint64(1024)
	MiB = 1024 * KiB
	GiB = 1024 * MiB
)

type Facts struct {
	CPUCount                    int      `json:"cpu_count"`
	RAMBytes                    uint64   `json:"ram_bytes"`
	Kernel                      string   `json:"kernel"`
	ZRAMPresent                 bool     `json:"zram_present"`
	FileHandlesAllocated        uint64   `json:"file_handles_allocated"`
	ConntrackCount              uint64   `json:"conntrack_count"`
	ConntrackMax                uint64   `json:"conntrack_max"`
	AvailableCongestionControls []string `json:"available_congestion_controls,omitempty"`
	FQSupported                 bool     `json:"fq_supported"`
}

type Profile struct {
	AlgorithmVersion string            `json:"algorithm_version"`
	Revision         string            `json:"revision"`
	Values           map[string]string `json:"values"`
}

func clamp(v, lo, hi uint64) uint64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func floorPowerOfTwo(v uint64) uint64 {
	if v == 0 {
		return 0
	}
	r := uint64(1)
	for v >>= 1; v > 0; v >>= 1 {
		r <<= 1
	}
	return r
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func mergeReserved(current string, ports ...string) string {
	seen := map[string]bool{}
	values := []string{}
	for _, raw := range append(strings.Split(current, ","), ports...) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		values = append(values, raw)
	}
	sort.Slice(values, func(i, j int) bool {
		left, _ := strconv.Atoi(strings.SplitN(values[i], "-", 2)[0])
		right, _ := strconv.Atoi(strings.SplitN(values[j], "-", 2)[0])
		if left == right {
			return values[i] < values[j]
		}
		return left < right
	})
	return strings.Join(values, ",")
}

func Calculate(facts Facts, reservedPorts string) Profile {
	if facts.CPUCount < 1 {
		facts.CPUCount = 1
	}
	cpu := uint64(facts.CPUCount)
	cpuConntrack := max(uint64(262144), cpu*131072)
	conntrack := clamp(floorPowerOfTwo(min(facts.RAMBytes/16384, cpuConntrack)), 262144, 2097152)
	bufferMax := uint64(16 * MiB)
	if facts.RAMBytes > 4*GiB && facts.RAMBytes <= 16*GiB {
		bufferMax = 32 * MiB
	}
	if facts.RAMBytes > 16*GiB {
		bufferMax = 64 * MiB
	}
	values := map[string]string{
		"fs.file-max":                                        strconv.FormatUint(clamp(max(uint64(1048576), cpu*262144), 1048576, 4194304), 10),
		"net.core.netdev_max_backlog":                        strconv.FormatUint(clamp(cpu*32768, 65536, 250000), 10),
		"net.core.rmem_max":                                  strconv.FormatUint(bufferMax, 10),
		"net.core.somaxconn":                                 "65535",
		"net.core.wmem_max":                                  strconv.FormatUint(bufferMax, 10),
		"net.ipv4.conf.all.rp_filter":                        "0",
		"net.ipv4.conf.default.rp_filter":                    "0",
		"net.ipv4.ip_forward":                                "1",
		"net.ipv4.ip_local_reserved_ports":                   mergeReserved(reservedPorts, "63002", "63003"),
		"net.ipv4.tcp_fin_timeout":                           "20",
		"net.ipv4.tcp_keepalive_intvl":                       "30",
		"net.ipv4.tcp_keepalive_probes":                      "5",
		"net.ipv4.tcp_keepalive_time":                        "600",
		"net.ipv4.tcp_max_syn_backlog":                       strconv.FormatUint(clamp(cpu*8192, 16384, 65535), 10),
		"net.ipv4.tcp_mtu_probing":                           "2",
		"net.netfilter.nf_conntrack_max":                     strconv.FormatUint(conntrack, 10),
		"net.netfilter.nf_conntrack_tcp_timeout_close_wait":  "30",
		"net.netfilter.nf_conntrack_tcp_timeout_established": "86400",
		"net.netfilter.nf_conntrack_tcp_timeout_time_wait":   "30",
		"net.netfilter.nf_conntrack_udp_timeout":             "60",
		"net.netfilter.nf_conntrack_udp_timeout_stream":      "180",
		"vm.swappiness":                                      "100",
	}
	if facts.FQSupported {
		values["net.core.default_qdisc"] = "fq"
	}
	if contains(facts.AvailableCongestionControls, "bbr") {
		values["net.ipv4.tcp_congestion_control"] = "bbr"
	}
	profile := Profile{AlgorithmVersion: AlgorithmVersion, Values: values}
	profile.Revision = Revision(values)
	return profile
}

func Revision(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, key := range keys {
		h.Write([]byte(key + "=" + values[key] + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func CriticalKey(key string) bool {
	return key == "net.ipv4.ip_forward" || key == "net.ipv4.conf.all.rp_filter" || key == "net.ipv4.conf.default.rp_filter"
}

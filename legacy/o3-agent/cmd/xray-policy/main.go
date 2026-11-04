// xray-policy enforces O3-only protocol policy before handing control to Xray.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const realBinary = "/usr/local/lib/o3/xray-real"

func protect(raw []byte) ([]byte, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	var inbounds []map[string]json.RawMessage
	if err := json.Unmarshal(cfg["inbounds"], &inbounds); err != nil {
		return nil, err
	}
	tags := []string{}
	for _, inbound := range inbounds {
		var protocol, tag string
		_ = json.Unmarshal(inbound["protocol"], &protocol)
		_ = json.Unmarshal(inbound["tag"], &tag)
		switch protocol {
		case "vless", "vmess", "shadowsocks", "trojan", "socks", "http", "mixed":
			if tag == "" {
				return nil, fmt.Errorf("client inbound has no tag")
			}
			tags = append(tags, tag)
			sniff := map[string]json.RawMessage{}
			if v, ok := inbound["sniffing"]; ok && string(v) != "null" {
				if err := json.Unmarshal(v, &sniff); err != nil {
					return nil, err
				}
			}
			if string(sniff["enabled"]) != "true" || string(sniff["metadataOnly"]) == "true" {
				// Detection must not begin rewriting previously unmodified destinations.
				sniff["routeOnly"] = json.RawMessage("true")
			}
			sniff["enabled"] = json.RawMessage("true")
			sniff["metadataOnly"] = json.RawMessage("false")
			// Preserve destinations on previously unsniffed inbounds.
			if _, ok := sniff["destOverride"]; !ok {
				sniff["routeOnly"] = json.RawMessage("true")
				sniff["destOverride"] = json.RawMessage(`["http","tls","quic"]`)
			}
			delete(sniff, "domainsExcluded")
			inbound["sniffing"], _ = json.Marshal(sniff)
		}
	}
	if len(tags) == 0 {
		return raw, nil
	}
	var outs []map[string]json.RawMessage
	if err := json.Unmarshal(cfg["outbounds"], &outs); err != nil {
		return nil, err
	}
	block := ""
	for _, out := range outs {
		var tag, protocol string
		_ = json.Unmarshal(out["tag"], &tag)
		_ = json.Unmarshal(out["protocol"], &protocol)
		if protocol == "blackhole" && tag != "" {
			block = tag
			break
		}
	}
	if block == "" {
		block = "o3-deny-bittorrent"
		for _, out := range outs {
			var tag string
			_ = json.Unmarshal(out["tag"], &tag)
			if tag == block {
				return nil, fmt.Errorf("reserved outbound tag collision")
			}
		}
		v, _ := json.Marshal(map[string]any{"tag": block, "protocol": "blackhole", "settings": map[string]any{}})
		var out map[string]json.RawMessage
		_ = json.Unmarshal(v, &out)
		outs = append(outs, out)
	}
	routing := map[string]json.RawMessage{}
	if v, ok := cfg["routing"]; ok {
		if err := json.Unmarshal(v, &routing); err != nil {
			return nil, err
		}
	}
	var rules []json.RawMessage
	if v, ok := routing["rules"]; ok {
		if err := json.Unmarshal(v, &rules); err != nil {
			return nil, err
		}
	}
	rule, _ := json.Marshal(map[string]any{"type": "field", "inboundTag": tags, "protocol": []string{"bittorrent"}, "outboundTag": block, "ruleTag": "o3-deny-bittorrent"})
	// Idempotent even when an already protected config is replayed.
	filtered := []json.RawMessage{rule}
	for _, r := range rules {
		var obj map[string]any
		if err := json.Unmarshal(r, &obj); err != nil {
			return nil, err
		}
		if obj["ruleTag"] != "o3-deny-bittorrent" {
			filtered = append(filtered, r)
		}
	}
	routing["rules"], _ = json.Marshal(filtered)
	cfg["routing"], _ = json.Marshal(routing)
	cfg["inbounds"], _ = json.Marshal(inbounds)
	cfg["outbounds"], _ = json.Marshal(outs)
	return json.Marshal(cfg)
}

func run() error {
	args := append([]string(nil), os.Args[1:]...)
	configIndex := -1
	for i, arg := range args {
		if arg == "-c" || arg == "-config" || arg == "--config" {
			if configIndex != -1 || i+1 >= len(args) {
				return fmt.Errorf("ambiguous config arguments")
			}
			configIndex = i + 1
		}
	}
	if configIndex >= 0 {
		source := args[configIndex]
		var raw []byte
		var err error
		if source == "stdin:" {
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
		} else {
			raw, err = os.ReadFile(source)
		}
		if err != nil {
			return err
		}
		patched, err := protect(raw)
		if err != nil {
			return err
		}
		f, err := os.CreateTemp("/tmp", "o3-xray-policy-*.json")
		if err != nil {
			return err
		}
		// Keep the os.File reachable until exec; its finalizer must not close the inherited descriptor.
		defer f.Close()
		// The node owns process lifetime; this file contains that process's exact config.
		if _, err = f.Write(patched); err != nil {
			f.Close()
			os.Remove(f.Name())
			return err
		}
		// Inherit an unlinked private config descriptor: no files accumulate on restart.
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETFD, 0); errno != 0 {
			f.Close()
			os.Remove(f.Name())
			return errno
		}
		if err = os.Remove(f.Name()); err != nil {
			f.Close()
			return err
		}
		args[configIndex] = fmt.Sprintf("/proc/self/fd/%d", f.Fd())
		args = append(args, "-format", "json")
		fmt.Fprintln(os.Stderr, "O3 protocol policy applied: bittorrent -> blackhole")
	} else {
		allowed := false
		for _, arg := range args {
			if arg == "version" || arg == "-version" || arg == "help" || arg == "-h" || arg == "--help" || arg == "uuid" || arg == "x25519" {
				allowed = true
			}
		}
		if !allowed {
			return fmt.Errorf("refusing Xray startup without explicit protected config")
		}
	}
	// Moving the executable must not move Xray's implicit geoip/geosite asset root.
	if os.Getenv("XRAY_LOCATION_ASSET") == "" {
		original, err := filepath.Abs(os.Args[0])
		if err != nil {
			return err
		}
		assetDir := filepath.Dir(original)
		if _, err := os.Stat(filepath.Join(assetDir, "geoip.dat")); err != nil {
			if _, err := os.Stat("/usr/local/share/xray/geoip.dat"); err == nil {
				assetDir = "/usr/local/share/xray"
			}
		}
		if err := os.Setenv("XRAY_LOCATION_ASSET", assetDir); err != nil {
			return err
		}
	}
	return syscall.Exec(realBinary, append([]string{filepath.Base(realBinary)}, args...), os.Environ())
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "O3 Xray policy:", err)
		os.Exit(1)
	}
}

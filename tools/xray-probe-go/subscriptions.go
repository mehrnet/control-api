package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type subscriptionRow struct {
	Config       inputConfig
	DisplayState string
	IgnoreReason string
	Status       string
	Error        string
}

func shortHash(value string, length int) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:length]
}

func decodeBase64(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	encodings := []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	}
	var last error
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(value)
		if err == nil {
			return decoded, nil
		}
		last = err
	}
	return nil, last
}

func decodeSubscription(payload []byte) []string {
	text := strings.TrimSpace(strings.TrimPrefix(string(payload), "\ufeff"))
	if !strings.Contains(text, "://") {
		if decoded, err := decodeBase64(strings.Join(strings.Fields(text), "")); err == nil {
			text = string(decoded)
		}
	}
	rows := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "://") {
			rows = append(rows, line)
		}
	}
	return rows
}

func endpointIgnoreReason(host string) string {
	value := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if value == "" || value == "localhost" || value == "localhost.localdomain" {
		return "local_endpoint"
	}
	if value == "always.update.please" || strings.HasSuffix(value, ".always.update.please") {
		return "placeholder_endpoint"
	}
	if address := net.ParseIP(value); address != nil && address.IsLoopback() {
		return "loopback_endpoint"
	}
	return ""
}

func first(query url.Values, key, fallback string) string {
	if value := query.Get(key); value != "" {
		return value
	}
	return fallback
}

func streamSettings(query url.Values) map[string]any {
	network := strings.ToLower(first(query, "type", "tcp"))
	security := strings.ToLower(first(query, "security", "none"))
	host := query.Get("host")
	path, _ := url.QueryUnescape(first(query, "path", "/"))
	if path == "" {
		path = "/"
	}
	settings := map[string]any{"network": network, "security": security}
	switch network {
	case "ws":
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		settings["wsSettings"] = map[string]any{"path": path, "headers": headers}
	case "xhttp", "splithttp":
		xhttp := map[string]any{"path": path}
		if host != "" {
			xhttp["host"] = host
		}
		if mode := query.Get("mode"); mode != "" {
			xhttp["mode"] = mode
		}
		if extra := query.Get("extra"); extra != "" {
			var value any
			if json.Unmarshal([]byte(extra), &value) == nil {
				xhttp["extra"] = value
			}
		}
		settings["network"] = "xhttp"
		settings["xhttpSettings"] = xhttp
	case "grpc":
		serviceName := query.Get("serviceName")
		if serviceName == "" {
			serviceName = strings.TrimPrefix(path, "/")
		}
		settings["grpcSettings"] = map[string]any{
			"serviceName": serviceName, "multiMode": query.Get("mode") == "multi",
		}
	case "httpupgrade":
		settings["httpupgradeSettings"] = map[string]any{"path": path, "host": host}
	case "tcp":
		settings["tcpSettings"] = map[string]any{
			"header": map[string]any{"type": first(query, "headerType", "none")},
		}
	}
	sni := first(query, "sni", first(query, "serverName", host))
	fingerprint := first(query, "fp", "chrome")
	if security == "tls" {
		tlsSettings := map[string]any{
			"serverName": sni, "fingerprint": fingerprint,
			"allowInsecure": query.Get("allowInsecure") == "1" || query.Get("allowInsecure") == "true",
		}
		if alpn := query.Get("alpn"); alpn != "" {
			tlsSettings["alpn"] = strings.Split(alpn, ",")
		}
		settings["tlsSettings"] = tlsSettings
	} else if security == "reality" {
		spiderX, _ := url.QueryUnescape(first(query, "spx", "/"))
		settings["realitySettings"] = map[string]any{
			"serverName": sni, "fingerprint": fingerprint,
			"publicKey": query.Get("pbk"), "shortId": query.Get("sid"),
			"spiderX": spiderX,
		}
	}
	return settings
}

func ignoredRow(raw, protocol, remark, reason string, parsed *url.URL) subscriptionRow {
	config := inputConfig{
		ConfigID: shortHash(raw, 16), ConnectionID: shortHash(strings.Split(raw, "#")[0], 16),
		Remark: remark, Protocol: protocol,
	}
	if parsed != nil {
		config.EndpointHost = parsed.Hostname()
		config.EndpointPort, _ = strconv.Atoi(parsed.Port())
		query := parsed.Query()
		config.Transport = strings.ToLower(query.Get("type"))
		config.Security = strings.ToLower(query.Get("security"))
	}
	return subscriptionRow{
		Config: config, DisplayState: "ignored", IgnoreReason: reason, Status: "ignored",
	}
}

func parseShareLink(raw string, includeIgnored bool) (subscriptionRow, bool) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil {
		if includeIgnored {
			return ignoredRow(raw, strings.ToLower(strings.Split(raw, "://")[0]), "", "invalid_configuration", nil), true
		}
		return subscriptionRow{}, false
	}
	protocol := strings.ToLower(parsed.Scheme)
	remark, _ := url.PathUnescape(parsed.Fragment)
	connectionID := shortHash(strings.Split(raw, "#")[0], 16)
	configID := shortHash(raw, 16)
	var host string
	var port int
	var outbound map[string]any

	switch protocol {
	case "vmess":
		encoded := strings.Split(strings.TrimPrefix(raw, "vmess://"), "#")[0]
		decoded, decodeErr := decodeBase64(encoded)
		var payload map[string]any
		if decodeErr != nil || json.Unmarshal(decoded, &payload) != nil {
			if includeIgnored {
				return ignoredRow(raw, protocol, remark, "invalid_configuration", parsed), true
			}
			return subscriptionRow{}, false
		}
		host = fmt.Sprint(payload["add"])
		port, _ = strconv.Atoi(fmt.Sprint(payload["port"]))
		query := url.Values{}
		query.Set("type", valueOr(payload["net"], "tcp"))
		query.Set("security", valueOr(payload["tls"], "none"))
		for source, target := range map[string]string{
			"sni": "sni", "host": "host", "path": "path", "fp": "fp", "alpn": "alpn",
		} {
			if value := fmt.Sprint(payload[source]); value != "<nil>" {
				query.Set(target, value)
			}
		}
		aid, _ := strconv.Atoi(fmt.Sprint(payload["aid"]))
		outbound = map[string]any{
			"protocol": "vmess",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": host, "port": port, "users": []any{map[string]any{
					"id": fmt.Sprint(payload["id"]), "alterId": aid,
					"security": valueOr(payload["scy"], "auto"),
				}},
			}}},
			"streamSettings": streamSettings(query),
		}
		canonical := map[string]any{}
		for key, value := range payload {
			if key != "ps" {
				canonical[key] = value
			}
		}
		if encodedCanonical, marshalErr := json.Marshal(canonical); marshalErr == nil {
			connectionID = shortHash("vmess:"+string(encodedCanonical), 16)
		}
		if remark == "" {
			remark = fmt.Sprint(payload["ps"])
		}
	case "vless", "trojan":
		host = parsed.Hostname()
		port = 443
		if value, parseErr := strconv.Atoi(parsed.Port()); parseErr == nil {
			port = value
		}
		if host == "" {
			return ignoredOrFalse(raw, protocol, remark, includeIgnored, parsed)
		}
		query := parsed.Query()
		if protocol == "vless" {
			user := map[string]any{
				"id": parsed.User.Username(), "encryption": first(query, "encryption", "none"),
			}
			if flow := query.Get("flow"); flow != "" {
				user["flow"] = flow
			}
			outbound = map[string]any{
				"protocol": protocol,
				"settings": map[string]any{"vnext": []any{map[string]any{
					"address": host, "port": port, "users": []any{user},
				}}},
				"streamSettings": streamSettings(query),
			}
		} else {
			outbound = map[string]any{
				"protocol": protocol,
				"settings": map[string]any{"servers": []any{map[string]any{
					"address": host, "port": port, "password": parsed.User.Username(),
				}}},
				"streamSettings": streamSettings(query),
			}
		}
	case "ss":
		value := strings.Split(strings.TrimPrefix(raw, "ss://"), "#")[0]
		value = strings.Split(value, "?")[0]
		if !strings.Contains(value, "@") {
			decoded, decodeErr := decodeBase64(value)
			if decodeErr != nil {
				return ignoredOrFalse(raw, protocol, remark, includeIgnored, parsed)
			}
			value = string(decoded)
		}
		parts := strings.SplitN(value, "@", 2)
		if len(parts) != 2 {
			return ignoredOrFalse(raw, protocol, remark, includeIgnored, parsed)
		}
		credentials := parts[0]
		if !strings.Contains(credentials, ":") {
			decoded, decodeErr := decodeBase64(credentials)
			if decodeErr != nil {
				return ignoredOrFalse(raw, protocol, remark, includeIgnored, parsed)
			}
			credentials = string(decoded)
		}
		credentialParts := strings.SplitN(credentials, ":", 2)
		endpoint, parseErr := url.Parse("//" + parts[1])
		if len(credentialParts) != 2 || parseErr != nil {
			return ignoredOrFalse(raw, protocol, remark, includeIgnored, parsed)
		}
		host = endpoint.Hostname()
		port = 8388
		if value, portErr := strconv.Atoi(endpoint.Port()); portErr == nil {
			port = value
		}
		password, _ := url.QueryUnescape(credentialParts[1])
		outbound = map[string]any{
			"protocol": "shadowsocks",
			"settings": map[string]any{"servers": []any{map[string]any{
				"address": host, "port": port, "method": credentialParts[0], "password": password,
			}}},
		}
	default:
		if includeIgnored {
			return ignoredRow(raw, protocol, remark, "unsupported_protocol", parsed), true
		}
		return subscriptionRow{}, false
	}

	stream, _ := outbound["streamSettings"].(map[string]any)
	transport := strings.ToLower(fmt.Sprint(stream["network"]))
	security := strings.ToLower(fmt.Sprint(stream["security"]))
	if transport == "<nil>" {
		transport = ""
	}
	if security == "<nil>" {
		security = ""
	}
	config := inputConfig{
		ConfigID: configID, ConnectionID: connectionID, Remark: remark,
		Protocol: protocol, Transport: transport, Security: security,
		EndpointHost: host, EndpointPort: port,
	}
	if reason := endpointIgnoreReason(host); reason != "" {
		if includeIgnored {
			row := subscriptionRow{Config: config, DisplayState: "ignored", IgnoreReason: reason, Status: "ignored"}
			return row, true
		}
		return subscriptionRow{}, false
	}
	outbound["tag"] = "out-" + connectionID
	encodedOutbound, marshalErr := json.Marshal(outbound)
	if marshalErr != nil {
		return ignoredOrFalse(raw, protocol, remark, includeIgnored, parsed)
	}
	config.Outbound = encodedOutbound
	return subscriptionRow{Config: config}, true
}

func ignoredOrFalse(raw, protocol, remark string, include bool, parsed *url.URL) (subscriptionRow, bool) {
	if include {
		return ignoredRow(raw, protocol, remark, "invalid_configuration", parsed), true
	}
	return subscriptionRow{}, false
}

func valueOr(value any, fallback string) string {
	text := fmt.Sprint(value)
	if text == "" || text == "<nil>" {
		return fallback
	}
	return text
}

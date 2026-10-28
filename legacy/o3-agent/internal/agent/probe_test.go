package agent

import (
	"encoding/json"
	"net"
	"testing"
)

func TestProbeEndpoint(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.Close()
		}
	}()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	service, err := New(Config{NodeID: "relay1", Role: "relay", Token: "secret", StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	body := probeRequest{JobID: "job-1", Samples: 3, Targets: []probeTarget{{ID: "sv1", Address: "127.0.0.1", Port: port}}}
	w := request(t, service.Handler(), "POST", "/v1/probes", "secret", body)
	if w.Code != 200 {
		t.Fatalf("probe=%d %s", w.Code, w.Body.String())
	}
	var response probeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Results) != 1 || response.Results[0].Received != 3 || response.Results[0].LossPct != 0 {
		t.Fatalf("unexpected response: %+v", response)
	}
}

func TestProbeValidation(t *testing.T) {
	service, err := New(Config{NodeID: "relay1", Role: "relay", Token: "secret", StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	w := request(t, service.Handler(), "POST", "/v1/probes", "secret", probeRequest{JobID: "job-1"})
	if w.Code != 400 {
		t.Fatalf("expected validation failure, got %d", w.Code)
	}
}

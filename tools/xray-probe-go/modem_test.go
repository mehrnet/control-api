package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCollectAlcatelModemStatus(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/jrd/webapi" {
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
		if request.Header.Get("_TclRequestVerificationKey") != "read-key" {
			t.Fatal("missing modem request key")
		}
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"jsonrpc":"2.0","result":{"NetworkName":"IR-TCI","SignalStrength":2,"chg_state":1,"bat_cap":100,"curr_num":1},"id":"o3"}`))
	}))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.Start()
	defer server.Close()

	result := collectAlcatelModemStatus(server.URL, "read-key")
	if result["available"] != true || result["battery_percent"] != float64(100) {
		t.Fatalf("unexpected status: %#v", result)
	}
	if result["operator"] != "IR-TCI" || result["signal_strength"] != float64(2) {
		t.Fatalf("unexpected radio state: %#v", result)
	}
}

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBulkUsesOfficialThreeXUIAPI(t *testing.T) {
	var path, authorization string
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		path = request.URL.Path
		authorization = request.Header.Get("Authorization")
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(response).Encode(map[string]any{"success": true})
	}))
	defer server.Close()
	client := apiClient{baseURL: server.URL, token: "secret", client: server.Client()}
	if err := client.bulk(context.Background(), "attach", []string{"a", "b"}, []int64{31, 42}); err != nil {
		t.Fatal(err)
	}
	if path != "/panel/api/clients/bulkAttach" {
		t.Fatalf("path = %q", path)
	}
	if authorization != "Bearer secret" {
		t.Fatalf("authorization = %q", authorization)
	}
	if len(body["emails"].([]any)) != 2 || len(body["inboundIds"].([]any)) != 2 {
		t.Fatalf("unexpected body: %#v", body)
	}
}

func TestBulkRejectsUnknownOperation(t *testing.T) {
	client := apiClient{baseURL: "http://unused", token: "secret", client: http.DefaultClient}
	if err := client.bulk(context.Background(), "replace", []string{"a"}, []int64{31}); err == nil {
		t.Fatal("expected unsupported operation error")
	}
}

func TestLoadConfigRequiresCredentials(t *testing.T) {
	t.Setenv("O3_XUI_DATABASE_URL", "")
	t.Setenv("O3_XUI_PANEL_URL", "")
	t.Setenv("O3_XUI_API_TOKEN", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected missing configuration error")
	}
}

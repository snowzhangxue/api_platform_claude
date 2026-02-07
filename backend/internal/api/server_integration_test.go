package api_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vendor-api-platform/backend/internal/api"
	"vendor-api-platform/backend/internal/config"
	"vendor-api-platform/backend/internal/db"
	"vendor-api-platform/backend/internal/store"
)

func TestIntegration_ClientVendorTokenLifecycle(t *testing.T) {
	baseURL := setupIntegrationServer(t)

	registerResp := struct {
		Token string `json:"token"`
		User  struct {
			ID int64 `json:"id"`
		} `json:"user"`
	}{}

	status, body := doJSONRequest(t, baseURL, http.MethodPost, "/api/auth/register-client", "", map[string]any{
		"clientName": "Integration Client",
		"adminName":  "Integration Admin",
		"email":      "integration-admin@example.com",
		"password":   "StrongPass!123",
	})
	if status != http.StatusCreated {
		t.Fatalf("register expected %d got %d: %s", http.StatusCreated, status, string(body))
	}
	mustUnmarshal(t, body, &registerResp)
	if registerResp.Token == "" {
		t.Fatal("expected auth token")
	}

	vendorResp := struct {
		ID int64 `json:"id"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodPost, "/api/vendors", registerResp.Token, map[string]any{
		"name":        "Integration Vendor",
		"externalKey": "integration-vendor",
	})
	if status != http.StatusCreated {
		t.Fatalf("create vendor expected %d got %d: %s", http.StatusCreated, status, string(body))
	}
	mustUnmarshal(t, body, &vendorResp)

	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/vendors/%d/users", vendorResp.ID), registerResp.Token, map[string]any{
		"role":     "vendor_admin",
		"name":     "Vendor Ops",
		"email":    "vendor-ops@example.com",
		"password": "StrongPass!123",
	})
	if status != http.StatusCreated {
		t.Fatalf("create vendor user expected %d got %d: %s", http.StatusCreated, status, string(body))
	}

	createTokenResp := struct {
		Token struct {
			ID int64 `json:"id"`
		} `json:"token"`
		RawToken string `json:"rawToken"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/vendors/%d/tokens", vendorResp.ID), registerResp.Token, map[string]any{
		"name":               "Integration Orders Token",
		"rateLimitPerMinute": 50,
		"burstLimit":         10,
		"permissions": []map[string]any{
			{"endpoint": "/orders", "method": "GET", "canAccess": true},
			{"endpoint": "/orders", "method": "POST", "canAccess": true},
			{"endpoint": "/orders", "method": "DELETE", "canAccess": false},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create token expected %d got %d: %s", http.StatusCreated, status, string(body))
	}
	mustUnmarshal(t, body, &createTokenResp)
	if createTokenResp.RawToken == "" || createTokenResp.Token.ID == 0 {
		t.Fatal("expected raw token and token id")
	}

	runtimeAllowedResp := struct {
		Allowed bool `json:"allowed"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodPost, "/api/runtime/check", "", map[string]any{
		"token":    createTokenResp.RawToken,
		"endpoint": "/orders",
		"method":   "GET",
	})
	if status != http.StatusOK {
		t.Fatalf("runtime allow expected %d got %d: %s", http.StatusOK, status, string(body))
	}
	mustUnmarshal(t, body, &runtimeAllowedResp)
	if !runtimeAllowedResp.Allowed {
		t.Fatal("expected runtime allow=true")
	}

	runtimeDeniedResp := struct {
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodPost, "/api/runtime/check", "", map[string]any{
		"token":    createTokenResp.RawToken,
		"endpoint": "/orders",
		"method":   "DELETE",
	})
	if status != http.StatusForbidden {
		t.Fatalf("runtime deny expected %d got %d: %s", http.StatusForbidden, status, string(body))
	}
	mustUnmarshal(t, body, &runtimeDeniedResp)
	if runtimeDeniedResp.Allowed || runtimeDeniedResp.Reason != "permission denied" {
		t.Fatalf("expected permission denied, got: %+v", runtimeDeniedResp)
	}

	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/tokens/%d/usage", createTokenResp.Token.ID), registerResp.Token, map[string]any{
		"endpoint":   "/orders",
		"method":     "GET",
		"statusCode": 200,
		"latencyMs":  40,
	})
	if status != http.StatusCreated {
		t.Fatalf("record usage expected %d got %d: %s", http.StatusCreated, status, string(body))
	}

	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/tokens/%d/usage", createTokenResp.Token.ID), registerResp.Token, map[string]any{
		"endpoint":     "/orders",
		"method":       "POST",
		"statusCode":   500,
		"latencyMs":    68,
		"errorMessage": "upstream timeout",
	})
	if status != http.StatusCreated {
		t.Fatalf("record error usage expected %d got %d: %s", http.StatusCreated, status, string(body))
	}

	statsResp := struct {
		TotalRequests int64 `json:"totalRequests"`
		ErrorRequests int64 `json:"errorRequests"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodGet, fmt.Sprintf("/api/tokens/%d/stats", createTokenResp.Token.ID), registerResp.Token, nil)
	if status != http.StatusOK {
		t.Fatalf("stats expected %d got %d: %s", http.StatusOK, status, string(body))
	}
	mustUnmarshal(t, body, &statsResp)
	if statsResp.TotalRequests < 2 || statsResp.ErrorRequests < 1 {
		t.Fatalf("unexpected stats: %+v", statsResp)
	}
}

func TestIntegration_TokenRateLimitEnforced(t *testing.T) {
	baseURL := setupIntegrationServer(t)

	registerResp := struct {
		Token string `json:"token"`
	}{}

	status, body := doJSONRequest(t, baseURL, http.MethodPost, "/api/auth/register-client", "", map[string]any{
		"clientName": "Rate Limited Client",
		"adminName":  "Rate Admin",
		"email":      "rate-admin@example.com",
		"password":   "StrongPass!123",
	})
	if status != http.StatusCreated {
		t.Fatalf("register expected %d got %d: %s", http.StatusCreated, status, string(body))
	}
	mustUnmarshal(t, body, &registerResp)

	vendorResp := struct {
		ID int64 `json:"id"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodPost, "/api/vendors", registerResp.Token, map[string]any{
		"name":        "Rate Vendor",
		"externalKey": "rate-vendor",
	})
	if status != http.StatusCreated {
		t.Fatalf("create vendor expected %d got %d: %s", http.StatusCreated, status, string(body))
	}
	mustUnmarshal(t, body, &vendorResp)

	createTokenResp := struct {
		Token struct {
			ID int64 `json:"id"`
		} `json:"token"`
	}{}
	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/vendors/%d/tokens", vendorResp.ID), registerResp.Token, map[string]any{
		"name":               "Rate 1 Token",
		"rateLimitPerMinute": 1,
		"burstLimit":         5,
		"permissions": []map[string]any{
			{"endpoint": "/orders", "method": "GET", "canAccess": true},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create token expected %d got %d: %s", http.StatusCreated, status, string(body))
	}
	mustUnmarshal(t, body, &createTokenResp)

	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/tokens/%d/usage", createTokenResp.Token.ID), registerResp.Token, map[string]any{
		"endpoint":   "/orders",
		"method":     "GET",
		"statusCode": 200,
		"latencyMs":  20,
	})
	if status != http.StatusCreated {
		t.Fatalf("first usage expected %d got %d: %s", http.StatusCreated, status, string(body))
	}

	status, body = doJSONRequest(t, baseURL, http.MethodPost, fmt.Sprintf("/api/tokens/%d/usage", createTokenResp.Token.ID), registerResp.Token, map[string]any{
		"endpoint":   "/orders",
		"method":     "GET",
		"statusCode": 200,
		"latencyMs":  20,
	})
	if status != http.StatusTooManyRequests {
		t.Fatalf("second usage expected %d got %d: %s", http.StatusTooManyRequests, status, string(body))
	}

	status, body = doJSONRequest(t, baseURL, http.MethodGet, fmt.Sprintf("/api/tokens/%d/stats", createTokenResp.Token.ID), registerResp.Token, nil)
	if status != http.StatusOK {
		t.Fatalf("stats expected %d got %d: %s", http.StatusOK, status, string(body))
	}

	statsResp := struct {
		TotalRequests int64 `json:"totalRequests"`
	}{}
	mustUnmarshal(t, body, &statsResp)
	if statsResp.TotalRequests < 2 {
		t.Fatalf("expected rate-limit event persisted in usage table, got %+v", statsResp)
	}
}

func setupIntegrationServer(t *testing.T) string {
	t.Helper()

	dsn := os.Getenv("INTEGRATION_TEST_DSN")
	if dsn == "" {
		t.Skip("set INTEGRATION_TEST_DSN to run integration tests")
	}

	database, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}

	resetTestSchema(t, database)

	cfg := config.Config{
		JWTSecret:  "integration-secret",
		CORSOrigin: "http://localhost:5173",
	}

	s := api.New(cfg, store.New(database))
	testServer := httptest.NewServer(s.Handler())

	t.Cleanup(func() {
		testServer.Close()
		_ = database.Close()
	})

	return testServer.URL
}

func resetTestSchema(t *testing.T, database *sql.DB) {
	t.Helper()

	dropStatements := []string{
		"SET FOREIGN_KEY_CHECKS = 0",
		"DROP TABLE IF EXISTS token_usage_events",
		"DROP TABLE IF EXISTS token_endpoint_permissions",
		"DROP TABLE IF EXISTS api_tokens",
		"DROP TABLE IF EXISTS users",
		"DROP TABLE IF EXISTS vendors",
		"DROP TABLE IF EXISTS clients",
		"SET FOREIGN_KEY_CHECKS = 1",
	}

	for _, stmt := range dropStatements {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("exec drop statement %q: %v", stmt, err)
		}
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not resolve caller path")
	}

	migrationPath := filepath.Join(filepath.Dir(file), "..", "..", "migrations", "001_init.sql")
	contents, err := os.ReadFile(migrationPath)
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}

	cleaned := stripCommentLines(string(contents))
	statements := strings.Split(cleaned, ";")
	for _, statement := range statements {
		stmt := strings.TrimSpace(statement)
		if stmt == "" {
			continue
		}
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("exec migration statement failed: %v\nstatement: %s", err, stmt)
		}
	}
}

func stripCommentLines(input string) string {
	lines := strings.Split(input, "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.Join(filtered, "\n")
}

func doJSONRequest(t *testing.T, baseURL, method, path, bearerToken string, payload any) (int, []byte) {
	t.Helper()

	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		bodyReader = bytes.NewBuffer(raw)
	}

	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	return resp.StatusCode, body
}

func mustUnmarshal(t *testing.T, payload []byte, out any) {
	t.Helper()
	if err := json.Unmarshal(payload, out); err != nil {
		t.Fatalf("unmarshal response: %v; payload=%s", err, string(payload))
	}
}

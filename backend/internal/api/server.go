package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vendor-api-platform/backend/internal/auth"
	"vendor-api-platform/backend/internal/config"
	"vendor-api-platform/backend/internal/store"
)

type Server struct {
	cfg   config.Config
	store *store.Store
	mux   *http.ServeMux
}

func New(cfg config.Config, st *store.Store) *Server {
	s := &Server{cfg: cfg, store: st, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withCORS(s.mux)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "time": time.Now().UTC()})
	})

	s.mux.HandleFunc("POST /api/auth/register-client", s.handleRegisterClient)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/runtime/check", s.handleRuntimeCheck)

	protected := auth.AuthMiddleware(s.cfg.JWTSecret, http.HandlerFunc(s.handleProtected))
	s.mux.Handle("/api/", protected)
}

func (s *Server) handleProtected(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/api/me":
		s.handleMe(w, r)
	case path == "/api/vendors" && r.Method == http.MethodGet:
		s.handleListVendors(w, r)
	case path == "/api/vendors" && r.Method == http.MethodPost:
		s.handleCreateVendor(w, r)
	case strings.HasPrefix(path, "/api/vendors/") && strings.HasSuffix(path, "/users") && r.Method == http.MethodGet:
		s.handleListVendorUsers(w, r)
	case strings.HasPrefix(path, "/api/vendors/") && strings.HasSuffix(path, "/users") && r.Method == http.MethodPost:
		s.handleCreateVendorUser(w, r)
	case strings.HasPrefix(path, "/api/vendors/") && strings.HasSuffix(path, "/tokens") && r.Method == http.MethodGet:
		s.handleListTokens(w, r)
	case strings.HasPrefix(path, "/api/vendors/") && strings.HasSuffix(path, "/tokens") && r.Method == http.MethodPost:
		s.handleCreateToken(w, r)
	case strings.HasPrefix(path, "/api/tokens/") && strings.HasSuffix(path, "/permissions") && r.Method == http.MethodPut:
		s.handleUpdatePermissions(w, r)
	case strings.HasPrefix(path, "/api/tokens/") && strings.HasSuffix(path, "/rate-limit") && r.Method == http.MethodPut:
		s.handleUpdateRateLimit(w, r)
	case strings.HasPrefix(path, "/api/tokens/") && strings.HasSuffix(path, "/usage") && r.Method == http.MethodPost:
		s.handleRecordUsage(w, r)
	case strings.HasPrefix(path, "/api/tokens/") && strings.HasSuffix(path, "/stats") && r.Method == http.MethodGet:
		s.handleTokenStats(w, r)
	default:
		writeError(w, http.StatusNotFound, "route not found")
	}
}

func (s *Server) handleRegisterClient(w http.ResponseWriter, r *http.Request) {
	type req struct {
		ClientName string `json:"clientName"`
		AdminName  string `json:"adminName"`
		Email      string `json:"email"`
		Password   string `json:"password"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.ClientName == "" || body.AdminName == "" || body.Email == "" || len(body.Password) < 8 {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}

	user, err := s.store.CreateClientWithAdmin(r.Context(), body.ClientName, body.AdminName, body.Email, body.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("failed to create client: %v", err))
		return
	}

	token, err := s.signUserToken(user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign token")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "user": user})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	type req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := s.store.Authenticate(r.Context(), body.Email, body.Password)
	if err != nil {
		if errors.Is(err, store.ErrInvalidPassword) {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if errors.Is(err, store.ErrForbidden) {
			writeError(w, http.StatusForbidden, "user is disabled")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	token, err := s.signUserToken(user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": user})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing claims")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) handleListVendors(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	vendors, err := s.store.ListVendorsForUser(r.Context(), user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, vendors)
}

func (s *Server) handleCreateVendor(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if user.Role != "client_admin" {
		writeError(w, http.StatusForbidden, "only client admins can create vendors")
		return
	}

	type req struct {
		Name        string `json:"name"`
		ExternalKey string `json:"externalKey"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	vendor, err := s.store.CreateVendor(r.Context(), user.ClientID, body.Name, body.ExternalKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, vendor)
}

func (s *Server) handleListVendorUsers(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	vendorID, err := vendorIDFromPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid vendor id")
		return
	}

	users, err := s.store.ListVendorUsers(r.Context(), user, vendorID)
	if err != nil {
		s.handleStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateVendorUser(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if user.Role != "client_admin" {
		writeError(w, http.StatusForbidden, "only client admins can create vendor users")
		return
	}
	vendorID, err := vendorIDFromPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid vendor id")
		return
	}

	type req struct {
		Role     string `json:"role"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Name == "" || body.Email == "" || body.Password == "" {
		writeError(w, http.StatusBadRequest, "name, email and password are required")
		return
	}

	created, err := s.store.CreateVendorUser(r.Context(), user.ClientID, vendorID, body.Role, body.Name, body.Email, body.Password)
	if err != nil {
		s.handleStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	vendorID, err := vendorIDFromPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid vendor id")
		return
	}

	tokens, err := s.store.ListTokensForVendor(r.Context(), user, vendorID)
	if err != nil {
		s.handleStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if user.Role == "vendor_viewer" {
		writeError(w, http.StatusForbidden, "vendor viewers cannot create tokens")
		return
	}

	vendorID, err := vendorIDFromPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid vendor id")
		return
	}

	type req struct {
		Name               string                  `json:"name"`
		RateLimitPerMinute int                     `json:"rateLimitPerMinute"`
		BurstLimit         int                     `json:"burstLimit"`
		ExpiresAt          *time.Time              `json:"expiresAt"`
		Permissions        []store.TokenPermission `json:"permissions"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "token name is required")
		return
	}

	token, rawToken, err := s.store.CreateTokenWithPermissions(
		r.Context(),
		user,
		vendorID,
		body.Name,
		body.RateLimitPerMinute,
		body.BurstLimit,
		body.ExpiresAt,
		body.Permissions,
	)
	if err != nil {
		s.handleStoreError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"token":    token,
		"rawToken": rawToken,
	})
}

func (s *Server) handleUpdatePermissions(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if user.Role == "vendor_viewer" {
		writeError(w, http.StatusForbidden, "vendor viewers cannot edit permissions")
		return
	}
	tokenID, err := tokenIDFromPath(r.URL.Path, "permissions")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid token id")
		return
	}

	type req struct {
		Permissions []store.TokenPermission `json:"permissions"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.UpdateTokenPermissions(r.Context(), user, tokenID, body.Permissions); err != nil {
		s.handleStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateRateLimit(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if user.Role == "vendor_viewer" {
		writeError(w, http.StatusForbidden, "vendor viewers cannot edit rate limits")
		return
	}
	tokenID, err := tokenIDFromPath(r.URL.Path, "rate-limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid token id")
		return
	}
	type req struct {
		RateLimitPerMinute int `json:"rateLimitPerMinute"`
		BurstLimit         int `json:"burstLimit"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.UpdateTokenRateLimits(r.Context(), user, tokenID, body.RateLimitPerMinute, body.BurstLimit); err != nil {
		s.handleStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRecordUsage(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if user.Role == "vendor_viewer" {
		writeError(w, http.StatusForbidden, "vendor viewers cannot record usage")
		return
	}
	tokenID, err := tokenIDFromPath(r.URL.Path, "usage")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid token id")
		return
	}

	var body store.TokenUsageInput
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.RecordUsage(r.Context(), user, tokenID, body); err != nil {
		if errors.Is(err, store.ErrRateLimit) {
			writeError(w, http.StatusTooManyRequests, "token exceeded rate limit")
			return
		}
		s.handleStoreError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"ok": true})
}

func (s *Server) handleTokenStats(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	tokenID, err := tokenIDFromPath(r.URL.Path, "stats")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid token id")
		return
	}

	from := time.Now().Add(-24 * time.Hour)
	to := time.Now()
	if v := r.URL.Query().Get("from"); v != "" {
		if parsed, err := time.Parse(time.RFC3339, v); err == nil {
			from = parsed
		}
	}
	if v := r.URL.Query().Get("to"); v != "" {
		if parsed, err := time.Parse(time.RFC3339, v); err == nil {
			to = parsed
		}
	}

	stats, err := s.store.GetTokenStats(r.Context(), user, tokenID, from, to)
	if err != nil {
		s.handleStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleRuntimeCheck(w http.ResponseWriter, r *http.Request) {
	type req struct {
		Token    string `json:"token"`
		Endpoint string `json:"endpoint"`
		Method   string `json:"method"`
	}
	var body req
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Token == "" {
		body.Token = r.Header.Get("X-API-Token")
	}
	if body.Token == "" {
		writeError(w, http.StatusBadRequest, "token is required")
		return
	}

	result, err := s.store.ValidateRuntimeToken(r.Context(), body.Token, body.Endpoint, body.Method)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	status := http.StatusOK
	if !result.Allowed {
		if result.Reason == "rate limit exceeded" || result.Reason == "burst limit exceeded" {
			status = http.StatusTooManyRequests
		} else {
			status = http.StatusForbidden
		}
	}
	writeJSON(w, status, result)
}

func (s *Server) currentUser(r *http.Request) (store.User, bool) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		return store.User{}, false
	}
	user, err := s.store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		return store.User{}, false
	}
	return user, true
}

func (s *Server) signUserToken(user store.User) (string, error) {
	claims := auth.Claims{
		UserID:   user.ID,
		ClientID: user.ClientID,
		VendorID: user.VendorID,
		Role:     user.Role,
		Exp:      time.Now().Add(24 * time.Hour).Unix(),
	}
	return auth.Sign(claims, s.cfg.JWTSecret)
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", s.cfg.CORSOrigin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Token")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func vendorIDFromPath(path string) (int64, error) {
	parts := strings.Split(path, "/")
	if len(parts) < 4 {
		return 0, fmt.Errorf("invalid path")
	}
	return strconv.ParseInt(parts[3], 10, 64)
}

func tokenIDFromPath(path, suffix string) (int64, error) {
	trimmed := strings.TrimSuffix(path, "/"+suffix)
	parts := strings.Split(trimmed, "/")
	if len(parts) < 4 {
		return 0, fmt.Errorf("invalid path")
	}
	return strconv.ParseInt(parts[3], 10, 64)
}

func decodeJSON(r *http.Request, out any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("invalid json payload")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

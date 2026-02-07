package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrForbidden       = errors.New("forbidden")
	ErrNotFound        = errors.New("not found")
	ErrRateLimit       = errors.New("rate limit exceeded")
	ErrPermission      = errors.New("token permission denied")
	ErrInvalidPassword = errors.New("invalid email or password")
)

type Store struct {
	db *sql.DB
}

type User struct {
	ID       int64  `json:"id"`
	ClientID int64  `json:"clientId"`
	VendorID *int64 `json:"vendorId,omitempty"`
	Role     string `json:"role"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Status   string `json:"status"`
}

type Vendor struct {
	ID          int64     `json:"id"`
	ClientID    int64     `json:"clientId"`
	Name        string    `json:"name"`
	ExternalKey string    `json:"externalKey"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"createdAt"`
}

type TokenPermission struct {
	Endpoint  string `json:"endpoint"`
	Method    string `json:"method"`
	CanAccess bool   `json:"canAccess"`
}

type APIToken struct {
	ID                 int64             `json:"id"`
	VendorID           int64             `json:"vendorId"`
	Name               string            `json:"name"`
	TokenPrefix        string            `json:"tokenPrefix"`
	TokenLast4         string            `json:"tokenLast4"`
	Status             string            `json:"status"`
	RateLimitPerMinute int               `json:"rateLimitPerMinute"`
	BurstLimit         int               `json:"burstLimit"`
	CreatedAt          time.Time         `json:"createdAt"`
	LastUsedAt         *time.Time        `json:"lastUsedAt,omitempty"`
	ExpiresAt          *time.Time        `json:"expiresAt,omitempty"`
	Permissions        []TokenPermission `json:"permissions,omitempty"`
}

type TokenUsageInput struct {
	Endpoint     string `json:"endpoint"`
	Method       string `json:"method"`
	StatusCode   int    `json:"statusCode"`
	LatencyMS    int    `json:"latencyMs"`
	ErrorMessage string `json:"errorMessage,omitempty"`
}

type TokenStats struct {
	TokenID             int64             `json:"tokenId"`
	TotalRequests       int64             `json:"totalRequests"`
	SuccessRequests     int64             `json:"successRequests"`
	ErrorRequests       int64             `json:"errorRequests"`
	AverageLatencyMS    float64           `json:"averageLatencyMs"`
	StatusBreakdown     []StatusBreakdown `json:"statusBreakdown"`
	RequestsLastMinute  int64             `json:"requestsLastMinute"`
	RequestsLastSecond  int64             `json:"requestsLastSecond"`
	RateLimitPerMinute  int               `json:"rateLimitPerMinute"`
	BurstLimit          int               `json:"burstLimit"`
	RemainingThisMinute int64             `json:"remainingThisMinute"`
	RemainingBurst      int64             `json:"remainingBurst"`
}

type StatusBreakdown struct {
	StatusCode int   `json:"statusCode"`
	Count      int64 `json:"count"`
}

type RuntimeCheckResult struct {
	TokenID             int64  `json:"tokenId"`
	Allowed             bool   `json:"allowed"`
	Reason              string `json:"reason,omitempty"`
	RateLimitPerMinute  int    `json:"rateLimitPerMinute"`
	BurstLimit          int    `json:"burstLimit"`
	RequestsLastMinute  int64  `json:"requestsLastMinute"`
	RequestsLastSecond  int64  `json:"requestsLastSecond"`
	RemainingThisMinute int64  `json:"remainingThisMinute"`
	RemainingBurst      int64  `json:"remainingBurst"`
}

func New(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) CreateClientWithAdmin(ctx context.Context, clientName, adminName, email, password string) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()

	clientRes, err := tx.ExecContext(ctx, `
		INSERT INTO clients (name)
		VALUES (?)
	`, clientName)
	if err != nil {
		return User{}, fmt.Errorf("create client: %w", err)
	}
	clientID, err := clientRes.LastInsertId()
	if err != nil {
		return User{}, err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}

	userRes, err := tx.ExecContext(ctx, `
		INSERT INTO users (client_id, role, name, email, password_hash, status)
		VALUES (?, 'client_admin', ?, ?, ?, 'active')
	`, clientID, adminName, strings.ToLower(email), string(hash))
	if err != nil {
		return User{}, fmt.Errorf("create admin user: %w", err)
	}
	userID, err := userRes.LastInsertId()
	if err != nil {
		return User{}, err
	}

	if err := tx.Commit(); err != nil {
		return User{}, err
	}

	return User{
		ID:       userID,
		ClientID: clientID,
		Role:     "client_admin",
		Name:     adminName,
		Email:    strings.ToLower(email),
		Status:   "active",
	}, nil
}

func (s *Store) Authenticate(ctx context.Context, email, password string) (User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, client_id, vendor_id, role, name, email, password_hash, status
		FROM users
		WHERE email = ?
	`, strings.ToLower(email))

	var user User
	var hash string
	if err := row.Scan(&user.ID, &user.ClientID, &user.VendorID, &user.Role, &user.Name, &user.Email, &hash, &user.Status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrInvalidPassword
		}
		return User{}, err
	}

	if user.Status != "active" {
		return User{}, ErrForbidden
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return User{}, ErrInvalidPassword
	}

	return user, nil
}

func (s *Store) GetUserByID(ctx context.Context, id int64) (User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, client_id, vendor_id, role, name, email, status
		FROM users
		WHERE id = ?
	`, id)

	var user User
	if err := row.Scan(&user.ID, &user.ClientID, &user.VendorID, &user.Role, &user.Name, &user.Email, &user.Status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return user, nil
}

func (s *Store) CreateVendor(ctx context.Context, clientID int64, name, externalKey string) (Vendor, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO vendors (client_id, name, external_key, status)
		VALUES (?, ?, ?, 'active')
	`, clientID, name, externalKey)
	if err != nil {
		return Vendor{}, fmt.Errorf("create vendor: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return Vendor{}, err
	}

	return s.GetVendor(ctx, id)
}

func (s *Store) GetVendor(ctx context.Context, vendorID int64) (Vendor, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, client_id, name, external_key, status, created_at
		FROM vendors
		WHERE id = ?
	`, vendorID)

	var v Vendor
	if err := row.Scan(&v.ID, &v.ClientID, &v.Name, &v.ExternalKey, &v.Status, &v.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Vendor{}, ErrNotFound
		}
		return Vendor{}, err
	}
	return v, nil
}

func (s *Store) ListVendorsForUser(ctx context.Context, user User) ([]Vendor, error) {
	query := `
		SELECT id, client_id, name, external_key, status, created_at
		FROM vendors
		WHERE client_id = ?
	`
	args := []any{user.ClientID}

	if user.VendorID != nil {
		query += " AND id = ?"
		args = append(args, *user.VendorID)
	}
	query += " ORDER BY created_at DESC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	vendors := make([]Vendor, 0)
	for rows.Next() {
		var v Vendor
		if err := rows.Scan(&v.ID, &v.ClientID, &v.Name, &v.ExternalKey, &v.Status, &v.CreatedAt); err != nil {
			return nil, err
		}
		vendors = append(vendors, v)
	}
	return vendors, rows.Err()
}

func (s *Store) EnsureVendorAccess(ctx context.Context, user User, vendorID int64) error {
	vendor, err := s.GetVendor(ctx, vendorID)
	if err != nil {
		return err
	}
	if vendor.ClientID != user.ClientID {
		return ErrForbidden
	}
	if user.VendorID != nil && *user.VendorID != vendorID {
		return ErrForbidden
	}
	return nil
}

func (s *Store) CreateVendorUser(ctx context.Context, clientID, vendorID int64, role, name, email, password string) (User, error) {
	if role != "vendor_admin" && role != "vendor_viewer" {
		return User{}, fmt.Errorf("invalid role")
	}

	vendor, err := s.GetVendor(ctx, vendorID)
	if err != nil {
		return User{}, err
	}
	if vendor.ClientID != clientID {
		return User{}, ErrForbidden
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (client_id, vendor_id, role, name, email, password_hash, status)
		VALUES (?, ?, ?, ?, ?, ?, 'active')
	`, clientID, vendorID, role, name, strings.ToLower(email), string(hash))
	if err != nil {
		return User{}, fmt.Errorf("create vendor user: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}

	return s.GetUserByID(ctx, id)
}

func (s *Store) ListVendorUsers(ctx context.Context, user User, vendorID int64) ([]User, error) {
	if err := s.EnsureVendorAccess(ctx, user, vendorID); err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, client_id, vendor_id, role, name, email, status
		FROM users
		WHERE vendor_id = ?
		ORDER BY created_at DESC
	`, vendorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.ClientID, &u.VendorID, &u.Role, &u.Name, &u.Email, &u.Status); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) CreateTokenWithPermissions(
	ctx context.Context,
	user User,
	vendorID int64,
	name string,
	rateLimitPerMinute int,
	burstLimit int,
	expiresAt *time.Time,
	permissions []TokenPermission,
) (APIToken, string, error) {
	if err := s.EnsureVendorAccess(ctx, user, vendorID); err != nil {
		return APIToken{}, "", err
	}

	if rateLimitPerMinute <= 0 {
		rateLimitPerMinute = 60
	}
	if burstLimit <= 0 {
		burstLimit = 10
	}
	if len(permissions) == 0 {
		permissions = []TokenPermission{{Endpoint: "*", Method: "*", CanAccess: true}}
	}

	rawToken, hash, prefix, last4, err := generateTokenMaterial()
	if err != nil {
		return APIToken{}, "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return APIToken{}, "", err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO api_tokens (
			vendor_id, name, token_hash, token_prefix, token_last4, status,
			rate_limit_per_minute, burst_limit, created_by_user_id, expires_at
		) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
	`, vendorID, name, hash, prefix, last4, rateLimitPerMinute, burstLimit, user.ID, expiresAt)
	if err != nil {
		return APIToken{}, "", fmt.Errorf("create token: %w", err)
	}
	tokenID, err := res.LastInsertId()
	if err != nil {
		return APIToken{}, "", err
	}

	for _, perm := range permissions {
		endpoint := normalizeEndpoint(perm.Endpoint)
		method := normalizeMethod(perm.Method)
		if endpoint == "" || method == "" {
			continue
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
			VALUES (?, ?, ?, ?)
		`, tokenID, endpoint, method, perm.CanAccess)
		if err != nil {
			return APIToken{}, "", fmt.Errorf("create permission: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return APIToken{}, "", err
	}

	token, err := s.GetToken(ctx, tokenID)
	if err != nil {
		return APIToken{}, "", err
	}
	return token, rawToken, nil
}

func (s *Store) GetToken(ctx context.Context, tokenID int64) (APIToken, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, vendor_id, name, token_prefix, token_last4, status,
			rate_limit_per_minute, burst_limit, created_at, last_used_at, expires_at
		FROM api_tokens
		WHERE id = ?
	`, tokenID)

	var token APIToken
	if err := row.Scan(
		&token.ID,
		&token.VendorID,
		&token.Name,
		&token.TokenPrefix,
		&token.TokenLast4,
		&token.Status,
		&token.RateLimitPerMinute,
		&token.BurstLimit,
		&token.CreatedAt,
		&token.LastUsedAt,
		&token.ExpiresAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return APIToken{}, ErrNotFound
		}
		return APIToken{}, err
	}

	perms, err := s.listPermissions(ctx, token.ID)
	if err != nil {
		return APIToken{}, err
	}
	token.Permissions = perms
	return token, nil
}

func (s *Store) ListTokensForVendor(ctx context.Context, user User, vendorID int64) ([]APIToken, error) {
	if err := s.EnsureVendorAccess(ctx, user, vendorID); err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, vendor_id, name, token_prefix, token_last4, status,
			rate_limit_per_minute, burst_limit, created_at, last_used_at, expires_at
		FROM api_tokens
		WHERE vendor_id = ?
		ORDER BY created_at DESC
	`, vendorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tokens := make([]APIToken, 0)
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(
			&t.ID,
			&t.VendorID,
			&t.Name,
			&t.TokenPrefix,
			&t.TokenLast4,
			&t.Status,
			&t.RateLimitPerMinute,
			&t.BurstLimit,
			&t.CreatedAt,
			&t.LastUsedAt,
			&t.ExpiresAt,
		); err != nil {
			return nil, err
		}
		perms, err := s.listPermissions(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		t.Permissions = perms
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (s *Store) UpdateTokenPermissions(ctx context.Context, user User, tokenID int64, permissions []TokenPermission) error {
	token, err := s.GetToken(ctx, tokenID)
	if err != nil {
		return err
	}
	if err := s.EnsureVendorAccess(ctx, user, token.VendorID); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM token_endpoint_permissions WHERE token_id = ?`, tokenID); err != nil {
		return err
	}

	for _, perm := range permissions {
		endpoint := normalizeEndpoint(perm.Endpoint)
		method := normalizeMethod(perm.Method)
		if endpoint == "" || method == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
			VALUES (?, ?, ?, ?)
		`, tokenID, endpoint, method, perm.CanAccess); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET updated_at = NOW() WHERE id = ?`, tokenID); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) UpdateTokenRateLimits(ctx context.Context, user User, tokenID int64, ratePerMinute, burstLimit int) error {
	token, err := s.GetToken(ctx, tokenID)
	if err != nil {
		return err
	}
	if err := s.EnsureVendorAccess(ctx, user, token.VendorID); err != nil {
		return err
	}
	if ratePerMinute < 1 {
		ratePerMinute = 1
	}
	if burstLimit < 1 {
		burstLimit = 1
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE api_tokens
		SET rate_limit_per_minute = ?, burst_limit = ?, updated_at = NOW()
		WHERE id = ?
	`, ratePerMinute, burstLimit, tokenID)
	return err
}

func (s *Store) RecordUsage(ctx context.Context, user User, tokenID int64, input TokenUsageInput) error {
	token, err := s.GetToken(ctx, tokenID)
	if err != nil {
		return err
	}
	if err := s.EnsureVendorAccess(ctx, user, token.VendorID); err != nil {
		return err
	}

	countLastMinute, err := s.countTokenRequestsLastMinute(ctx, tokenID)
	if err != nil {
		return err
	}
	if countLastMinute >= int64(token.RateLimitPerMinute) {
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
			VALUES (?, ?, ?, 429, 0, 'rate limit exceeded')
		`, tokenID, normalizeEndpoint(input.Endpoint), normalizeMethod(input.Method))
		return ErrRateLimit
	}
	countLastSecond, err := s.countTokenRequestsLastSecond(ctx, tokenID)
	if err != nil {
		return err
	}
	if countLastSecond >= int64(token.BurstLimit) {
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
			VALUES (?, ?, ?, 429, 0, 'burst limit exceeded')
		`, tokenID, normalizeEndpoint(input.Endpoint), normalizeMethod(input.Method))
		return ErrRateLimit
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
		VALUES (?, ?, ?, ?, ?, ?)
	`, tokenID, normalizeEndpoint(input.Endpoint), normalizeMethod(input.Method), input.StatusCode, input.LatencyMS, nullable(input.ErrorMessage))
	if err != nil {
		return err
	}

	_, err = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = NOW() WHERE id = ?`, tokenID)
	return err
}

func (s *Store) GetTokenStats(ctx context.Context, user User, tokenID int64, from, to time.Time) (TokenStats, error) {
	token, err := s.GetToken(ctx, tokenID)
	if err != nil {
		return TokenStats{}, err
	}
	if err := s.EnsureVendorAccess(ctx, user, token.VendorID); err != nil {
		return TokenStats{}, err
	}

	stats := TokenStats{TokenID: tokenID, RateLimitPerMinute: token.RateLimitPerMinute}
	stats.BurstLimit = token.BurstLimit

	row := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*) AS total_requests,
			SUM(CASE WHEN status_code BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS success_requests,
			SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS error_requests,
			COALESCE(AVG(latency_ms), 0)
		FROM token_usage_events
		WHERE token_id = ? AND occurred_at >= ? AND occurred_at <= ?
	`, tokenID, from, to)

	if err := row.Scan(&stats.TotalRequests, &stats.SuccessRequests, &stats.ErrorRequests, &stats.AverageLatencyMS); err != nil {
		return TokenStats{}, err
	}

	breakdownRows, err := s.db.QueryContext(ctx, `
		SELECT status_code, COUNT(*)
		FROM token_usage_events
		WHERE token_id = ? AND occurred_at >= ? AND occurred_at <= ?
		GROUP BY status_code
		ORDER BY status_code ASC
	`, tokenID, from, to)
	if err != nil {
		return TokenStats{}, err
	}
	defer breakdownRows.Close()

	stats.StatusBreakdown = make([]StatusBreakdown, 0)
	for breakdownRows.Next() {
		var b StatusBreakdown
		if err := breakdownRows.Scan(&b.StatusCode, &b.Count); err != nil {
			return TokenStats{}, err
		}
		stats.StatusBreakdown = append(stats.StatusBreakdown, b)
	}
	if err := breakdownRows.Err(); err != nil {
		return TokenStats{}, err
	}

	stats.RequestsLastMinute, err = s.countTokenRequestsLastMinute(ctx, tokenID)
	if err != nil {
		return TokenStats{}, err
	}
	stats.RequestsLastSecond, err = s.countTokenRequestsLastSecond(ctx, tokenID)
	if err != nil {
		return TokenStats{}, err
	}
	remaining := int64(token.RateLimitPerMinute) - stats.RequestsLastMinute
	if remaining < 0 {
		remaining = 0
	}
	stats.RemainingThisMinute = remaining
	remainingBurst := int64(token.BurstLimit) - stats.RequestsLastSecond
	if remainingBurst < 0 {
		remainingBurst = 0
	}
	stats.RemainingBurst = remainingBurst

	return stats, nil
}

func (s *Store) ValidateRuntimeToken(ctx context.Context, rawToken, endpoint, method string) (RuntimeCheckResult, error) {
	hash := sha256.Sum256([]byte(rawToken))
	hashHex := hex.EncodeToString(hash[:])

	row := s.db.QueryRowContext(ctx, `
		SELECT id, rate_limit_per_minute, burst_limit
		FROM api_tokens
		WHERE token_hash = ?
		  AND status = 'active'
		  AND (expires_at IS NULL OR expires_at > NOW())
	`, hashHex)

	var tokenID int64
	var rateLimit int
	var burstLimit int
	if err := row.Scan(&tokenID, &rateLimit, &burstLimit); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RuntimeCheckResult{Allowed: false, Reason: "token not found"}, nil
		}
		return RuntimeCheckResult{}, err
	}

	allowedPerm, err := s.tokenAllowsEndpoint(ctx, tokenID, normalizeEndpoint(endpoint), normalizeMethod(method))
	if err != nil {
		return RuntimeCheckResult{}, err
	}
	if !allowedPerm {
		count, _ := s.countTokenRequestsLastMinute(ctx, tokenID)
		secondCount, _ := s.countTokenRequestsLastSecond(ctx, tokenID)
		remaining := int64(rateLimit) - count
		if remaining < 0 {
			remaining = 0
		}
		remainingBurst := int64(burstLimit) - secondCount
		if remainingBurst < 0 {
			remainingBurst = 0
		}
		return RuntimeCheckResult{
			TokenID:             tokenID,
			Allowed:             false,
			Reason:              "permission denied",
			RateLimitPerMinute:  rateLimit,
			BurstLimit:          burstLimit,
			RequestsLastMinute:  count,
			RequestsLastSecond:  secondCount,
			RemainingThisMinute: remaining,
			RemainingBurst:      remainingBurst,
		}, nil
	}

	count, err := s.countTokenRequestsLastMinute(ctx, tokenID)
	if err != nil {
		return RuntimeCheckResult{}, err
	}
	remaining := int64(rateLimit) - count
	if remaining < 0 {
		remaining = 0
	}
	secondCount, err := s.countTokenRequestsLastSecond(ctx, tokenID)
	if err != nil {
		return RuntimeCheckResult{}, err
	}
	remainingBurst := int64(burstLimit) - secondCount
	if remainingBurst < 0 {
		remainingBurst = 0
	}

	if count >= int64(rateLimit) {
		return RuntimeCheckResult{
			TokenID:             tokenID,
			Allowed:             false,
			Reason:              "rate limit exceeded",
			RateLimitPerMinute:  rateLimit,
			BurstLimit:          burstLimit,
			RequestsLastMinute:  count,
			RequestsLastSecond:  secondCount,
			RemainingThisMinute: 0,
			RemainingBurst:      remainingBurst,
		}, nil
	}
	if secondCount >= int64(burstLimit) {
		return RuntimeCheckResult{
			TokenID:             tokenID,
			Allowed:             false,
			Reason:              "burst limit exceeded",
			RateLimitPerMinute:  rateLimit,
			BurstLimit:          burstLimit,
			RequestsLastMinute:  count,
			RequestsLastSecond:  secondCount,
			RemainingThisMinute: remaining,
			RemainingBurst:      0,
		}, nil
	}

	return RuntimeCheckResult{
		TokenID:             tokenID,
		Allowed:             true,
		RateLimitPerMinute:  rateLimit,
		BurstLimit:          burstLimit,
		RequestsLastMinute:  count,
		RequestsLastSecond:  secondCount,
		RemainingThisMinute: remaining,
		RemainingBurst:      remainingBurst,
	}, nil
}

func (s *Store) listPermissions(ctx context.Context, tokenID int64) ([]TokenPermission, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT endpoint, method, can_access
		FROM token_endpoint_permissions
		WHERE token_id = ?
		ORDER BY endpoint ASC, method ASC
	`, tokenID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	perms := make([]TokenPermission, 0)
	for rows.Next() {
		var p TokenPermission
		if err := rows.Scan(&p.Endpoint, &p.Method, &p.CanAccess); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

func (s *Store) countTokenRequestsLastMinute(ctx context.Context, tokenID int64) (int64, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM token_usage_events
		WHERE token_id = ? AND occurred_at >= (NOW() - INTERVAL 1 MINUTE)
	`, tokenID)
	var c int64
	if err := row.Scan(&c); err != nil {
		return 0, err
	}
	return c, nil
}

func (s *Store) countTokenRequestsLastSecond(ctx context.Context, tokenID int64) (int64, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM token_usage_events
		WHERE token_id = ? AND occurred_at >= (NOW() - INTERVAL 1 SECOND)
	`, tokenID)
	var c int64
	if err := row.Scan(&c); err != nil {
		return 0, err
	}
	return c, nil
}

func (s *Store) tokenAllowsEndpoint(ctx context.Context, tokenID int64, endpoint, method string) (bool, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT can_access
		FROM token_endpoint_permissions
		WHERE token_id = ?
		  AND endpoint IN (?, '*')
		  AND method IN (?, '*')
		ORDER BY (endpoint = '*') ASC, (method = '*') ASC
		LIMIT 1
	`, tokenID, endpoint, method)

	var canAccess bool
	if err := row.Scan(&canAccess); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return canAccess, nil
}

func generateTokenMaterial() (rawToken, hashHex, prefix, last4 string, err error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(buf)
	rawToken = "vnd_" + encoded

	h := sha256.Sum256([]byte(rawToken))
	hashHex = hex.EncodeToString(h[:])

	if len(rawToken) >= 10 {
		prefix = rawToken[:10]
	} else {
		prefix = rawToken
	}
	if len(rawToken) >= 4 {
		last4 = rawToken[len(rawToken)-4:]
	}
	return rawToken, hashHex, prefix, last4, nil
}

func normalizeMethod(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		return "*"
	}
	return m
}

func normalizeEndpoint(endpoint string) string {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return "*"
	}
	return e
}

func nullable(v string) any {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return nil
	}
	return trimmed
}

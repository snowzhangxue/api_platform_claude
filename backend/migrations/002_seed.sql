-- Demo seed data (idempotent) for local development
-- Login password for all seeded users: Admin@12345

INSERT INTO clients (name)
SELECT 'Acme Retail Group'
WHERE NOT EXISTS (
  SELECT 1 FROM clients WHERE name = 'Acme Retail Group'
);

SET @client_id := (SELECT id FROM clients WHERE name = 'Acme Retail Group' ORDER BY id LIMIT 1);

INSERT INTO vendors (client_id, name, external_key, status)
SELECT @client_id, 'Acme Orders', 'acme-orders', 'active'
WHERE NOT EXISTS (
  SELECT 1 FROM vendors WHERE client_id = @client_id AND external_key = 'acme-orders'
);

INSERT INTO vendors (client_id, name, external_key, status)
SELECT @client_id, 'Acme Inventory', 'acme-inventory', 'active'
WHERE NOT EXISTS (
  SELECT 1 FROM vendors WHERE client_id = @client_id AND external_key = 'acme-inventory'
);

SET @orders_vendor_id := (
  SELECT id FROM vendors WHERE client_id = @client_id AND external_key = 'acme-orders' LIMIT 1
);
SET @inventory_vendor_id := (
  SELECT id FROM vendors WHERE client_id = @client_id AND external_key = 'acme-inventory' LIMIT 1
);

INSERT INTO users (client_id, vendor_id, role, name, email, password_hash, status)
SELECT @client_id, NULL, 'client_admin', 'Acme Platform Admin', 'admin@acme.demo', '$2a$10$xkj0jKgUxXduB2Kh9T6R7OU.L/Gwjf6mCMc3/2i9UNKDDTpHMfsp6', 'active'
WHERE NOT EXISTS (
  SELECT 1 FROM users WHERE email = 'admin@acme.demo'
);

INSERT INTO users (client_id, vendor_id, role, name, email, password_hash, status)
SELECT @client_id, @orders_vendor_id, 'vendor_admin', 'Orders Vendor Admin', 'orders-admin@acme.demo', '$2a$10$xkj0jKgUxXduB2Kh9T6R7OU.L/Gwjf6mCMc3/2i9UNKDDTpHMfsp6', 'active'
WHERE NOT EXISTS (
  SELECT 1 FROM users WHERE email = 'orders-admin@acme.demo'
);

INSERT INTO users (client_id, vendor_id, role, name, email, password_hash, status)
SELECT @client_id, @inventory_vendor_id, 'vendor_viewer', 'Inventory Vendor Viewer', 'inventory-viewer@acme.demo', '$2a$10$xkj0jKgUxXduB2Kh9T6R7OU.L/Gwjf6mCMc3/2i9UNKDDTpHMfsp6', 'active'
WHERE NOT EXISTS (
  SELECT 1 FROM users WHERE email = 'inventory-viewer@acme.demo'
);

SET @client_admin_id := (SELECT id FROM users WHERE email = 'admin@acme.demo' LIMIT 1);

-- Raw token (shown here for demo/testing): vnd_demo_acme_orders_prod_2026
INSERT INTO api_tokens (
  vendor_id, name, token_hash, token_prefix, token_last4, status,
  rate_limit_per_minute, burst_limit, created_by_user_id
)
SELECT
  @orders_vendor_id,
  'Orders Production Token',
  '7aa8ee7a7012fa52edfb20d134e68ee3b2a32a0a3a8e463b281def8f45eaa037',
  'vnd_demo_a',
  '2026',
  'active',
  240,
  40,
  @client_admin_id
WHERE NOT EXISTS (
  SELECT 1 FROM api_tokens WHERE token_hash = '7aa8ee7a7012fa52edfb20d134e68ee3b2a32a0a3a8e463b281def8f45eaa037'
);

-- Raw token (shown here for demo/testing): vnd_demo_acme_inventory_sbx_2026
INSERT INTO api_tokens (
  vendor_id, name, token_hash, token_prefix, token_last4, status,
  rate_limit_per_minute, burst_limit, created_by_user_id
)
SELECT
  @inventory_vendor_id,
  'Inventory Sandbox Token',
  '594b516fcb8e0962c2c987e44d7176702eb1f80f821807b9c2473dc542c4f9ff',
  'vnd_demo_a',
  '2026',
  'active',
  120,
  20,
  @client_admin_id
WHERE NOT EXISTS (
  SELECT 1 FROM api_tokens WHERE token_hash = '594b516fcb8e0962c2c987e44d7176702eb1f80f821807b9c2473dc542c4f9ff'
);

SET @orders_token_id := (
  SELECT id FROM api_tokens WHERE token_hash = '7aa8ee7a7012fa52edfb20d134e68ee3b2a32a0a3a8e463b281def8f45eaa037' LIMIT 1
);
SET @inventory_token_id := (
  SELECT id FROM api_tokens WHERE token_hash = '594b516fcb8e0962c2c987e44d7176702eb1f80f821807b9c2473dc542c4f9ff' LIMIT 1
);

INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
SELECT @orders_token_id, '/orders', 'GET', 1
WHERE NOT EXISTS (
  SELECT 1 FROM token_endpoint_permissions WHERE token_id = @orders_token_id AND endpoint = '/orders' AND method = 'GET'
);

INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
SELECT @orders_token_id, '/orders', 'POST', 1
WHERE NOT EXISTS (
  SELECT 1 FROM token_endpoint_permissions WHERE token_id = @orders_token_id AND endpoint = '/orders' AND method = 'POST'
);

INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
SELECT @orders_token_id, '/orders', 'DELETE', 0
WHERE NOT EXISTS (
  SELECT 1 FROM token_endpoint_permissions WHERE token_id = @orders_token_id AND endpoint = '/orders' AND method = 'DELETE'
);

INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
SELECT @inventory_token_id, '/inventory', 'GET', 1
WHERE NOT EXISTS (
  SELECT 1 FROM token_endpoint_permissions WHERE token_id = @inventory_token_id AND endpoint = '/inventory' AND method = 'GET'
);

INSERT INTO token_endpoint_permissions (token_id, endpoint, method, can_access)
SELECT @inventory_token_id, '/inventory', 'POST', 1
WHERE NOT EXISTS (
  SELECT 1 FROM token_endpoint_permissions WHERE token_id = @inventory_token_id AND endpoint = '/inventory' AND method = 'POST'
);

INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
SELECT @orders_token_id, '/orders', 'GET', 200, 33, NULL
WHERE NOT EXISTS (
  SELECT 1 FROM token_usage_events WHERE token_id = @orders_token_id
);

INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
SELECT @orders_token_id, '/orders', 'POST', 201, 48, NULL
WHERE NOT EXISTS (
  SELECT 1 FROM token_usage_events WHERE token_id = @orders_token_id AND status_code = 201
);

INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
SELECT @orders_token_id, '/orders', 'POST', 500, 61, 'upstream timeout'
WHERE NOT EXISTS (
  SELECT 1 FROM token_usage_events WHERE token_id = @orders_token_id AND status_code = 500
);

INSERT INTO token_usage_events (token_id, endpoint, method, status_code, latency_ms, error_message)
SELECT @inventory_token_id, '/inventory', 'GET', 200, 29, NULL
WHERE NOT EXISTS (
  SELECT 1 FROM token_usage_events WHERE token_id = @inventory_token_id
);

# Vendor API Management Platform

Full-stack multi-tenant system for managing vendor API access tokens with endpoint-level permissions, usage/error observability, and token-level rate/burst controls.

## Stack
- Frontend: React + TypeScript + Vite
- Backend: Go (`net/http`) + MySQL
- Runtime: Docker Compose for one-command startup

## Features Implemented
- Multi-tenant client workspaces and login.
- Client admins can create and manage multiple vendors.
- Vendor users (`vendor_admin`, `vendor_viewer`) can login to their scoped vendor workspace.
- Multiple API tokens per vendor.
- Endpoint/method permission matrix per token.
- Per-token rate limit (per minute) and burst limit (per second).
- Usage event tracking with status/error/latency telemetry.
- Runtime token validation endpoint for permission + quota checks.
- Enterprise SaaS-style dashboard UI.
- Automated demo seed data.
- Integration test suite for core API workflows.

## Project Structure
- `/backend`: Go API server, migrations, and tests
- `/frontend`: React dashboard
- `/docker-compose.yml`: MySQL + backend + frontend + seed job

## One-Command Local Startup (Docker)
```bash
docker compose up --build -d
```

Open:
- Frontend: [http://localhost:5173](http://localhost:5173)
- Backend health: [http://localhost:8080/healthz](http://localhost:8080/healthz)

## Seeded Demo Data
Seed migration `002_seed.sql` runs automatically.

Login credentials (all use password `Admin@12345`):
- `admin@acme.demo` (`client_admin`)
- `orders-admin@acme.demo` (`vendor_admin`)
- `inventory-viewer@acme.demo` (`vendor_viewer`)

Demo raw API tokens:
- `vnd_demo_acme_orders_prod_2026`
- `vnd_demo_acme_inventory_sbx_2026`

## Manual Dev Run (without Docker frontend/backend)
1. Start MySQL:
```bash
docker compose up -d mysql seed
```
2. Backend:
```bash
cd backend
cp .env.example .env
go mod tidy
go run ./cmd/server
```
3. Frontend:
```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

## Integration Tests
Integration tests require a real MySQL DSN and will reset schema in that database.

1. Create a dedicated test DB:
```bash
docker compose exec mysql mysql -uroot -proot -e "CREATE DATABASE IF NOT EXISTS vendor_api_test;"
```
2. Run tests:
```bash
cd backend
INTEGRATION_TEST_DSN='root:root@tcp(127.0.0.1:3306)/vendor_api_test?parseTime=true' go test ./...
```

## Key API Endpoints
- `POST /api/auth/register-client`
- `POST /api/auth/login`
- `GET /api/me`
- `GET|POST /api/vendors`
- `GET|POST /api/vendors/{vendorID}/users`
- `GET|POST /api/vendors/{vendorID}/tokens`
- `PUT /api/tokens/{tokenID}/permissions`
- `PUT /api/tokens/{tokenID}/rate-limit`
- `POST /api/tokens/{tokenID}/usage`
- `GET /api/tokens/{tokenID}/stats`
- `POST /api/runtime/check`

## Notes
- For production, replace simple JWT handling with a hardened auth provider (OIDC), add refresh token rotation, and use distributed rate limiting (Redis) if traffic is horizontal.

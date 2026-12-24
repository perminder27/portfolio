# Secure Login System

A runnable starter project with React + TypeScript + Vite, Node.js + Express + TypeScript, MySQL 8, JWT access tokens, rotating refresh tokens, Argon2id password hashing, and optional hybrid request-payload encryption.

## Requirements
- Node.js 20+
- MySQL 8+
- npm
- HTTPS in production (terminate TLS at a trusted reverse proxy/load balancer)

## Quick start

### 1. Database
Create a database and run the schema:

```bash
mysql -u root -p < database/schema.sql
```

### 2. Backend
```bash
cd backend
cp .env.example .env
# Edit .env with your MySQL credentials and strong secrets.
npm install
npm run dev
```

The API listens on `http://localhost:4000` by default. For local development only, HTTP is acceptable on loopback. Do not expose it publicly without HTTPS.

Generate an RSA key pair for optional payload encryption:
```bash
mkdir -p keys
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out keys/payload-private.pem
openssl pkey -in keys/payload-private.pem -pubout -out keys/payload-public.pem
```
Set `PAYLOAD_PRIVATE_KEY_PATH=./keys/payload-private.pem` and `PAYLOAD_PUBLIC_KEY_PATH=./keys/payload-public.pem` in `.env`. Keep the private key out of source control and restrict file permissions.

### 3. Frontend
```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```
Open the Vite URL shown in the terminal. Set `VITE_API_BASE_URL=http://localhost:4000` in development.

## Authentication design
- Passwords are sent only over HTTPS in production and are hashed server-side with Argon2id.
- Access JWTs are short-lived and held in frontend memory.
- Refresh tokens are random opaque values stored only as hashes in MySQL and sent in Secure, HttpOnly, SameSite cookies.
- Refresh rotates the token. Logout revokes the stored refresh token.
- The optional payload encryption endpoint uses RSA-OAEP-SHA-256 to wrap a fresh AES-256-GCM key. It is an extra layer, not a replacement for TLS.
- Enable `REQUIRE_PAYLOAD_ENCRYPTION=true` only after configuring the RSA key pair.

## Important production checklist
1. Serve frontend and API over HTTPS; set `COOKIE_SECURE=true`.
2. Use a strong random `JWT_SECRET` (at least 32 bytes) or migrate to asymmetric JWT signing.
3. Set exact `FRONTEND_ORIGIN`; never use wildcard CORS with credentials.
4. Store secrets in a secrets manager; do not commit `.env` or private keys.
5. Configure email delivery before enabling password reset.
6. Add monitoring, backups, log retention, dependency scanning, and security testing.
7. Consider a managed identity provider for high-risk or regulated deployments.
8. Add email verification, MFA, breached-password screening, and admin workflows before production launch.

## API overview
- `GET /api/health`
- `GET /api/crypto/public-key`
- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/refresh`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `POST /api/auth/forgot-password` (returns generic message; email delivery is a TODO)
- `POST /api/auth/reset-password` (token delivery is a TODO)

## Notes
This is a secure-oriented starter, not a certified security product. Have the deployment reviewed and penetration-tested before production use.

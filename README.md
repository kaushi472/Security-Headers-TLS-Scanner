# Website Security Headers & TLS Grade Scanner

A DevSecOps web application that audits live URLs for HTTP security headers, cookie flags, redirects, and TLS/SSL versions, returning an A+ to F security grade with actionable remediation snippets.

## Features
- HTTP Security Header inspection (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`)
- Cookie flag validation (`Secure`, `HttpOnly`, `SameSite`)
- `HTTP -> HTTPS` redirect chain analysis
- TLS/SSL version check (`TLS 1.2` / `TLS 1.3`) and certificate expiry tracking
- Weighted grading engine (`A+` to `F`) with copyable Nginx, Apache, and Express.js fix snippets
- SSRF protection to block localhost and private IP ranges

## Tech Stack
- **Frontend:** Next.js / React, Tailwind CSS
- **Backend:** Node.js, Express.js
- **Database:** PostgreSQL (Supabase)

## Project Structure
- `frontend/` - Web dashboard UI
- `backend/` - Scanner API and TLS/header engine
- `docs/` - Architecture diagrams and documentation

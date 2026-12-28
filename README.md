# Secure API Access Monitoring & Threat Detection

A full-stack cybersecurity web application built with **Python Flask**, **MySQL**, **JWT Authentication**, **Bcrypt**, **Gmail SMTP Alerts**, **HTML/CSS/JavaScript**, and **Chart.js**.

- **Admin Name:** Vaishnavi
- **Admin Gmail (Alert Recipient):** `vaishnavi127716@gmail.com`
- **Design Palette:** Lavender Mist (`#F2ECFF`), Royal Purple (`#351078`), Electric Lime (`#C6FF00`)

---

## 1. Project Folder Structure & File Explanations

| Path | Responsibility |
| --- | --- |
| `app.py` | Main Flask application factory, security middleware (`before_request` / `after_request`), JWT auth & RBAC decorators, REST APIs, CRUD sandbox endpoints, CSV/PDF report generation, and error handlers. |
| `config.py` | Loads all settings securely from environment variables (`.env`), exposes non-sensitive status via `safe_public_status()` so SMTP/JWT secrets are never leaked to the frontend. |
| `database.py` | Database layer powered by **MySQL (`PyMySQL`)** with parameterized queries, automatic database & schema creation, bcrypt helpers, and initial seeding (admin `Vaishnavi` + optional starter telemetry). Also supports explicit `DB_ENGINE=sqlite` for local preview before MySQL is installed. |
| `email_alert.py` | Gmail SMTP notification engine using `STARTTLS` + App Password. Sends multipart plain-text + HTML emails with subject `Security Alert – Suspicious Activity Detected` and applies cooldown deduplication per `(threat_type, ip_address)`. |
| `threat_detection.py` | Thread-safe threat engine handling sliding-window rate limiting, abnormal burst detection, brute-force attack tracking, automatic IP blocking, watchlist IP checks, unauthorized access probing, and SQLi/XSS/path-traversal payload scanning. |
| `requirements.txt` | Pinned Python dependencies (`Flask`, `Flask-CORS`, `PyJWT`, `bcrypt`, `PyMySQL`, `python-dotenv`, `reportlab`, `requests`, `cryptography`). |
| `.env` / `.env.example` | Environment variable files storing database, JWT secret, admin seed password, and Gmail App Password. **Never commit `.env` to Git.** |
| `database/schema.sql` | Complete MySQL 8.0+ DDL script creating `users`, `api_logs`, `threat_alerts`, `login_history`, `blocked_ips`, and helper table `revoked_tokens` (for JWT logout invalidation) with PKs, FKs, and indexes. |
| `database/sample_data.sql` | Realistic MySQL seed rows for immediate testing and dashboard visualization. |
| `templates/login.html` | Professional login & registration page with password toggle, role-aware standard-user JWT panel, and initial setup hints. |
| `templates/dashboard.html` | Full SPA-style admin console with Overview KPIs, interactive Chart.js visualizations, API Monitoring Logs, Threat Alerts, Blocked IPs, Login History, Email Alerts status, Reports & Export, Live API Tester, and Users/RBAC management. |
| `static/css/styles.css` | Responsive Lavender Mist / Royal Purple / Electric Lime design system. |
| `static/js/auth.js` | Handles login, registration, JWT storage, session verification, and logout. |
| `static/js/dashboard.js` | Powers live polling, Chart.js rendering, table filtering/pagination, alert status workflows, IP blocking/unblocking, test email triggering, PDF/CSV downloads, RBAC updates, and the built-in API Tester. |
| `reports/` | Output directory where generated PDF/CSV security reports are saved. Also includes `postman_collection.json`. |
| `tests/test_app.py` | Automated end-to-end test suite verifying auth, RBAC, CRUD logging, brute-force blocking, rate limiting, SQLi blocking, email alert cooldown, and exports. |

---

## 2. Database Schema (MySQL)

1. **`users`** — Stores user profiles, unique `email`/`username`, `bcrypt` password hashes, `role` (`admin`/`analyst`/`user`), `is_active`, timestamps.
2. **`api_logs`** — Logs every monitored `GET`, `POST`, `PUT`, `DELETE` request, IP address, endpoint, HTTP status, latency (ms), auth state, threat flag, and redacted payload summary. FK -> `users(id)`.
3. **`threat_alerts`** — Tracks generated threats (`threat_type`, `severity`, `ip_address`, `endpoint`, `request_details`, `action_taken`, `email_sent`, `email_status`, `email_error`, `status`). FKs -> `users(id)`, `api_logs(id)`.
4. **`login_history`** — Records `success`, `failed`, and `blocked` sign-in attempts with IP, user agent, and failure reason. FK -> `users(id)`.
5. **`blocked_ips`** — Active and expired IP blocks with reason, threat type, expiry timestamp, and admin owner. FK -> `users(id)`.
6. **`revoked_tokens`** *(security helper)* — Stores revoked JWT `jti` claims so logout genuinely invalidates active tokens before expiry.

---

## 3. Step-by-Step Installation & Setup (VS Code)

### Step 1: Open project in VS Code & install Python packages
```powershell
cd "c:\Users\acer\Desktop\api threat detection"
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Step 2: MySQL Connection Setup
1. Install **MySQL Server 8.0+** (or XAMPP/MariaDB) and start the MySQL service on port `3306`.
2. Open MySQL Workbench or the MySQL CLI and run:
   ```sql
   SOURCE database/schema.sql;
   SOURCE database/sample_data.sql;
   ```
   *(You can also skip manual table creation if your MySQL user has `CREATE` privileges — `app.py` automatically runs `init_db()` on startup!)*
3. Update `.env` with your MySQL credentials:
   ```env
   DB_ENGINE=mysql
   MYSQL_HOST=localhost
   MYSQL_PORT=3306
   MYSQL_USER=root
   MYSQL_PASSWORD=your_mysql_password
   MYSQL_DATABASE=api_threat_detection
   ```
   > **Quick Preview Without MySQL:** If MySQL isn't installed yet, temporarily change `DB_ENGINE=sqlite` in `.env` to test the full app locally with SQLite using the exact same schema. Switch back to `DB_ENGINE=mysql` for MySQL deployment.

### Step 3: Gmail App Password Configuration
Google requires a **16-character App Password** (your regular Gmail password will be rejected):
1. Sign in to Google Account for `vaishnavi127716@gmail.com`.
2. Go to **Security → 2-Step Verification** and turn it **ON**.
3. Scroll to **App passwords**, create a new App Password named `API Threat Monitor`.
4. Copy the generated 16-character password (no spaces needed) and paste it into `.env`:
   ```env
   SMTP_ENABLED=true
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USE_TLS=true
   SMTP_EMAIL=vaishnavi127716@gmail.com
   SMTP_APP_PASSWORD=your16charapppassword
   ADMIN_ALERT_EMAIL=vaishnavi127716@gmail.com
   ALERT_EMAIL_COOLDOWN_SECONDS=300
   ```
5. Restart Flask, open the dashboard → **Email Alerts** → click **Send Test Alert Email** to confirm live delivery!

### Step 4: Run the Application
```powershell
python app.py
```
Open your browser at: **http://127.0.0.1:5000/login**

### Seeded Accounts (when `SEED_SAMPLE_DATA=true`)
- **Admin:** `vaishnavi127716@gmail.com` (username `vaishnavi`) — password from `ADMIN_INITIAL_PASSWORD` in `.env` (default `ChangeMe@Admin2026!`)
- **Analyst:** `arjun.mehta@example.com` (`arjun_analyst`) — `Analyst@2026!`
- **Standard User:** `priya.sharma@example.com` (`priya_user`) — `UserPass@2026!`
- **Standard User:** `rohan.verma@example.com` (`rohan_dev`) — `DevUser@2026!`

*(All passwords are stored strictly as bcrypt hashes in the database. Change `ADMIN_INITIAL_PASSWORD` before deploying.)*

---

## 4. Postman Testing Instructions (All 10 Scenarios)

You can import `reports/postman_collection.json` directly into Postman (**File → Import**), or test manually against `http://127.0.0.1:5000`:

1. **User Registration**
   - `POST /api/auth/register`
   - Body (JSON): `{"full_name":"Kavya Nair","email":"kavya@example.com","username":"kavya_dev","password":"Password123"}`
   - Expected: `201 Created` returning `access_token` and `user.role = "user"`.
2. **Admin Login**
   - `POST /api/auth/login`
   - Body (JSON): `{"identifier":"vaishnavi127716@gmail.com","password":"ChangeMe@Admin2026!"}`
   - Expected: `200 OK` with `access_token`, `token_type: "Bearer"`, `expires_in: 3600`.
3. **JWT Authentication Check**
   - `GET /api/auth/me`
   - Header: `Authorization: Bearer <token>`
   - Expected: `200 OK` with authenticated user details and token expiration timestamp.
4. **Protected API Access (GET, POST, PUT, DELETE)**
   - `GET /api/protected/items` → `200 OK`
   - `POST /api/protected/items` with `{"name":"Billing API","category":"Finance","sensitivity":"high"}` → `201 Created`
   - `PUT /api/protected/items/101` with `{"status":"monitoring"}` → `200 OK`
   - `DELETE /api/protected/items/104` → `200 OK`
   - Verify all 4 requests appear in Dashboard → **API Monitoring**.
5. **Unauthorized API Access**
   - `GET /api/protected/items` **without** `Authorization` header (or with tampered token).
   - Expected: `401 Unauthorized` and a new `UNAUTHORIZED_ACCESS` alert in `threat_alerts`.
6. **Repeated Failed Login Attempts**
   - Send `POST /api/auth/login` with wrong password **3 times** (use header `X-Forwarded-For: 203.0.113.55` when `TRUST_PROXY_HEADERS=true` so you don't block your own localhost).
   - Expected: `401 Unauthorized` with `"threat_detected": "FAILED_LOGIN_THRESHOLD"` on the 3rd attempt.
7. **Brute-Force Detection & Auto-Block**
   - Continue sending wrong passwords for `203.0.113.55` until the **5th attempt**.
   - Expected: `401 Unauthorized` with `"threat_detected": "BRUTE_FORCE_ATTACK"` and `"ip_blocked": true`. A 6th attempt returns `403 Forbidden` and appears in **Blocked IPs**.
8. **API Rate Limiting**
   - Send >30 requests within 60 seconds to `GET /api/protected/items` (e.g. via Postman Collection Runner with 35 iterations and `X-Forwarded-For: 198.51.100.88`).
   - Expected: Requests 31+ return `429 Too Many Requests` with `Retry-After` header and create a `RATE_LIMIT_EXCEEDED` alert.
9. **Threat Alert Generation (SQLi / Simulation)**
   - `GET /api/protected/items?q=' OR 1=1--` → `400 Bad Request`, creates critical `API_ABUSE` alert.
   - Or `POST /api/alerts/simulate` (Admin JWT) with `{"threat_type":"SUSPICIOUS_IP","severity":"critical","ip_address":"203.0.113.200"}` → `201 Created`.
10. **Gmail Notification Delivery**
    - Configure `SMTP_APP_PASSWORD` in `.env` and call `POST /api/admin/email-test` (Admin JWT), or click **Send Test Alert Email** inside Dashboard → **Email Alerts**.
    - Expected: `200 OK` and an email in `vaishnavi127716@gmail.com` with subject `Security Alert – Suspicious Activity Detected`.

---

## 5. Run Automated Tests

```powershell
python -m unittest discover -s tests -v
```

---

## 6. Security Best Practices Implemented
- Passwords hashed with **bcrypt** (`rounds=12`).
- **JWT** signed with strong `HS256` secret, automatic expiration, and server-side revocation on logout (`revoked_tokens`).
- **Role-Based Access Control (RBAC)** separating `admin`, `analyst`, and `user`. Self-registration cannot escalate to `admin`.
- **Parameterized SQL queries** everywhere to eliminate SQL injection.
- **Sensitive field redaction** in `api_logs` (masks `password`, `token`, `secret`, `smtp_app_password`, etc.).
- **Security headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`.
- **HTML escaping** in all dashboard table rendering to prevent XSS.
- **Cooldown deduplication** prevents Gmail alert storms.

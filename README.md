# NELO — Vulnerability & Patch Matrix

NELO is a lightweight, security-hardened vulnerability triage and patch-remediation matrix built with **PHP 8 (PDO)**, **MySQL 8**, and **Vanilla HTML/CSS/JavaScript** with zero external frameworks.

> **Scope note:** NELO is a *post-discovery* vulnerability & patch tracking system (the operational ledger used after running scanners such as Nuclei, OWASP ZAP, Nessus, or manual penetration tests). It does not actively scan external hosts.

---

## Core Capabilities

- **Operations Matrix Dashboard (`public/index.php`)**: High-density summary KPIs, severity split bar, 14-day discovery vs. resolution SVG chart, SLA health meters, and instant client-side filtering/sorting across findings.
- **Asset & Risk Tier Management (`public/target_new.php`)**: CRUD inventory for managed hosts (`IPv4`, `IPv6`, `CIDR`, or `FQDN`) classified under `Critical`, `High`, `Medium`, or `Low` risk tiers with audit-logged tier adjustments.
- **CVSS v3.1 Scoring & Registration (`public/vuln_new.php`)**: Client-side interactive FIRST.org CVSS v3.1 base-score calculator (`public/assets/js/cvss_calc.js`) paired with server-side vector validation and recomputation (`nelo_compute_cvss31()`).
- **M:N Patch Playbook Matrix (`public/playbooks.php` & Inspector Drawer)**: Link multiple remediation runbooks to a vulnerability (and share playbooks across findings) via `vulnerability_playbook` with per-link state tracking (`Assigned` → `Executing` → `Verified`).
- **Automated SLA Enforcement**:
  - `Critical`: **48 hours**
  - `High`: **7 days**
  - `Medium`: **30 days**
  - `Low`: **90 days**
  - Computed via a `STORED` generated column (`sla_due_at`) and SQL triggers managing `resolved_at` transitions.
- **Operational Audit Trail (`audit_logs`)**: Automatically records state transitions, risk adjustments, playbook assignments/verifications, and asset/finding deletions (without cascade-deleting audit history).
- **Reporting & Exports**: Filtered client-side CSV export, full database CSV export (`action.php?do=export_csv`), and print-formatted report stylesheet.

---

## Security Architecture

- **SQL Injection Defense**: Strict PDO configuration (`ATTR_EMULATE_PREPARES => false`, `ATTR_ERRMODE => ERRMODE_EXCEPTION`) with parameterized queries across all endpoints.
- **CSRF Protection**: Per-session 256-bit random tokens validated with `hash_equals()` via POST field or `X-CSRF-Token` header on every state-mutating request.
- **Strict CSP & XSS Prevention**: Zero inline scripts, zero inline `style=""` attributes, `htmlspecialchars()` escaping via `e()`, DOM `textContent` rendering, `JSON_HEX_TAG` bootstrap encoding, and:
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'
  ```
- **CSV Formula Injection Mitigation**: `nelo_csv_cell()` neutralizes leading `=`, `+`, `-`, `@`, and `\t` characters on export.
- **Web-Root Isolation**: Application actions and DB credentials stay outside `public/` and are exposed only through an explicit allowlist router (`public/action.php`) plus root `.htaccess` rules denying direct HTTP access to internal directories.

---

## Database Schema

`database/schema.sql` creates `nelo_db` (`InnoDB`, `utf8mb4_unicode_ci`) with:

- `targets` — managed assets (`host_addr` unique constraint, `risk_tier` enum)
- `vulnerabilities` — findings tied `1:N` to `targets` (`ON DELETE CASCADE`), `CHECK` constraints on `cvss_score` (`0.0–10.0`) and `cvss_vector`, indexes on `target_id`, `status`, `severity`, and `sla_due_at`
- `playbooks` — remediation runbooks (`code_name` unique constraint)
- `vulnerability_playbook` — `M:N` join table with composite primary key `(vulnerability_id, playbook_id)` and `ON DELETE CASCADE` on both keys
- `audit_logs` — append-only security audit log
- `v_vulnerability_matrix` — operational SQL view computing live SLA states (`BREACHED`, `AT_RISK`, `ON_TRACK`, `RESOLVED`) and playbook counts

---

## Project Layout

```text
NELO/
├── actions/
│   ├── export_csv.php
│   ├── get_audit_logs.php
│   ├── playbook_create.php
│   ├── playbook_matrix_update.php
│   ├── target_create.php
│   ├── target_delete.php
│   ├── target_update.php
│   ├── vuln_create.php
│   ├── vuln_delete.php
│   └── vuln_update_status.php
├── config/
│   ├── db.php
│   └── db.local.php.example
├── database/
│   └── schema.sql
├── includes/
│   ├── footer.php
│   ├── header.php
│   └── helpers.php
├── public/
│   ├── assets/
│   │   ├── css/style.css
│   │   └── js/
│   │       ├── cvss_calc.js
│   │       └── dashboard.js
│   ├── .htaccess
│   ├── action.php
│   ├── index.php
│   ├── playbooks.php
│   ├── target_new.php
│   └── vuln_new.php
├── .gitignore
├── .htaccess
├── index.php
└── README.md
```

---

## Quick Start

### Requirements
- PHP **8.1+** with `pdo_mysql` enabled
- MySQL **8.0+** (uses `CHECK` constraints and stored generated columns)

### 1. Import Schema & Seed Data
```bash
mysql -u root < database/schema.sql
```

*(Note: `database/schema.sql` ships with 10 sample vulnerabilities and 6 sample targets so SLA states and charts can be evaluated immediately. Clear the `INSERT` statements at the bottom of `schema.sql` or delete sample rows when moving to production data.)*

### 2. Configure Database Credentials (Optional)
Default configuration connects to `127.0.0.1:3306` (`nelo_db`, user `root`, empty password). Override either via environment variables:

```bash
export NELO_DB_HOST=127.0.0.1
export NELO_DB_PORT=3306
export NELO_DB_NAME=nelo_db
export NELO_DB_USER=nelo_app
export NELO_DB_PASS=secret
```

or by copying `config/db.local.php.example` to `config/db.local.php`.

### 3. Run Locally
- **Using PHP built-in server (recommended during dev):**
  ```bash
  php -S 127.0.0.1:8080 -t public
  ```
  Open `http://127.0.0.1:8080/index.php`.

- **Using Laragon / Apache / XAMPP:**
  Place the project in your web root (e.g., `C:\laragon\www\NELO`) or point your VirtualHost `DocumentRoot` to `NELO/public`, start Apache + MySQL, and visit `http://localhost/NELO/public/index.php`.

---

## License

MIT

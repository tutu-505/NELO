-- ============================================================================
-- NELO (Vulnerability & Patch Matrix) - Production Database Schema & Seed Data
-- Engine: MySQL 8.0+ / InnoDB (utf8mb4_unicode_ci)
-- ============================================================================

SET NAMES utf8mb4;
SET TIME_ZONE = '+00:00';
SET FOREIGN_KEY_CHECKS = 0;

CREATE DATABASE IF NOT EXISTS `nelo_db`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `nelo_db`;

-- Drop views and tables in reverse dependency order for clean idempotent setup
DROP VIEW IF EXISTS `v_vulnerability_matrix`;
DROP TABLE IF EXISTS `audit_logs`;
DROP TABLE IF EXISTS `vulnerability_playbook`;
DROP TABLE IF EXISTS `playbooks`;
DROP TABLE IF EXISTS `vulnerabilities`;
DROP TABLE IF EXISTS `targets`;

-- ----------------------------------------------------------------------------
-- 1. TARGETS (Managed Infrastructure & Application Assets)
-- ----------------------------------------------------------------------------
CREATE TABLE `targets` (
    `id`         INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name`       VARCHAR(120) NOT NULL,
    `host_addr`  VARCHAR(255) NOT NULL,
    `risk_tier`  ENUM('Critical', 'High', 'Medium', 'Low') NOT NULL DEFAULT 'Medium',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_targets_host_addr` (`host_addr`),
    KEY `idx_targets_risk_tier` (`risk_tier`),
    CONSTRAINT `chk_targets_name_nonempty` CHECK (CHAR_LENGTH(TRIM(`name`)) > 0),
    CONSTRAINT `chk_targets_host_nonempty` CHECK (CHAR_LENGTH(TRIM(`host_addr`)) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. VULNERABILITIES (1:N tied to targets, CVSS 3.1 validated, SLA-aware)
-- ----------------------------------------------------------------------------
CREATE TABLE `vulnerabilities` (
    `id`            INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `target_id`     INT UNSIGNED NOT NULL,
    `cve_id`        VARCHAR(32) NULL DEFAULT NULL,
    `title`         VARCHAR(200) NOT NULL,
    `description`   TEXT NOT NULL,
    `cvss_score`    DECIMAL(3,1) NOT NULL DEFAULT 0.0,
    `cvss_vector`   VARCHAR(128) NULL DEFAULT NULL,
    `severity`      ENUM('Critical', 'High', 'Medium', 'Low', 'None') NOT NULL,
    `status`        ENUM('Open', 'In Progress', 'Mitigated', 'Closed') NOT NULL DEFAULT 'Open',
    `discovered_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `sla_due_at`    DATETIME GENERATED ALWAYS AS (
        CASE `severity`
            WHEN 'Critical' THEN DATE_ADD(`discovered_at`, INTERVAL 48 HOUR)
            WHEN 'High'     THEN DATE_ADD(`discovered_at`, INTERVAL 7 DAY)
            WHEN 'Medium'   THEN DATE_ADD(`discovered_at`, INTERVAL 30 DAY)
            WHEN 'Low'      THEN DATE_ADD(`discovered_at`, INTERVAL 90 DAY)
            ELSE NULL
        END
    ) STORED,
    `resolved_at`   DATETIME NULL DEFAULT NULL,
    `updated_at`    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_vuln_target_id` (`target_id`),
    KEY `idx_vuln_status` (`status`),
    KEY `idx_vuln_severity` (`severity`),
    KEY `idx_vuln_status_severity` (`status`, `severity`),
    KEY `idx_vuln_sla_due` (`sla_due_at`),
    KEY `idx_vuln_cve_id` (`cve_id`),
    CONSTRAINT `fk_vuln_target`
        FOREIGN KEY (`target_id`) REFERENCES `targets` (`id`)
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    CONSTRAINT `chk_vuln_title_nonempty` CHECK (CHAR_LENGTH(TRIM(`title`)) > 0),
    CONSTRAINT `chk_vuln_cvss_range` CHECK (`cvss_score` >= 0.0 AND `cvss_score` <= 10.0),
    CONSTRAINT `chk_vuln_cvss_vector` CHECK (`cvss_vector` IS NULL OR `cvss_vector` LIKE 'CVSS:3.%/%')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. PLAYBOOKS (Standardized Remediation & Patch Runbooks)
-- ----------------------------------------------------------------------------
CREATE TABLE `playbooks` (
    `id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `code_name`    VARCHAR(40) NOT NULL,
    `action_title` VARCHAR(180) NOT NULL,
    `steps`        TEXT NOT NULL,
    `owner_team`   VARCHAR(80) NOT NULL,
    `created_at`   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_playbooks_code_name` (`code_name`),
    KEY `idx_playbooks_owner_team` (`owner_team`),
    CONSTRAINT `chk_playbooks_code_nonempty` CHECK (CHAR_LENGTH(TRIM(`code_name`)) > 0),
    CONSTRAINT `chk_playbooks_title_nonempty` CHECK (CHAR_LENGTH(TRIM(`action_title`)) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. VULNERABILITY_PLAYBOOK (M:N Patch Matrix with Execution State)
-- ----------------------------------------------------------------------------
CREATE TABLE `vulnerability_playbook` (
    `vulnerability_id` INT UNSIGNED NOT NULL,
    `playbook_id`      INT UNSIGNED NOT NULL,
    `status`           ENUM('Assigned', 'Executing', 'Verified') NOT NULL DEFAULT 'Assigned',
    `assigned_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`vulnerability_id`, `playbook_id`),
    KEY `idx_vp_playbook_id` (`playbook_id`),
    KEY `idx_vp_status` (`status`),
    CONSTRAINT `fk_vp_vulnerability`
        FOREIGN KEY (`vulnerability_id`) REFERENCES `vulnerabilities` (`id`)
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    CONSTRAINT `fk_vp_playbook`
        FOREIGN KEY (`playbook_id`) REFERENCES `playbooks` (`id`)
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. AUDIT_LOGS (Immutable Operational Security Trail - No Cascade Deletes)
-- ----------------------------------------------------------------------------
CREATE TABLE `audit_logs` (
    `id`          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_action` VARCHAR(64) NOT NULL,
    `entity_type` ENUM('target', 'vulnerability', 'playbook', 'patch_matrix', 'system') NOT NULL DEFAULT 'system',
    `entity_id`   INT UNSIGNED NULL DEFAULT NULL,
    `description` TEXT NOT NULL,
    `actor_label` VARCHAR(80) NOT NULL DEFAULT 'secops-operator',
    `ip_address`  VARCHAR(45) NULL DEFAULT NULL,
    `timestamp`   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_audit_timestamp` (`timestamp`),
    KEY `idx_audit_user_action` (`user_action`),
    KEY `idx_audit_entity` (`entity_type`, `entity_id`),
    CONSTRAINT `chk_audit_action_nonempty` CHECK (CHAR_LENGTH(TRIM(`user_action`)) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. INTEGRITY TRIGGERS (Maintain resolved_at lifecycle automatically)
-- ----------------------------------------------------------------------------
DELIMITER $$

CREATE TRIGGER `trg_vuln_before_insert`
BEFORE INSERT ON `vulnerabilities`
FOR EACH ROW
BEGIN
    IF NEW.`status` IN ('Mitigated', 'Closed') AND NEW.`resolved_at` IS NULL THEN
        SET NEW.`resolved_at` = CURRENT_TIMESTAMP;
    ELSEIF NEW.`status` IN ('Open', 'In Progress') THEN
        SET NEW.`resolved_at` = NULL;
    END IF;
END$$

CREATE TRIGGER `trg_vuln_before_update`
BEFORE UPDATE ON `vulnerabilities`
FOR EACH ROW
BEGIN
    IF NEW.`status` IN ('Mitigated', 'Closed') AND OLD.`status` NOT IN ('Mitigated', 'Closed') THEN
        SET NEW.`resolved_at` = CURRENT_TIMESTAMP;
    ELSEIF NEW.`status` IN ('Open', 'In Progress') AND OLD.`status` IN ('Mitigated', 'Closed') THEN
        SET NEW.`resolved_at` = NULL;
    END IF;
END$$

DELIMITER ;

-- ----------------------------------------------------------------------------
-- 7. OPERATIONAL VIEW (Unified Matrix & SLA Status Projection)
-- ----------------------------------------------------------------------------
CREATE VIEW `v_vulnerability_matrix` AS
SELECT
    v.`id`,
    v.`target_id`,
    t.`name` AS `target_name`,
    t.`host_addr`,
    t.`risk_tier`,
    v.`cve_id`,
    v.`title`,
    v.`cvss_score`,
    v.`cvss_vector`,
    v.`severity`,
    v.`status`,
    v.`discovered_at`,
    v.`sla_due_at`,
    v.`resolved_at`,
    v.`updated_at`,
    CASE
        WHEN v.`status` IN ('Mitigated', 'Closed') THEN 'RESOLVED'
        WHEN v.`sla_due_at` IS NULL THEN 'NO_SLA'
        WHEN UTC_TIMESTAMP() > v.`sla_due_at` THEN 'BREACHED'
        WHEN TIMESTAMPDIFF(HOUR, UTC_TIMESTAMP(), v.`sla_due_at`) <= 24 THEN 'AT_RISK'
        ELSE 'ON_TRACK'
    END AS `sla_state`,
    CASE
        WHEN v.`status` IN ('Mitigated', 'Closed') THEN NULL
        ELSE TIMESTAMPDIFF(HOUR, UTC_TIMESTAMP(), v.`sla_due_at`)
    END AS `sla_hours_remaining`,
    COUNT(vp.`playbook_id`) AS `playbook_count`,
    SUM(CASE WHEN vp.`status` = 'Verified' THEN 1 ELSE 0 END) AS `verified_playbook_count`
FROM `vulnerabilities` v
INNER JOIN `targets` t ON t.`id` = v.`target_id`
LEFT JOIN `vulnerability_playbook` vp ON vp.`vulnerability_id` = v.`id`
GROUP BY
    v.`id`, v.`target_id`, t.`name`, t.`host_addr`, t.`risk_tier`,
    v.`cve_id`, v.`title`, v.`cvss_score`, v.`cvss_vector`, v.`severity`,
    v.`status`, v.`discovered_at`, v.`sla_due_at`, v.`resolved_at`, v.`updated_at`;

SET FOREIGN_KEY_CHECKS = 1;

-- ============================================================================
-- SEED DATA (Realistic Cyber-Operations Matrix & SLA Edge Cases)
-- ============================================================================

INSERT INTO `targets` (`id`, `name`, `host_addr`, `risk_tier`) VALUES
(1, 'edge-api-gw-01',      '10.20.0.14',              'Critical'),
(2, 'auth-sso-idp-01',     'sso-core.nelo.internal',  'Critical'),
(3, 'payments-ledger-db',  '10.20.4.55',              'High'),
(4, 'k8s-worker-eu-03',    '10.24.12.103',            'High'),
(5, 'corp-wiki-portal',    'wiki.nelo.internal',      'Medium'),
(6, 'dev-build-runner-02', '10.90.2.41',              'Low');

INSERT INTO `playbooks` (`id`, `code_name`, `action_title`, `steps`, `owner_team`) VALUES
(1, 'PB-WAF-001',  'Deploy Virtual WAF Rule & Edge Filter',
    '1. Enable strict URI/header inspection in edge WAF.\n2. Block malformed authorization & path traversal signatures.\n3. Tail access logs for false positives for 30m.',
    'NetSec'),
(2, 'PB-AUTH-002', 'Rotate Asymmetric Signing Keys & Enforce Strict JWT Aud/Alg',
    '1. Reject alg=none and symmetric fallback in JWT verifier.\n2. Generate new RSA-4096 / Ed25519 JWKS keypair.\n3. Revoke active refresh tokens and purge session cache.',
    'IAM-SecOps'),
(3, 'PB-PKG-003',  'Apply Vendor Security Patch & Rebuild Immutable Image',
    '1. Bump vulnerable dependency in lockfile.\n2. Rebuild signed container image and pass SBOM scan.\n3. Roll out canary deployment before full cluster rollout.',
    'Platform-Eng'),
(4, 'PB-SQL-004',  'Enforce Parameterized Queries & Least-Privilege DB Role',
    '1. Replace interpolated query builders with PDO prepared statements.\n2. Strip SUPER/FILE privileges from app DB account.\n3. Re-run DAST SQLi regression suite.',
    'AppSec'),
(5, 'PB-TLS-005',  'Disable Legacy TLS 1.0/1.1 & Weak CBC Ciphers',
    '1. Enforce TLSv1.2 and TLSv1.3 minimum protocol.\n2. Restrict cipher suite to ECDHE-ECDSA/RSA AES-GCM & ChaCha20.\n3. Verify handshake grade via internal scanner.',
    'Infra-Ops'),
(6, 'PB-HDR-006',  'Harden Security Headers & Sanitize Output Contexts',
    '1. Apply strict Content-Security-Policy (no unsafe-inline).\n2. Enforce HTML entity encoding at template boundaries.\n3. Set HttpOnly, Secure, and SameSite=Strict on session cookies.',
    'AppSec');

-- Vulnerabilities covering Critical (breached / at-risk / on-track / mitigated),
-- High (breached / at-risk / on-track), Medium, and Low with verified CVSS 3.1 scores.
INSERT INTO `vulnerabilities`
(`id`, `target_id`, `cve_id`, `title`, `description`, `cvss_score`, `cvss_vector`, `severity`, `status`, `discovered_at`, `resolved_at`)
VALUES
(1, 1, 'CVE-2026-29927',
    'Pre-Auth Middleware Header Spoofing Bypass on Edge Gateway',
    'External requests containing forged internal subrequest headers bypass upstream route authorization checks.',
    10.0, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'Critical', 'Open',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 62 HOUR), NULL),

(2, 2, 'CVE-2026-31042',
    'JWT Signature Verification Bypass via Key Confusion',
    'Identity provider accepts HMAC tokens signed with the exposed public RSA PEM key under mismatched alg header.',
    9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Critical', 'In Progress',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 40 HOUR), NULL),

(3, 3, 'CVE-2026-18411',
    'Second-Order SQL Injection in Settlement Export Query',
    'Unescaped merchant reference string concatenated into batch CSV export query permits stacked read/write access.',
    9.1, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H', 'Critical', 'Open',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 HOUR), NULL),

(4, 4, 'CVE-2026-24008',
    'Container Runtime Escape via Malicious Image Mount Namespace',
    'Outdated runc binary on worker nodes allows host filesystem write access when pulling and launching untrusted container images under race conditions.',
    9.0, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H', 'Critical', 'Mitigated',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 72 HOUR), DATE_SUB(UTC_TIMESTAMP(), INTERVAL 36 HOUR)),

(5, 3, NULL,
    'Weak TLS 1.1 & CBC Cipher Negotiation on Replica Port',
    'Database replica listener still permits deprecated TLS 1.1 handshakes susceptible to downgrade and padding oracle attacks.',
    7.4, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 'High', 'Open',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 9 DAY), NULL),

(6, 1, 'CVE-2026-11904',
    'HTTP/2 Rapid Reset Resource Exhaustion in Ingress Proxy',
    'Unbounded stream cancellation frames cause worker thread saturation and degraded API availability.',
    7.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'High', 'In Progress',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 6 DAY), NULL),

(7, 2, NULL,
    'Missing Rate Limiting on MFA Recovery Verification Endpoint',
    '6-digit OTP verification endpoint lacks exponential backoff or IP/account lockout thresholds.',
    7.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'High', 'Open',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 2 DAY), NULL),

(8, 5, 'CVE-2025-44210',
    'Stored XSS in Wiki Markdown Diagram Renderer',
    'Unescaped SVG payload inside mermaid diagram block executes arbitrary JS in reader browser context.',
    6.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'Medium', 'Open',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 12 DAY), NULL),

(9, 4, NULL,
    'Excessive Read Scope on Cluster Metrics Exporter Endpoint',
    'Internal Prometheus exporter reveals node kernel version and non-secret pod labels without mTLS.',
    5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 'Medium', 'Closed',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 40 DAY), DATE_SUB(UTC_TIMESTAMP(), INTERVAL 28 DAY)),

(10, 6, NULL,
    'Verbose Stack Trace Disclosure on Build Webhook Error Handler',
    'Malformed webhook payloads return framework path metadata in HTTP 500 response body.',
    3.7, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N', 'Low', 'Open',
    DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 DAY), NULL);

-- M:N Patch Matrix links (multiple playbooks per vuln & shared playbooks across vulns)
INSERT INTO `vulnerability_playbook` (`vulnerability_id`, `playbook_id`, `status`, `assigned_at`) VALUES
(1, 1, 'Verified',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 58 HOUR)),
(1, 3, 'Executing', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 50 HOUR)),
(2, 2, 'Executing', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 36 HOUR)),
(2, 1, 'Assigned',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 35 HOUR)),
(3, 4, 'Assigned',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 9 HOUR)),
(3, 1, 'Assigned',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 8 HOUR)),
(4, 3, 'Verified',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 60 HOUR)),
(5, 5, 'Assigned',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 8 DAY)),
(6, 3, 'Executing', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 5 DAY)),
(6, 1, 'Verified',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 5 DAY)),
(7, 1, 'Assigned',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)),
(8, 6, 'Assigned',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 DAY)),
(9, 5, 'Verified',  DATE_SUB(UTC_TIMESTAMP(), INTERVAL 35 DAY)),
(10, 6, 'Assigned', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 14 DAY));

-- Initial operational audit trail
INSERT INTO `audit_logs` (`user_action`, `entity_type`, `entity_id`, `description`, `actor_label`, `ip_address`, `timestamp`) VALUES
('TARGET_CREATED',    'target',        1,    'Registered Critical asset edge-api-gw-01 (10.20.0.14).', 'seed-init', '127.0.0.1', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 75 HOUR)),
('VULN_CREATED',      'vulnerability', 1,    'Logged CVE-2026-29927 (CVSS 10.0 Critical) on edge-api-gw-01.', 'secops-lead', '10.20.99.5', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 62 HOUR)),
('PLAYBOOK_VERIFIED', 'patch_matrix',  1,    'Verified PB-WAF-001 virtual patch rule for vulnerability #1.', 'netsec-oncall', '10.20.99.12', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 58 HOUR)),
('STATUS_UPDATED',    'vulnerability', 4,    'Transitioned vulnerability #4 status from In Progress to Mitigated after PB-PKG-003 verification.', 'platform-eng', '10.20.99.19', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 48 HOUR)),
('STATUS_UPDATED',    'vulnerability', 2,    'Transitioned vulnerability #2 status from Open to In Progress; key rotation underway.', 'iam-secops', '10.20.99.8', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 36 HOUR)),
('RISK_ADJUSTED',     'target',        3,    'Confirmed High risk tier for payments-ledger-db following PCI scope review.', 'ciso-audit', '10.20.99.3', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 14 DAY)),
('STATUS_UPDATED',    'vulnerability', 9,    'Closed vulnerability #9 after mTLS enforcement and exporter hardening.', 'infra-ops', '10.20.99.21', DATE_SUB(UTC_TIMESTAMP(), INTERVAL 34 DAY));

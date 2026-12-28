-- ==============================================================================
-- Secure API Access Monitoring & Threat Detection
-- MySQL 8.0+ Complete Database Schema
-- Tables: users, api_logs, threat_alerts, login_history, blocked_ips, revoked_tokens
-- ==============================================================================

CREATE DATABASE IF NOT EXISTS api_threat_detection
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE api_threat_detection;

-- 1. Users (RBAC: admin, analyst, user; bcrypt password hashes)
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(160) NOT NULL UNIQUE,
    username VARCHAR(80) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin', 'analyst', 'user') NOT NULL DEFAULT 'user',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    last_login_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_role (role),
    INDEX idx_users_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. API Access Logs (GET, POST, PUT, DELETE request monitoring)
CREATE TABLE IF NOT EXISTS api_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    ip_address VARCHAR(45) NOT NULL,
    http_method VARCHAR(10) NOT NULL,
    endpoint VARCHAR(255) NOT NULL,
    status_code INT NOT NULL,
    response_time_ms FLOAT NOT NULL DEFAULT 0,
    user_agent VARCHAR(255) NULL,
    request_payload_summary VARCHAR(500) NULL,
    is_authenticated TINYINT(1) NOT NULL DEFAULT 0,
    threat_flag TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_api_logs_ip (ip_address),
    INDEX idx_api_logs_method (http_method),
    INDEX idx_api_logs_status (status_code),
    INDEX idx_api_logs_created (created_at),
    INDEX idx_api_logs_threat (threat_flag),
    CONSTRAINT fk_api_logs_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Threat Alerts (Generated security alerts & Gmail notification status)
CREATE TABLE IF NOT EXISTS threat_alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    api_log_id BIGINT NULL,
    threat_type VARCHAR(64) NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    ip_address VARCHAR(45) NOT NULL,
    endpoint VARCHAR(255) NULL,
    request_details TEXT NOT NULL,
    action_taken VARCHAR(255) NOT NULL,
    email_sent TINYINT(1) NOT NULL DEFAULT 0,
    email_status ENUM('sent', 'skipped_duplicate', 'not_configured', 'failed', 'not_required') NOT NULL DEFAULT 'not_required',
    email_error VARCHAR(255) NULL,
    status ENUM('open', 'investigating', 'resolved') NOT NULL DEFAULT 'open',
    resolved_by INT NULL,
    resolved_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_alerts_type (threat_type),
    INDEX idx_alerts_severity (severity),
    INDEX idx_alerts_ip (ip_address),
    INDEX idx_alerts_status (status),
    INDEX idx_alerts_created (created_at),
    CONSTRAINT fk_alerts_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_alerts_api_log
        FOREIGN KEY (api_log_id) REFERENCES api_logs(id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_alerts_resolved_by
        FOREIGN KEY (resolved_by) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Login History (Successful, failed, and blocked authentication attempts)
CREATE TABLE IF NOT EXISTS login_history (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    identifier VARCHAR(160) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent VARCHAR(255) NULL,
    status ENUM('success', 'failed', 'blocked') NOT NULL,
    failure_reason VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_login_ip (ip_address),
    INDEX idx_login_status (status),
    INDEX idx_login_created (created_at),
    CONSTRAINT fk_login_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Blocked IPs (Automated & manual IP containment)
CREATE TABLE IF NOT EXISTS blocked_ips (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL UNIQUE,
    reason VARCHAR(255) NOT NULL,
    threat_type VARCHAR(64) NOT NULL DEFAULT 'MANUAL_BLOCK',
    blocked_by INT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    expires_at DATETIME NULL,
    unblocked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_blocked_active (is_active),
    INDEX idx_blocked_expires (expires_at),
    CONSTRAINT fk_blocked_by_user
        FOREIGN KEY (blocked_by) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Revoked JWT Tokens (Secure server-side logout blacklist)
CREATE TABLE IF NOT EXISTS revoked_tokens (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    jti VARCHAR(64) NOT NULL UNIQUE,
    user_id INT NULL,
    expires_at DATETIME NOT NULL,
    revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_revoked_expires (expires_at),
    CONSTRAINT fk_revoked_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

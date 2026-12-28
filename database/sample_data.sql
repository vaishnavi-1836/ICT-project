-- ==============================================================================
-- Secure API Access Monitoring & Threat Detection
-- MySQL Sample Seed Data (run AFTER schema.sql)
-- NOTE: Passwords below are stored as bcrypt hashes generated for demo accounts:
--   Admin   (vaishnavi127716@gmail.com) -> seeded automatically by app.py using
--                                          ADMIN_INITIAL_PASSWORD from .env
--   Or run app.py once to automatically insert bcrypt hashes safely.
-- ==============================================================================

USE api_threat_detection;

-- Sample API access logs (uses NULL user_id if users haven't been created yet)
INSERT INTO api_logs
    (user_id, ip_address, http_method, endpoint, status_code, response_time_ms,
     user_agent, request_payload_summary, is_authenticated, threat_flag, created_at)
VALUES
    (NULL, '10.0.14.22',      'GET',    '/api/protected/items',             200,  34.2, 'PostmanRuntime/7.43.0',  'Validated list request',              1, 0, DATE_SUB(NOW(), INTERVAL 45 MINUTE)),
    (NULL, '10.0.14.22',      'POST',   '/api/protected/items',             201,  58.7, 'PostmanRuntime/7.43.0',  'Created protected record',            1, 0, DATE_SUB(NOW(), INTERVAL 40 MINUTE)),
    (NULL, '192.168.1.18',    'PUT',    '/api/protected/items/101',         200,  49.1, 'Mozilla/5.0 Chrome/131', 'Updated item metadata',               1, 0, DATE_SUB(NOW(), INTERVAL 35 MINUTE)),
    (NULL, '192.168.1.18',    'DELETE', '/api/protected/items/105',         200,  42.6, 'Mozilla/5.0 Chrome/131', 'Deleted temporary resource',          1, 0, DATE_SUB(NOW(), INTERVAL 30 MINUTE)),
    (NULL, '198.51.100.45',   'GET',    '/api/users',                       401,  12.4, 'curl/8.9.1',             'Missing Bearer JWT token',            0, 1, DATE_SUB(NOW(), INTERVAL 25 MINUTE)),
    (NULL, '185.220.101.1',   'POST',   '/api/auth/login',                  401,  91.0, 'python-requests/2.34.2', 'Repeated failed login attempt',       0, 1, DATE_SUB(NOW(), INTERVAL 20 MINUTE)),
    (NULL, '45.155.205.233',  'GET',    '/api/protected/items?q='' OR 1=1', 400,  15.3, 'ScannerBot/2.4',         'SQL injection signature detected',    0, 1, DATE_SUB(NOW(), INTERVAL 15 MINUTE)),
    (NULL, '203.0.113.99',    'GET',    '/api/protected/items',             429,   8.9, 'python-requests/2.34.2', 'Exceeded 30 req/min rate limit',      1, 1, DATE_SUB(NOW(), INTERVAL 10 MINUTE));

-- Sample Threat Alerts
INSERT INTO threat_alerts
    (user_id, api_log_id, threat_type, severity, ip_address, endpoint,
     request_details, action_taken, email_sent, email_status, email_error, status, created_at)
VALUES
    (NULL, NULL, 'BRUTE_FORCE_ATTACK',   'critical', '185.220.101.1',  '/api/auth/login',
     '7 failed login attempts targeting vaishnavi127716@gmail.com within 2 minutes.',
     'IP auto-blocked for 30 minutes and critical email alert queued.', 0, 'not_configured',
     'Configure SMTP_APP_PASSWORD in .env', 'open', DATE_SUB(NOW(), INTERVAL 20 MINUTE)),
    (NULL, NULL, 'API_ABUSE',            'critical', '45.155.205.233', '/api/protected/items?q='' OR 1=1--',
     'SQL injection signature detected in query parameter.',
     'Request rejected with HTTP 400 Bad Request.', 0, 'not_configured',
     'Configure SMTP_APP_PASSWORD in .env', 'open', DATE_SUB(NOW(), INTERVAL 15 MINUTE)),
    (NULL, NULL, 'RATE_LIMIT_EXCEEDED',  'high',     '203.0.113.99',   '/api/protected/items',
     'Client sent 42 requests in 60 seconds (limit: 30).',
     'HTTP 429 returned and client throttled.', 0, 'not_configured',
     'Configure SMTP_APP_PASSWORD in .env', 'investigating', DATE_SUB(NOW(), INTERVAL 10 MINUTE)),
    (NULL, NULL, 'UNAUTHORIZED_ACCESS',  'high',     '198.51.100.45',  '/api/users',
     'Attempted admin route access without valid JWT token.',
     'Denied with HTTP 401 Unauthorized.', 0, 'skipped_duplicate', NULL, 'open', DATE_SUB(NOW(), INTERVAL 25 MINUTE));

-- Sample Login History
INSERT INTO login_history
    (user_id, identifier, ip_address, user_agent, status, failure_reason, created_at)
VALUES
    (NULL, 'vaishnavi127716@gmail.com', '127.0.0.1',     'Mozilla/5.0 Chrome/131', 'success', NULL, DATE_SUB(NOW(), INTERVAL 50 MINUTE)),
    (NULL, 'vaishnavi127716@gmail.com', '185.220.101.1', 'python-requests/2.34.2', 'failed',  'Invalid password', DATE_SUB(NOW(), INTERVAL 22 MINUTE)),
    (NULL, 'vaishnavi127716@gmail.com', '185.220.101.1', 'python-requests/2.34.2', 'blocked', 'IP blocked after brute-force detection', DATE_SUB(NOW(), INTERVAL 19 MINUTE)),
    (NULL, 'arjun_analyst',             '198.51.100.45', 'curl/8.9.1',             'failed',  'Invalid password', DATE_SUB(NOW(), INTERVAL 26 MINUTE));

-- Sample Blocked IPs
INSERT INTO blocked_ips
    (ip_address, reason, threat_type, blocked_by, is_active, expires_at, created_at)
VALUES
    ('185.220.101.1',  'Brute-force attack detected (7 failed logins).', 'BRUTE_FORCE_ATTACK', NULL, 1, DATE_ADD(NOW(), INTERVAL 30 MINUTE), DATE_SUB(NOW(), INTERVAL 20 MINUTE)),
    ('45.155.205.233', 'Repeated SQL injection probing attempts.',       'API_ABUSE',          NULL, 1, DATE_ADD(NOW(), INTERVAL 6 HOUR),    DATE_SUB(NOW(), INTERVAL 15 MINUTE))
ON DUPLICATE KEY UPDATE reason = VALUES(reason);

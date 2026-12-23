-- ScrapHost Monolith SQLite Schema (scraphost.1209k.com)
--
-- Connection pragmas applied by the server on open:
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

-- All timestamps are stored as UTC ISO-8601 strings (e.g. '2026-12-19T18:30:00Z')
-- so ad-hoc inspection in `sqlite3 -readonly` is immediately human-readable.

-- ---------------------------------------------------------------------------
-- 1. Selectable Base Domains & Route 53 Hosted Zones
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS domains (
    base_domain       TEXT PRIMARY KEY,               -- e.g. 'scraphost.org', '1209a.com', 'selfhost.wtf'
    route53_zone_id   TEXT NOT NULL,                  -- e.g. 'Z0123456789ABCDEF'
    is_primary        INTEGER NOT NULL DEFAULT 0,     -- 1 = main project/download site, 0 = secondary pool domain
    allow_new_claims  INTEGER NOT NULL DEFAULT 1,     -- 0 = grandfathered existing sites only, hidden from new-claim dropdown
    description       TEXT,                           -- Optional short label/vibe note for client dropdown
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_domains_claimable
    ON domains (allow_new_claims, is_primary DESC, base_domain);

-- ---------------------------------------------------------------------------
-- 2. Global Reserved Subdomain Names (Blocked across ALL base domains)
--    Can only be claimed by supplying the server's operator master recovery code.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS reserved_names (
    subdomain         TEXT PRIMARY KEY,               -- Normalized lowercase label: 'abuse', 'www', 'mail', 'paypal', etc.
    category          TEXT NOT NULL,                  -- 'SYSTEM', 'PHISHING', 'OPERATOR'
    reason            TEXT,
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reserved_names_category
    ON reserved_names (category);

-- ---------------------------------------------------------------------------
-- 3. Subdomain Registrations (Scoped per (subdomain, base_domain))
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS registrations (
    registration_id               INTEGER PRIMARY KEY AUTOINCREMENT,
    subdomain                     TEXT NOT NULL,
    base_domain                   TEXT NOT NULL REFERENCES domains(base_domain),
    status                        TEXT NOT NULL DEFAULT 'ACTIVE'
                                      CHECK (status IN ('ACTIVE', 'TOMBSTONED')),
    status_reason                 TEXT,               -- Abuse ticket / operator note when tombstoned

    auth_token_hash               TEXT NOT NULL,      -- Hash of active per-site API token used for DDNS & ACME TXT calls
    recovery_code_hash            TEXT NOT NULL,      -- Hash of site-specific recovery code shown once at creation
    claimed_via_reserved_override INTEGER NOT NULL DEFAULT 0, -- 1 if claimed using operator master recovery code

    -- Currently published Route 53 records (NULL if that protocol hasn't passed Port Test)
    current_ipv6                  TEXT,
    current_ipv4                  TEXT,
    ipv6_updated_at               TEXT,
    ipv4_updated_at               TEXT,

    -- Latest client telemetry snapshot for quick `SELECT` troubleshooting
    last_boot_id                  TEXT,               -- Ephemeral random ID generated per client JVM startup
    last_client_version           TEXT,               -- Semantic version, e.g. '0.1.0'
    last_client_build             TEXT,               -- Build stamp / git short SHA, e.g. '20261219-a4f9c2'
    last_client_os                TEXT,               -- e.g. 'Windows 11', 'macOS 15.2', 'Linux 6.12'

    created_at                    TEXT NOT NULL,
    updated_at                    TEXT NOT NULL,
    last_seen_at                  TEXT NOT NULL,

    UNIQUE (subdomain, base_domain)
);

CREATE INDEX IF NOT EXISTS idx_registrations_domain_status
    ON registrations (base_domain, status);

CREATE INDEX IF NOT EXISTS idx_registrations_current_ipv6
    ON registrations (current_ipv6)
    WHERE current_ipv6 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_registrations_current_ipv4
    ON registrations (current_ipv4)
    WHERE current_ipv4 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_registrations_last_seen
    ON registrations (last_seen_at);

-- ---------------------------------------------------------------------------
-- 4. Registration History (Append-only lifecycle & IP change log)
--    Includes subdomain & base_domain directly so ad-hoc `sqlite3` queries
--    don't require typing a JOIN.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS registration_history (
    event_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    registration_id   INTEGER NOT NULL REFERENCES registrations(registration_id),
    subdomain         TEXT NOT NULL,
    base_domain       TEXT NOT NULL,

    -- e.g. 'CLAIMED', 'IPV6_PUBLISHED', 'IPV6_CLEARED', 'IPV4_PUBLISHED', 'IPV4_CLEARED',
    --      'PORT_TEST_OK', 'PORT_TEST_FAILED', 'ACME_TXT_SET', 'ACME_TXT_CLEARED',
    --      'RECOVERED', 'TOMBSTONED', 'UNSUSPENDED'
    event_type        TEXT NOT NULL,

    caller_ip         TEXT,                           -- Actual source IPv4/IPv6 observed on the HTTPS request
    old_ipv6          TEXT,
    new_ipv6          TEXT,
    old_ipv4          TEXT,
    new_ipv4          TEXT,

    boot_id           TEXT,                           -- Alternating boot_ids = 2 machines fighting; same boot_id = roaming/flapping
    client_version    TEXT,
    client_build      TEXT,
    client_os         TEXT,
    detail            TEXT,                           -- Optional diagnostic summary (e.g. 'ICMPv6 Admin Prohibited', 'UPnP ok')
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reg_history_reg_time
    ON registration_history (registration_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_reg_history_fqdn_time
    ON registration_history (subdomain, base_domain, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_reg_history_event_time
    ON registration_history (event_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_reg_history_caller_ip
    ON registration_history (caller_ip, created_at DESC);

-- ---------------------------------------------------------------------------
-- 5. Cached Router / ISP Troubleshooting Guides (`gethelp`)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS help_guides (
    guide_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    cache_key         TEXT NOT NULL UNIQUE,           -- Canonical key: os|router|asn|v4_status|v6_status|failure_mode

    client_os         TEXT NOT NULL,
    router_type       TEXT NOT NULL,                  -- Sanitized model/vendor string from SSDP/gateway fingerprint
    isp_asn           TEXT NOT NULL,                  -- Server-derived ASN from caller IP (e.g. 'AS20055', 'UNKNOWN')
    isp_name          TEXT NOT NULL,                  -- Server-derived ISP org name (e.g. 'Ziply Fiber')
    ipv4_status       TEXT NOT NULL
                          CHECK (ipv4_status IN ('PUBLIC', 'NAT', 'CGNAT', 'NONE')),
    ipv6_status       TEXT NOT NULL
                          CHECK (ipv6_status IN ('PUBLIC', 'NONE')),
    port_failure_mode TEXT NOT NULL,                  -- e.g. 'IPV6_ICMP_PROHIBITED', 'TIMEOUT', 'CONN_REFUSED', 'NO_PUBLIC_IP'

    guide_markdown    TEXT NOT NULL,                  -- Uses {{LOCAL_IPV6}}, {{LOCAL_IPV4}}, {{GATEWAY_URL}} placeholders
    source            TEXT NOT NULL
                          CHECK (source IN ('GEMINI', 'OPERATOR')),
    model_name        TEXT,                           -- e.g. 'gemini-2.5-flash' (NULL if written manually by operator)
    is_pinned         INTEGER NOT NULL DEFAULT 0,     -- 1 = operator-curated; prevent automated overwrite

    hit_count         INTEGER NOT NULL DEFAULT 0,     -- Tracks which router/ISP combos users hit most often
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    last_served_at    TEXT
);

CREATE INDEX IF NOT EXISTS idx_help_guides_isp_router
    ON help_guides (isp_asn, router_type);

CREATE INDEX IF NOT EXISTS idx_help_guides_hits
    ON help_guides (hit_count DESC);

-- ---------------------------------------------------------------------------
-- 6. Help Call History (`gethelp` timeline — non-PII log of what users fight)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS help_call_history (
    call_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    guide_id          INTEGER REFERENCES help_guides(guide_id),

    cache_result      TEXT NOT NULL
                          CHECK (cache_result IN ('HIT', 'MISS_GENERATED', 'RATE_LIMITED', 'BUDGET_CAPPED', 'ERROR')),

    client_os         TEXT NOT NULL,
    router_type       TEXT NOT NULL,
    isp_asn           TEXT NOT NULL,
    isp_name          TEXT NOT NULL,
    ipv4_status       TEXT NOT NULL,
    ipv6_status       TEXT NOT NULL,
    port_failure_mode TEXT NOT NULL,

    boot_id           TEXT,                           -- Correlates retries within one client session without storing user IP
    client_version    TEXT,
    client_build      TEXT,
    generation_ms     INTEGER,                        -- Gemini latency on cache miss (0 / NULL on cache hit)
    detail            TEXT,                           -- Optional extra failure note or Gemini error message
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_help_calls_time
    ON help_call_history (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_help_calls_isp_router_time
    ON help_call_history (isp_asn, router_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_help_calls_boot_time
    ON help_call_history (boot_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- 7. Abuse Rate-Limiting & Daily Global Budget Caps (e.g. Gemini daily cap)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rate_limit_events (
    event_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    action            TEXT NOT NULL,                  -- 'CLAIM', 'RECOVERY_FAIL', 'PORT_TEST', 'GETHELP_MISS'
    network_key       TEXT NOT NULL,                  -- e.g. 'v4:203.0.113.9', 'v6_64:2601:600:a:b::/64', 'v6_48:2601:600:a::/48'
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_lookup
    ON rate_limit_events (action, network_key, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_rate_limit_prune
    ON rate_limit_events (created_at);

CREATE TABLE IF NOT EXISTS daily_usage_counters (
    usage_date        TEXT NOT NULL,                  -- UTC date 'YYYY-MM-DD'
    metric            TEXT NOT NULL,                  -- 'GEMINI_CALLS', 'NEW_CLAIMS', 'PORT_TESTS'
    count             INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (usage_date, metric)
);

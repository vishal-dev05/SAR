-- 1. USERS TABLE (Guardrail 1: RBAC roles)
CREATE TABLE IF NOT EXISTS users (
    id              BIGSERIAL PRIMARY KEY,
    username        VARCHAR(100) UNIQUE NOT NULL,
    email           VARCHAR(150) UNIQUE NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,
    role            VARCHAR(50) NOT NULL CHECK (role IN ('L1_ANALYST', 'PRINCIPAL_COMPLIANCE_OFFICER')),
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. TRANSACTIONS TABLE (Core Engine + AES-256 Encrypted PII)
CREATE TABLE IF NOT EXISTS transactions (
    id                  BIGSERIAL PRIMARY KEY,
    txn_ref             VARCHAR(100) UNIQUE NOT NULL,
    account_no_enc      TEXT NOT NULL,          -- AES-256 encrypted
    pan_enc             TEXT NOT NULL,          -- AES-256 encrypted
    aadhaar_enc         TEXT,                   -- AES-256 encrypted
    phone_enc           TEXT,                   -- AES-256 encrypted
    ifsc_code           VARCHAR(20),
    ip_address          VARCHAR(50),
    amount_inr          NUMERIC(15, 2) NOT NULL,
    txn_type            VARCHAR(50) NOT NULL,   -- e.g., NEFT, IMPS, CASH_DEPOSIT
    risk_score          INT DEFAULT 0,          -- >= 70 triggers LangGraph4j
    flag_reason         TEXT,                   -- e.g., Structuring < ₹50k
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. SAR CASES TABLE (LangGraph4j Workflow + Guardrail 6: HITL Pause)
CREATE TABLE IF NOT EXISTS sar_cases (
    id                  BIGSERIAL PRIMARY KEY,
    case_ref            VARCHAR(100) UNIQUE NOT NULL,
    transaction_id      BIGINT NOT NULL REFERENCES transactions(id),
    assigned_to         BIGINT REFERENCES users(id),
    status              VARCHAR(50) NOT NULL DEFAULT 'OPEN'
                        CHECK (status IN (
                            'OPEN',
                            'ENRICHING',
                            'AWAITING_OFFICER_APPROVAL',
                            'APPROVED_AND_FILED',
                            'REJECTED'
                        )),
    llm_draft_narrative TEXT,
    final_narrative     TEXT,
    enrichment_json     JSONB,                  -- Data from Razorpay IFSC, OpenSanctions, IP-API
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 4. IMMUTABLE AUDIT LOGS (Guardrail 2: Append-Only)
CREATE TABLE IF NOT EXISTS audit_logs (
    id              BIGSERIAL PRIMARY KEY,
    actor_user_id   BIGINT REFERENCES users(id),
    action          VARCHAR(100) NOT NULL,      -- e.g., CASE_CREATED, OFFICER_APPROVED
    entity_type     VARCHAR(50) NOT NULL,       -- e.g., SAR_CASE, TRANSACTION
    entity_id       BIGINT NOT NULL,
    details         JSONB,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Protect audit_logs from UPDATE or DELETE (makes it truly immutable)
CREATE OR REPLACE FUNCTION prevent_audit_modification()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit logs are immutable and cannot be modified or deleted.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_no_audit_update ON audit_logs;
CREATE TRIGGER trg_no_audit_update
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW EXECUTE FUNCTION prevent_audit_modification();
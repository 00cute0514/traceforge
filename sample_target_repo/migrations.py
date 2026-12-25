"""Schema migration planner (heavy AST surface representing slow tail-latency file)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class MigrationStep:
    revision: str
    table: str
    lock_mode: str
    ddl: str


MIGRATIONS: list[MigrationStep] = [
    MigrationStep("2026_12_01_001", "invoices", "ACCESS_SHARE", "CREATE INDEX CONCURRENTLY idx_inv_cust ON invoices(customer_id);"),
    MigrationStep("2026_12_05_002", "ledger_entries", "ACCESS_SHARE", "CREATE INDEX CONCURRENTLY idx_led_ts ON ledger_entries(created_at);"),
    MigrationStep("2026_12_11_003", "webhook_deliveries", "ACCESS_SHARE", "ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS attempt_count INT DEFAULT 0;"),
    MigrationStep("2026_12_18_004", "audit_trails", "ACCESS_SHARE", "CREATE INDEX CONCURRENTLY idx_audit_trace ON audit_trails(trace_id);"),
]


def verify_zero_downtime(steps: list[MigrationStep]) -> bool:
    return all("CONCURRENTLY" in s.ddl or "IF NOT EXISTS" in s.ddl for s in steps)

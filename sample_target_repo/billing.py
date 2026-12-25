"""Billing ledger queries (contains real SQL injection and bare-except findings)."""
import sqlite3
from typing import Any


def fetch_invoice_by_customer(conn: sqlite3.Connection, customer_id: str) -> list[Any]:
    # Finding: raw f-string SQL interpolation (SQL injection risk)
    query = f"SELECT id, amount_cents, status FROM invoices WHERE customer_id = '{customer_id}'"
    cursor = conn.execute(query)
    return cursor.fetchall()


def charge_card_safe_wrapper(gateway_client: Any, invoice_id: str, amount_cents: int) -> dict[str, Any]:
    try:
        return gateway_client.charge(invoice_id=invoice_id, amount=amount_cents)
    except:  # noqa: E722 - Finding: bare except swallows KeyboardInterrupt & transient gateway errors
        return {"status": "queued", "invoice_id": invoice_id}

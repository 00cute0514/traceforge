"""Playwright E2E tests for Desktop (1440x900) and Mobile (390x844) Web Console.

Verifies:
- Zero console errors, zero uncaught page errors
- Zero horizontal overflow (scrollWidth <= clientWidth) across every tab and viewport
- Full interactive benchmark execution through real sentry-sdk envelope ingestion
- Invalid DSN graceful error handling (no crash)
"""
from __future__ import annotations

import glob
import os
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from traceforge.config import TraceForgeConfig
from traceforge.server import create_app


def _launch_chromium(p):
    """Launch Playwright Chromium, falling back to system Chrome or cached ms-playwright binary."""
    try:
        return p.chromium.launch(headless=True)
    except Exception:
        pass
    local_app = os.environ.get("LOCALAPPDATA", "")
    candidates = sorted(
        glob.glob(os.path.join(local_app, "ms-playwright", "chromium-*", "chrome-win*", "chrome.exe"))
        + glob.glob(
            os.path.join(
                local_app,
                "ms-playwright",
                "chromium_headless_shell-*",
                "chrome-headless-shell-win*",
                "chrome-headless-shell.exe",
            )
        ),
        reverse=True,
    )
    for exe in candidates:
        if os.path.exists(exe):
            return p.chromium.launch(headless=True, executable_path=exe)
    return p.chromium.launch(headless=True, channel="chrome")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_server_url(tmp_path_factory: pytest.TempPathFactory):
    port = _find_free_port()
    db_path = tmp_path_factory.mktemp("e2e_db") / "e2e.sqlite3"
    cfg = TraceForgeConfig(host="127.0.0.1", port=port, db_path=db_path)
    app = create_app(cfg, seed_on_start=False, use_local_http=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.time() + 10.0
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "Uvicorn test server failed to start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5.0)


def _assert_zero_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        "() => ({ scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth })"
    )
    assert metrics["scrollW"] <= metrics["clientW"], (
        f"Horizontal overflow on {label}: scrollWidth={metrics['scrollW']} > clientWidth={metrics['clientW']}"
    )


def test_desktop_and_mobile_e2e_zero_overflow(live_server_url: str) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_responses: list[str] = []

    with sync_playwright() as p:
        browser = _launch_chromium(p)
        try:
            # 1. Desktop 1440x900 full interactive flow
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on(
                "response",
                lambda r: failed_responses.append(f"{r.status} {r.url}") if r.status >= 400 else None,
            )

            page.goto(live_server_url, wait_until="networkidle")
            _assert_zero_horizontal_overflow(page, "desktop:initial")

            # Run full 3-scenario benchmark
            page.click("#btn-run-benchmark")
            page.wait_for_function(
                "() => Number(document.getElementById('kpi-runs').textContent.replace(/,/g, '')) >= 6",
                timeout=20000,
            )
            _assert_zero_horizontal_overflow(page, "desktop:waterfall")

            # Click a span row to inspect its Sentry attributes
            page.locator(".wf-row").nth(1).click()
            assert "gen_ai." in page.locator("#insp-op").text_content()

            # Check Compare tab across all 3 scenarios + P2-2 target file chips in fanout
            page.click('[data-tab="compare"]')
            for sc in ("retry_storm", "schema_drift", "fanout_bottleneck"):
                page.click(f'[data-compare="{sc}"]')
                page.wait_for_timeout(150)
                _assert_zero_horizontal_overflow(page, f"desktop:compare:{sc}")
            fanout_text = page.locator("#compare-after-col").text_content() or ""
            for fname in ("auth.py", "billing.py", "webhooks.py", "db_pool.py", "cache.py", "migrations.py"):
                assert fname in fanout_text, f"Missing target file chip {fname} in fanout waterfall"

            # Check AI Agents Dashboard tab + P2-2 clean truncation (no mid-word '(inte')
            page.click('[data-tab="dashboard"]')
            page.wait_for_timeout(150)
            assert "scan_repository_ast" in page.locator("#tools-table").text_content()
            events_text = page.locator("#events-table").text_content() or ""
            assert "PayloadTooLargeError" in events_text
            assert "(inte" not in events_text, "Mid-word truncation '(inte' must not appear in events table"
            _assert_zero_horizontal_overflow(page, "desktop:dashboard")

            # Check Conversations & Hallucination Audit tab
            page.click('[data-tab="conversations"]')
            page.wait_for_timeout(200)
            assert "Contradiction Detected" in page.locator("#conv-replay").text_content()
            _assert_zero_horizontal_overflow(page, "desktop:conversations")

            # Graceful invalid DSN rejection
            page.fill("#dsn-input", "not-a-valid-dsn")
            page.click("#btn-connect-dsn")
            page.wait_for_selector("#status-banner.err", timeout=5000)
            assert "DSN" in page.locator("#status-banner").text_content()

            # Assert zero console/page/HTTP errors during all normal interactions before intentional 502 test
            assert not failed_responses, f"HTTP >=400 responses: {failed_responses}"
            assert not console_errors, f"Browser console errors: {console_errors}"
            assert not page_errors, f"Uncaught page errors: {page_errors}"

            # P0-1 regression: unreachable live DSN must display error banner (never false green success)
            page.fill("#dsn-input", "http://unreachablekey@127.0.0.1:1/99")
            page.click("#btn-connect-dsn")
            page.wait_for_function(
                "() => { const el = document.getElementById('status-banner'); "
                "return el && el.classList.contains('err') && (el.textContent || '').toLowerCase().includes('failed'); }",
                timeout=15000,
            )
            assert "failed" in (page.locator("#status-banner").text_content() or "").lower()
            # Filter expected 502 from the intentional unreachable DSN verification test
            failed_responses[:] = [r for r in failed_responses if "/api/sentry/dsn" not in r]
            console_errors[:] = [c for c in console_errors if "502" not in c]

            # 2. Mobile 390x844 full tab overflow verification
            m_page = browser.new_page(viewport={"width": 390, "height": 844})
            m_page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            m_page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            m_page.goto(live_server_url, wait_until="networkidle")
            m_page.wait_for_function(
                "() => Number(document.getElementById('kpi-runs').textContent.replace(/,/g, '')) >= 6",
                timeout=10000,
            )
            for tab in ("waterfall", "compare", "dashboard", "conversations"):
                m_page.click(f'[data-tab="{tab}"]')
                m_page.wait_for_timeout(180)
                _assert_zero_horizontal_overflow(m_page, f"mobile:{tab}")

        finally:
            browser.close()

    assert not failed_responses, f"HTTP >=400 responses: {failed_responses}"
    assert not console_errors, f"Browser console errors: {console_errors}"
    assert not page_errors, f"Uncaught page errors: {page_errors}"

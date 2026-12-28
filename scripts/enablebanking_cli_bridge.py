#!/usr/bin/env python3
"""Zero-dependency Python subprocess bridge for `enablebanking-diagnose --json`.

Enables Python applications to verify live banks and fetch normalized balances +
quirk-safe transactions directly through `rs-enablebanking` without duplicating RS256
signing, pagination, or European ASPSP quirk logic.

Scope:
    This bridge intentionally wraps the 6 high-level workflow subcommands
    (`app`, `aspsps`, `auth-start`, `auth-complete`, `fetch-all`, `revoke`).
    Callers needing granular subcommands (`session`, `accounts`, `balances`,
    `transactions`) or advanced CLI flags (`--psu-ip`, `--psu-user-agent`,
    `--safety-hours`, `--max-pages`) can invoke `enablebanking-diagnose` directly.

All credentials are passed via environment variables (`ENABLEBANKING_APP_ID`,
`ENABLEBANKING_PRIVATE_KEY_PATH`) and never hardcoded.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any


class EnableBankingCliError(RuntimeError):
    """Raised when `enablebanking-diagnose` exits with a non-zero status."""


class EnableBankingCliBridge:
    """Thin wrapper around the 6 high-level `enablebanking-diagnose --json` workflows.

    Wraps `app`, `aspsps`, `auth-start`, `auth-complete`, `fetch-all`, and `revoke`.
    For granular `session`, `accounts`, `balances`, or `transactions` queries, or
    advanced flags (`--psu-ip`, `--psu-user-agent`, `--safety-hours`, `--max-pages`),
    invoke the `enablebanking-diagnose` binary directly.
    """

    def __init__(
        self,
        binary: str | Path = "target/debug/enablebanking-diagnose",
        app_id: str | None = None,
        key_file: str | Path | None = None,
        base_url: str | None = None,
        allow_insecure_loopback: bool = False,
    ) -> None:
        self.binary = str(binary)
        self.app_id = app_id or os.environ.get("ENABLEBANKING_APP_ID")
        self.key_file = str(key_file) if key_file else os.environ.get("ENABLEBANKING_PRIVATE_KEY_PATH")
        self.base_url = base_url or os.environ.get("ENABLEBANKING_BASE_URL")
        self.allow_insecure_loopback = allow_insecure_loopback

    def _run(self, *sub_args: str) -> dict[str, Any]:
        cmd = [self.binary, "--json"]
        if self.app_id:
            cmd.extend(["--app-id", self.app_id])
        if self.key_file:
            cmd.extend(["--key-file", self.key_file])
        if self.base_url:
            cmd.extend(["--base-url", self.base_url])
        if self.allow_insecure_loopback:
            cmd.append("--allow-insecure-loopback")
        cmd.extend(sub_args)

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise EnableBankingCliError(proc.stderr.strip() or f"CLI exited {proc.returncode}")

        envelope = json.loads(proc.stdout)
        if envelope.get("format") != "enablebanking-diagnose/1":
            raise EnableBankingCliError(f"unexpected JSON format: {envelope.get('format')!r}")
        return envelope["data"]

    def application(self) -> dict[str, Any]:
        return self._run("app")["application"]

    def list_aspsps(
        self,
        country: str = "DE",
        psu_type: str = "personal",
        service: str = "AIS",
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        args = ["aspsps", "--country", country, "--psu-type", psu_type, "--service", service]
        if search:
            args.extend(["--search", search])
        return self._run(*args)["aspsps"]

    def start_auth(
        self,
        bank_name: str,
        country: str,
        redirect_url: str,
        pending_out: str | Path,
        psu_type: str = "personal",
    ) -> dict[str, Any]:
        return self._run(
            "auth-start",
            "--bank",
            bank_name,
            "--country",
            country,
            "--redirect-url",
            redirect_url,
            "--psu-type",
            psu_type,
            "--pending-out",
            str(pending_out),
        )

    def complete_auth(
        self,
        pending_path: str | Path,
        callback_url: str,
        session_out: str | Path,
    ) -> dict[str, Any]:
        return self._run(
            "auth-complete",
            "--pending",
            str(pending_path),
            "--callback",
            callback_url,
            "--session-out",
            str(session_out),
        )

    def fetch_all(
        self,
        session_path: str | Path,
        date_from: str | None = None,
        date_to: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        args = ["fetch-all", "--session", str(session_path)]
        if date_from:
            args.extend(["--from", date_from])
        if date_to:
            args.extend(["--to", date_to])
        if status:
            args.extend(["--status", status])
        return self._run(*args)

    def revoke(self, session_path: str | Path) -> dict[str, Any]:
        return self._run("revoke", "--session", str(session_path))


if __name__ == "__main__":
    print(
        "Usage example (build CLI first with `cargo build -p enablebanking-diagnose`):\n"
        "  from scripts.enablebanking_cli_bridge import EnableBankingCliBridge\n"
        "  bridge = EnableBankingCliBridge()\n"
        "  print(bridge.application())\n"
        "  data = bridge.fetch_all('./my.session.json', date_from='2026-12-01', status='BOOK')"
    )

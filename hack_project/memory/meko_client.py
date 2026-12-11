import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib import error, request

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "fraud_sim.sqlite"

load_dotenv(BASE_DIR / ".env")


class MekoMemoryClient:
    """
    Shared memory and trace layer backed by Meko (datapack-scoped)
    with a local SQLite mirror for reliable offline/audit inspection.
    """

    def __init__(self, shared_enabled: bool = True) -> None:
        self.shared_enabled = shared_enabled
        self.mcp_url = os.getenv("MEKO_MCP_URL", "https://mcp.mekodata.ai/mcp").rstrip("/")
        self.api_key = os.getenv("MEKO_API_KEY", "").strip()
        self.datapack_id = os.getenv("MEKO_DATAPACK_ID", "").strip()
        self._init_local_mirror()

    def _init_local_mirror(self) -> None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS shared_signals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                datapack_id TEXT,
                account_id TEXT,
                channel TEXT,
                signal_type TEXT,
                risk_delta INTEGER,
                summary TEXT,
                metadata_json TEXT,
                created_at TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS confirmed_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                datapack_id TEXT,
                pattern_name TEXT,
                signature_json TEXT,
                description TEXT,
                created_at TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS decision_traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_mode TEXT,
                event_id TEXT,
                account_id TEXT,
                channel TEXT,
                risk_score INTEGER,
                decision TEXT,
                signals_json TEXT,
                retrieved_memories_json TEXT,
                explanation TEXT,
                is_ato_attack INTEGER,
                attack_id TEXT,
                attack_step INTEGER,
                created_at TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS meko_remote_calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                method TEXT,
                payload_json TEXT,
                status_code INTEGER,
                response_preview TEXT,
                created_at TEXT
            )
            """
        )
        conn.commit()
        conn.close()

    def _call_mcp_jsonrpc(self, method: str, params: dict[str, Any]) -> dict[str, Any] | None:
        if not self.api_key or not self.mcp_url:
            return None

        body = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }).encode("utf-8")

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {self.api_key}",
            "X-API-Key": self.api_key,
            "X-Datapack-Id": self.datapack_id,
        }

        req = request.Request(self.mcp_url, data=body, headers=headers, method="POST")
        status_code = 0
        preview = ""
        try:
            with request.urlopen(req, timeout=5) as resp:
                status_code = resp.getcode()
                raw = resp.read().decode("utf-8", errors="replace")
                preview = raw[:300]
                parsed = json.loads(raw) if raw.strip().startswith("{") else {"raw": preview}
                self._log_remote_call(method, params, status_code, preview)
                return parsed
        except error.HTTPError as exc:
            status_code = exc.code
            preview = exc.read().decode("utf-8", errors="replace")[:300]
            self._log_remote_call(method, params, status_code, preview)
            return None
        except Exception as exc:
            self._log_remote_call(method, params, 0, str(exc)[:300])
            return None

    def _log_remote_call(self, method: str, params: dict[str, Any], status_code: int, preview: str) -> None:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO meko_remote_calls (method, payload_json, status_code, response_preview, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                method,
                json.dumps(params),
                status_code,
                preview,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
        conn.close()

    def write_signal(
        self,
        account_id: str,
        channel: str,
        signal_type: str,
        risk_delta: int,
        summary: str,
        metadata: dict[str, Any],
    ) -> None:
        if not self.shared_enabled:
            return

        now = datetime.now(timezone.utc).isoformat()
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO shared_signals
                (datapack_id, account_id, channel, signal_type, risk_delta, summary, metadata_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.datapack_id,
                account_id,
                channel,
                signal_type,
                risk_delta,
                summary,
                json.dumps(metadata),
                now,
            ),
        )
        conn.commit()
        conn.close()

        self._call_mcp_jsonrpc(
            "tools/call",
            {
                "name": "write_memory",
                "arguments": {
                    "datapack_id": self.datapack_id,
                    "content": f"[{channel.upper()}] {account_id}: {summary} (signal={signal_type}, delta={risk_delta})",
                    "metadata": {
                        "type": "risk_signal",
                        "account_id": account_id,
                        "channel": channel,
                        "signal_type": signal_type,
                        "risk_delta": risk_delta,
                        **metadata,
                    },
                },
            },
        )

    def read_account_signals(self, account_id: str, limit: int = 10) -> list[dict[str, Any]]:
        if not self.shared_enabled:
            return []

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT channel, signal_type, risk_delta, summary, metadata_json, created_at
            FROM shared_signals
            WHERE datapack_id = ? AND account_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (self.datapack_id, account_id, limit),
        ).fetchall()
        conn.close()

        return [
            {
                "channel": r["channel"],
                "signal_type": r["signal_type"],
                "risk_delta": r["risk_delta"],
                "summary": r["summary"],
                "metadata": json.loads(r["metadata_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def promote_confirmed_pattern(
        self,
        pattern_name: str,
        signature: dict[str, Any],
        description: str,
    ) -> None:
        if not self.shared_enabled:
            return

        now = datetime.now(timezone.utc).isoformat()
        conn = sqlite3.connect(DB_PATH)
        existing = conn.execute(
            "SELECT id FROM confirmed_patterns WHERE datapack_id = ? AND pattern_name = ?",
            (self.datapack_id, pattern_name),
        ).fetchone()
        if not existing:
            conn.execute(
                """
                INSERT INTO confirmed_patterns (datapack_id, pattern_name, signature_json, description, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (self.datapack_id, pattern_name, json.dumps(signature), description, now),
            )
            conn.commit()
        conn.close()

        self._call_mcp_jsonrpc(
            "tools/call",
            {
                "name": "write_memory",
                "arguments": {
                    "datapack_id": self.datapack_id,
                    "content": f"CONFIRMED_PATTERN [{pattern_name}]: {description}",
                    "metadata": {
                        "type": "confirmed_pattern",
                        "pattern_name": pattern_name,
                        "signature": signature,
                    },
                },
            },
        )

    def match_confirmed_patterns(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        if not self.shared_enabled:
            return []

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT pattern_name, signature_json, description FROM confirmed_patterns WHERE datapack_id = ?",
            (self.datapack_id,),
        ).fetchall()
        conn.close()

        matches = []
        dev = payload.get("device_id")
        ip = payload.get("ip_address")
        country = payload.get("country")

        for r in rows:
            sig = json.loads(r["signature_json"] or "{}")
            reasons = []
            if dev and dev in sig.get("devices", []):
                reasons.append(f"device {dev}")
            if ip and ip in sig.get("ips", []):
                reasons.append(f"IP {ip}")
            if country and country in sig.get("countries", []) and payload.get("txn_type") in {"probe_test_txn", "large_wire_transfer"}:
                reasons.append(f"high-risk geo {country}")
            if reasons:
                matches.append({
                    "pattern_name": r["pattern_name"],
                    "description": r["description"],
                    "matched_on": reasons,
                })
        return matches

    def log_decision_trace(
        self,
        run_mode: str,
        event: dict[str, Any],
        risk_score: int,
        decision: str,
        signals: list[dict[str, Any]],
        retrieved_memories: list[dict[str, Any]],
        explanation: str,
    ) -> None:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO decision_traces
                (run_mode, event_id, account_id, channel, risk_score, decision,
                 signals_json, retrieved_memories_json, explanation,
                 is_ato_attack, attack_id, attack_step, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_mode,
                event["event_id"],
                event["account_id"],
                event["channel"],
                risk_score,
                decision,
                json.dumps(signals),
                json.dumps(retrieved_memories),
                explanation,
                1 if event.get("is_ato_attack") else 0,
                event.get("attack_id"),
                event.get("attack_step"),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
        conn.close()

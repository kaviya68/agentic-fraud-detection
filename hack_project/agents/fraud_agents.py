from typing import Any

from memory.meko_client import MekoMemoryClient

HOME_COUNTRIES = {"IN"}


class BaseChannelAgent:
    channel_name: str = ""

    def __init__(self, memory: MekoMemoryClient) -> None:
        self.memory = memory

    def inspect(self, account_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
        raise NotImplementedError

    def _emit(
        self,
        account_id: str,
        signal_type: str,
        risk_delta: int,
        summary: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        sig = {
            "channel": self.channel_name,
            "signal_type": signal_type,
            "risk_delta": risk_delta,
            "summary": summary,
        }
        self.memory.write_signal(
            account_id=account_id,
            channel=self.channel_name,
            signal_type=signal_type,
            risk_delta=risk_delta,
            summary=summary,
            metadata=metadata,
        )
        return sig


class LoginAgent(BaseChannelAgent):
    channel_name = "login"

    def inspect(self, account_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
        signals = []
        failed_5m = int(payload.get("failed_attempts_5m", 0) or 0)
        status = payload.get("status", "success")
        country = payload.get("country", "IN")
        city = payload.get("city", "")

        if failed_5m >= 5 or status == "success_after_burst":
            signals.append(
                self._emit(
                    account_id,
                    "credential_stuffing_burst",
                    28,
                    f"Login burst detected ({failed_5m} failed attempts in 5m, status={status})",
                    {"failed_attempts_5m": failed_5m, "ip_address": payload.get("ip_address")},
                )
            )
        elif failed_5m >= 1:
            signals.append(
                self._emit(
                    account_id,
                    "minor_failed_login",
                    8,
                    f"{failed_5m} prior failed login attempt(s) before session",
                    {"failed_attempts_5m": failed_5m},
                )
            )

        if country not in HOME_COUNTRIES:
            signals.append(
                self._emit(
                    account_id,
                    "foreign_login_location",
                    22,
                    f"Login from non-domestic location ({city}, {country})",
                    {"city": city, "country": country, "ip_address": payload.get("ip_address")},
                )
            )
        return signals


class DeviceAgent(BaseChannelAgent):
    channel_name = "device"

    def inspect(self, account_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
        signals = []
        trust = payload.get("trust_level", "trusted")
        dev_id = payload.get("device_id", "")
        mismatch = bool(payload.get("fingerprint_mismatch", False))

        if trust == "unknown_new_device" or dev_id.startswith("DEV_ATK_") or mismatch:
            signals.append(
                self._emit(
                    account_id,
                    "unrecognized_device_fingerprint",
                    26,
                    f"Unrecognized/high-risk device ({dev_id}, trust={trust}, mismatch={mismatch})",
                    {"device_id": dev_id, "ip_address": payload.get("ip_address")},
                )
            )
        elif trust == "unverified":
            signals.append(
                self._emit(
                    account_id,
                    "unverified_device",
                    10,
                    f"Unverified device seen ({dev_id})",
                    {"device_id": dev_id},
                )
            )
        return signals


class SupportAgent(BaseChannelAgent):
    channel_name = "password_reset"

    def inspect(self, account_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
        signals = []
        initiated_by_user = payload.get("initiated_by_user", True)
        reset_channel = payload.get("reset_channel", "self_service_web")

        if initiated_by_user is False or reset_channel == "email_link_after_login":
            signals.append(
                self._emit(
                    account_id,
                    "suspicious_password_reset",
                    27,
                    f"Password reset via {reset_channel} (user_initiated={initiated_by_user})",
                    {"reset_channel": reset_channel, "device_id": payload.get("device_id")},
                )
            )
        return signals


class TransactionAgent(BaseChannelAgent):
    channel_name = "transaction"

    def inspect(self, account_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
        signals = []
        amount = float(payload.get("amount", 0.0) or 0.0)
        txn_type = payload.get("txn_type", "upi_or_card")
        is_new_payee = bool(payload.get("is_new_payee", False))

        if txn_type == "probe_test_txn" or (amount <= 25.0 and is_new_payee):
            signals.append(
                self._emit(
                    account_id,
                    "small_probe_transaction",
                    24,
                    f"Low-value probe transaction ({amount:.2f} INR) to new payee",
                    {"amount": amount, "txn_type": txn_type, "device_id": payload.get("device_id")},
                )
            )
        elif txn_type == "large_wire_transfer" or amount >= 25000.0:
            signals.append(
                self._emit(
                    account_id,
                    "high_value_transfer_attempt",
                    45,
                    f"High-value transfer attempt ({amount:.2f} INR, type={txn_type})",
                    {"amount": amount, "txn_type": txn_type, "device_id": payload.get("device_id")},
                )
            )
        elif is_new_payee:
            signals.append(
                self._emit(
                    account_id,
                    "new_payee_transaction",
                    12,
                    f"Transaction ({amount:.2f} INR) to new payee",
                    {"amount": amount},
                )
            )
        return signals


class FraudDecisionAgent:
    def __init__(self, memory: MekoMemoryClient) -> None:
        self.memory = memory
        self.agents = {
            "login": LoginAgent(memory),
            "device": DeviceAgent(memory),
            "password_reset": SupportAgent(memory),
            "transaction": TransactionAgent(memory),
        }

    def evaluate_event(self, event: dict[str, Any]) -> dict[str, Any]:
        account_id = event["account_id"]
        channel = event["channel"]
        payload = event.get("payload") or {}
        run_mode = "shared_meko" if self.memory.shared_enabled else "isolated_no_memory"

        agent = self.agents.get(channel)
        current_signals = agent.inspect(account_id, payload) if agent else []

        retrieved_memories: list[dict[str, Any]] = []
        cross_channel_bonus = 0
        pattern_bonus = 0

        if self.memory.shared_enabled:
            history = self.memory.read_account_signals(account_id, limit=8)
            prior_signals = history[len(current_signals) :] if len(history) >= len(current_signals) else []
            for item in prior_signals:
                retrieved_memories.append({
                    "source": "collective_memory",
                    "channel": item["channel"],
                    "signal_type": item["signal_type"],
                    "summary": item["summary"],
                })

            prior_channels = {m["channel"] for m in retrieved_memories}
            current_channels = {s["channel"] for s in current_signals}
            distinct_channels = prior_channels | current_channels

            if len(distinct_channels) >= 2 and current_signals and retrieved_memories:
                cross_channel_bonus = 12 if len(distinct_channels) == 2 else 22

            matched_patterns = self.memory.match_confirmed_patterns(payload)
            for pat in matched_patterns:
                pattern_bonus += 20
                retrieved_memories.append({
                    "source": "confirmed_pattern",
                    "pattern_name": pat["pattern_name"],
                    "matched_on": pat["matched_on"],
                    "description": pat["description"],
                })

        raw_current = sum(s["risk_delta"] for s in current_signals)
        if self.memory.shared_enabled:
            base_current = raw_current
            prior_risk = min(18, 6 * len([m for m in retrieved_memories if m.get("source") == "collective_memory"]))
        else:
            base_current = int(round(raw_current * 0.7))
            prior_risk = 0

        risk_score = max(0, min(100, base_current + prior_risk + cross_channel_bonus + pattern_bonus))

        if risk_score >= 70:
            decision = "Block"
        elif risk_score >= 40:
            decision = "Step-Up"
        else:
            decision = "Allow"

        if self.memory.shared_enabled and decision == "Block":
            dev_id = payload.get("device_id")
            ip_addr = payload.get("ip_address")
            country = payload.get("country")
            if dev_id or ip_addr:
                pat_key = f"ATO_SIG_{dev_id or ip_addr}"
                self.memory.promote_confirmed_pattern(
                    pattern_name=pat_key,
                    signature={
                        "devices": [dev_id] if dev_id else [],
                        "ips": [ip_addr] if ip_addr else [],
                        "countries": [country] if country and country not in HOME_COUNTRIES else [],
                    },
                    description="Confirmed multi-signal account takeover chain indicator.",
                )

        explanation = self._build_explanation(
            event=event,
            risk_score=risk_score,
            decision=decision,
            current_signals=current_signals,
            retrieved_memories=retrieved_memories,
            cross_channel_bonus=cross_channel_bonus,
            pattern_bonus=pattern_bonus,
        )

        self.memory.log_decision_trace(
            run_mode=run_mode,
            event=event,
            risk_score=risk_score,
            decision=decision,
            signals=current_signals,
            retrieved_memories=retrieved_memories,
            explanation=explanation,
        )

        return {
            "event_id": event["event_id"],
            "account_id": account_id,
            "channel": channel,
            "risk_score": risk_score,
            "decision": decision,
            "signals": current_signals,
            "retrieved_memories": retrieved_memories,
            "explanation": explanation,
        }

    def _build_explanation(
        self,
        event: dict[str, Any],
        risk_score: int,
        decision: str,
        current_signals: list[dict[str, Any]],
        retrieved_memories: list[dict[str, Any]],
        cross_channel_bonus: int,
        pattern_bonus: int,
    ) -> str:
        parts = [
            f"Event {event['event_id']} ({event['channel']}) on {event['account_id']} -> {decision} (score={risk_score}/100)."
        ]
        if current_signals:
            sig_txt = "; ".join(f"{s['summary']} (+{s['risk_delta']})" for s in current_signals)
            parts.append(f"Current signals: {sig_txt}.")
        else:
            parts.append("Current signals: none anomalous.")

        if self.memory.shared_enabled:
            mem_signals = [m for m in retrieved_memories if m.get("source") == "collective_memory"]
            pat_mems = [m for m in retrieved_memories if m.get("source") == "confirmed_pattern"]
            if mem_signals:
                mem_txt = "; ".join(f"[{m['channel']}] {m['summary']}" for m in mem_signals[:4])
                parts.append(f"Shared memory recalled ({len(mem_signals)} prior): {mem_txt}.")
            if cross_channel_bonus > 0:
                parts.append(f"Cross-channel correlation bonus: +{cross_channel_bonus}.")
            if pat_mems:
                pat_txt = "; ".join(f"{p['pattern_name']} ({', '.join(p['matched_on'])})" for p in pat_mems)
                parts.append(f"Confirmed attack pattern matched (+{pattern_bonus}): {pat_txt}.")
        else:
            parts.append("Shared memory disabled (isolated agent mode).")

        return " ".join(parts)

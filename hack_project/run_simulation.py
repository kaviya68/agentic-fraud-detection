import json
import sqlite3
from pathlib import Path
from typing import Any

import pandas as pd

from agents.fraud_agents import FraudDecisionAgent
from memory.meko_client import DB_PATH, MekoMemoryClient

BASE_DIR = Path(__file__).resolve().parent
EVENTS_JSON_PATH = BASE_DIR / "data" / "events_2000.json"


def reset_sim_tables() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    for tbl in ("shared_signals", "confirmed_patterns", "decision_traces"):
        cur.execute(f"DROP TABLE IF EXISTS {tbl}")
    conn.commit()
    conn.close()


def run_mode(events: list[dict[str, Any]], shared_enabled: bool) -> pd.DataFrame:
    memory = MekoMemoryClient(shared_enabled=shared_enabled)
    decision_agent = FraudDecisionAgent(memory=memory)

    results: list[dict[str, Any]] = []
    for evt in events:
        out = decision_agent.evaluate_event(evt)
        results.append({
            "run_mode": "shared_meko" if shared_enabled else "isolated_no_memory",
            "event_id": evt["event_id"],
            "timestamp": evt["timestamp"],
            "account_id": evt["account_id"],
            "channel": evt["channel"],
            "risk_score": out["risk_score"],
            "decision": out["decision"],
            "is_ato_attack": bool(evt.get("is_ato_attack")),
            "attack_id": evt.get("attack_id"),
            "attack_step": evt.get("attack_step"),
            "total_attack_steps": evt.get("total_attack_steps"),
            "explanation": out["explanation"],
        })
    return pd.DataFrame(results)


def evaluate_mode(df: pd.DataFrame) -> dict[str, Any]:
    normal_df = df[~df["is_ato_attack"]]
    fp_block_or_stepup = int(normal_df["decision"].isin(["Block", "Step-Up"]).sum())
    fp_block_only = int((normal_df["decision"] == "Block").sum())

    ato_df = df[df["is_ato_attack"]].copy()
    caught_before_completion = 0
    steps_early_list: list[int] = []
    total_chains = int(ato_df["attack_id"].nunique())

    for _, grp in ato_df.groupby("attack_id"):
        grp_sorted = grp.sort_values("attack_step")
        final_step = int(grp_sorted["total_attack_steps"].iloc[0])
        flagged_steps = grp_sorted[grp_sorted["decision"].isin(["Step-Up", "Block"])]["attack_step"]
        if not flagged_steps.empty:
            first_flagged_step = int(flagged_steps.min())
            if first_flagged_step < final_step:
                caught_before_completion += 1
                steps_early_list.append(final_step - first_flagged_step)

    avg_steps_early = round(sum(steps_early_list) / len(steps_early_list), 2) if steps_early_list else 0.0
    return {
        "mode": df["run_mode"].iloc[0],
        "total_events": len(df),
        "ato_chains_total": total_chains,
        "caught_before_completion": caught_before_completion,
        "avg_steps_early": avg_steps_early,
        "false_positives_stepup_or_block": fp_block_or_stepup,
        "false_positives_block_only": fp_block_only,
    }


def print_trace_walkthroughs(shared_df: pd.DataFrame, count: int = 3) -> None:
    print("\n" + "=" * 72)
    print(f"DECISION TRACE WALKTHROUGHS (SHARED MEKO - TOP {count} FLAGGED ATO EVENTS)")
    print("=" * 72)
    sample = shared_df[shared_df["is_ato_attack"] & shared_df["decision"].isin(["Step-Up", "Block"])].head(count)
    for idx, (_, row) in enumerate(sample.iterrows(), start=1):
        print(f"\n--- Trace #{idx} | {row['attack_id']} (Step {row['attack_step']}/{row['total_attack_steps']}) ---")
        print(f"Event ID : {row['event_id']} | Account: {row['account_id']} | Channel: {row['channel']}")
        print(f"Decision : {row['decision']} | Risk Score: {row['risk_score']}/100")
        print(f"Trace    : {row['explanation']}")


def main() -> None:
    if not EVENTS_JSON_PATH.exists():
        raise FileNotFoundError(f"Missing {EVENTS_JSON_PATH}. Run data/generate_events.py first.")

    with open(EVENTS_JSON_PATH, "r", encoding="utf-8") as f:
        events = json.load(f)

    reset_sim_tables()
    shared_df = run_mode(events, shared_enabled=True)
    isolated_df = run_mode(events, shared_enabled=False)

    shared_metrics = evaluate_mode(shared_df)
    isolated_metrics = evaluate_mode(isolated_df)

    comparison = pd.DataFrame([shared_metrics, isolated_metrics])
    print("\n" + "=" * 72)
    print("EVALUATION COMPARISON: SHARED MEKO vs. ISOLATED AGENTS")
    print("=" * 72)
    print(comparison.to_string(index=False))

    print_trace_walkthroughs(shared_df, count=3)

    # Save full run summary CSV for dashboard / inspection
    combined = pd.concat([shared_df, isolated_df], ignore_index=True)
    combined.to_csv(BASE_DIR / "data" / "simulation_results.csv", index=False)
    print("\nSaved full results to data/simulation_results.csv and SQLite decision_traces.")


if __name__ == "__main__":
    main()

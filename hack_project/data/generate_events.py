import json
import random
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
from faker import Faker

fake = Faker()
random.seed(42)
Faker.seed(42)

BASE_DIR = Path(__file__).resolve().parent
EVENTS_JSON_PATH = BASE_DIR / "events_2000.json"
EVENTS_CSV_PATH = BASE_DIR / "events_2000.csv"
DB_PATH = BASE_DIR / "fraud_sim.sqlite"

NUM_ACCOUNTS = 80
TARGET_TOTAL_EVENTS = 2000


def build_accounts(n: int = NUM_ACCOUNTS) -> list[dict]:
    cities = [
        ("Chennai", "IN", 13.0827, 80.2707),
        ("Coimbatore", "IN", 11.0168, 76.9558),
        ("Bengaluru", "IN", 12.9716, 77.5946),
        ("Hyderabad", "IN", 17.3850, 78.4867),
        ("Mumbai", "IN", 19.0760, 72.8777),
    ]
    accounts = []
    for i in range(1, n + 1):
        city, country, lat, lon = random.choice(cities)
        accounts.append({
            "account_id": f"ACCT_{i:04d}",
            "home_city": city,
            "home_country": country,
            "lat": lat,
            "lon": lon,
            "home_device": f"DEV_HOME_{random.randint(1000, 9999)}",
            "home_ip": fake.ipv4_private(),
            "avg_txn": round(random.uniform(400.0, 3500.0), 2),
        })
    return accounts


def make_normal_event(acct: dict, ts: datetime) -> dict:
    channel = random.choices(
        ["login", "device", "password_reset", "transaction"],
        weights=[0.35, 0.15, 0.05, 0.45],
        k=1,
    )[0]

    harmless_quirk = random.random() < 0.05

    payload = {
        "device_id": (
            acct["home_device"]
            if not (harmless_quirk and channel == "device")
            else f"DEV_NEW_{random.randint(1000, 9999)}"
        ),
        "ip_address": acct["home_ip"],
        "city": acct["home_city"],
        "country": acct["home_country"],
    }

    if channel == "login":
        payload["status"] = "success"
        payload["failed_attempts_5m"] = 1 if harmless_quirk else 0
    elif channel == "device":
        payload["trust_level"] = "unverified" if harmless_quirk else "trusted"
    elif channel == "password_reset":
        payload["reset_channel"] = "self_service_web"
        payload["initiated_by_user"] = True
    elif channel == "transaction":
        amount = round(acct["avg_txn"] * random.uniform(0.4, 1.3), 2)
        if harmless_quirk:
            amount = round(acct["avg_txn"] * 1.45, 2)
        payload["amount"] = amount
        payload["currency"] = "INR"
        payload["is_new_payee"] = False
        payload["txn_type"] = "upi_or_card"

    return {
        "event_id": "EVT_TEMP",
        "timestamp": ts.isoformat(),
        "account_id": acct["account_id"],
        "channel": channel,
        "payload": payload,
        "is_ato_attack": False,
        "attack_id": None,
        "attack_step": None,
        "total_attack_steps": None,
    }


def make_ato_chain(acct: dict, start_ts: datetime, attack_num: int) -> list[dict]:
    attack_id = f"ATO_{attack_num:03d}"
    attacker_dev = f"DEV_ATK_{random.randint(10000, 99999)}"
    attacker_ip = fake.ipv4_public()
    foreign_city, foreign_country = random.choice([
        ("Frankfurt", "DE"),
        ("Singapore", "SG"),
        ("London", "GB"),
        ("Lagos", "NG"),
    ])

    include_final_drain = random.random() < 0.85
    total_steps = 5 if include_final_drain else 4

    steps_spec = [
        (
            "login",
            {
                "device_id": attacker_dev,
                "ip_address": attacker_ip,
                "city": foreign_city,
                "country": foreign_country,
                "status": "success_after_burst",
                "failed_attempts_5m": random.randint(6, 18),
            },
            timedelta(minutes=0),
        ),
        (
            "device",
            {
                "device_id": attacker_dev,
                "ip_address": attacker_ip,
                "city": foreign_city,
                "country": foreign_country,
                "trust_level": "unknown_new_device",
                "fingerprint_mismatch": True,
            },
            timedelta(minutes=3),
        ),
        (
            "password_reset",
            {
                "device_id": attacker_dev,
                "ip_address": attacker_ip,
                "city": foreign_city,
                "country": foreign_country,
                "reset_channel": "email_link_after_login",
                "initiated_by_user": False,
            },
            timedelta(minutes=7),
        ),
        (
            "transaction",
            {
                "device_id": attacker_dev,
                "ip_address": attacker_ip,
                "city": foreign_city,
                "country": foreign_country,
                "amount": round(random.uniform(5.0, 25.0), 2),
                "currency": "INR",
                "is_new_payee": True,
                "txn_type": "probe_test_txn",
            },
            timedelta(minutes=11),
        ),
    ]

    if include_final_drain:
        steps_spec.append(
            (
                "transaction",
                {
                    "device_id": attacker_dev,
                    "ip_address": attacker_ip,
                    "city": foreign_city,
                    "country": foreign_country,
                    "amount": round(max(acct["avg_txn"] * 12.0, 45000.0), 2),
                    "currency": "INR",
                    "is_new_payee": True,
                    "txn_type": "large_wire_transfer",
                },
                timedelta(minutes=15),
            )
        )

    events = []
    for idx, (channel, payload, offset) in enumerate(steps_spec, start=1):
        events.append({
            "event_id": "EVT_TEMP",
            "timestamp": (start_ts + offset).isoformat(),
            "account_id": acct["account_id"],
            "channel": channel,
            "payload": payload,
            "is_ato_attack": True,
            "attack_id": attack_id,
            "attack_step": idx,
            "total_attack_steps": total_steps,
        })
    return events


def generate_stream() -> list[dict]:
    accounts = build_accounts()
    start_time = datetime(2026, 12, 1, 8, 0, 0)

    num_ato_chains = 35
    ato_victim_accounts = random.sample(accounts, k=num_ato_chains)

    all_events: list[dict] = []

    for idx, acct in enumerate(ato_victim_accounts, start=1):
        chain_start = start_time + timedelta(minutes=idx * 180 + random.randint(5, 60))
        all_events.extend(make_ato_chain(acct, chain_start, attack_num=idx))

    remaining_normal = TARGET_TOTAL_EVENTS - len(all_events)
    for _ in range(remaining_normal):
        acct = random.choice(accounts)
        ts = start_time + timedelta(minutes=random.randint(0, 35 * 180))
        all_events.append(make_normal_event(acct, ts))

    all_events.sort(key=lambda e: e["timestamp"])
    for idx, evt in enumerate(all_events, start=1):
        evt["event_id"] = f"EVT_{idx:05d}"

    return all_events


def save_outputs(events: list[dict]) -> None:
    with open(EVENTS_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2)

    flat_rows = [
        {
            "event_id": e["event_id"],
            "timestamp": e["timestamp"],
            "account_id": e["account_id"],
            "channel": e["channel"],
            "is_ato_attack": e["is_ato_attack"],
            "attack_id": e["attack_id"],
            "attack_step": e["attack_step"],
            "total_attack_steps": e["total_attack_steps"],
            "payload_json": json.dumps(e["payload"]),
        }
        for e in events
    ]

    df = pd.DataFrame(flat_rows)
    df.to_csv(EVENTS_CSV_PATH, index=False)

    if DB_PATH.exists():
        DB_PATH.unlink()
    conn = sqlite3.connect(DB_PATH)
    df.to_sql("events", conn, index=False, if_exists="replace")
    conn.close()

    ato_count = int(df["is_ato_attack"].sum())
    ato_chains = int(df[df["is_ato_attack"]]["attack_id"].nunique())
    print(f"Generated {len(df)} events -> {EVENTS_JSON_PATH.name}, {EVENTS_CSV_PATH.name}, {DB_PATH.name}")
    print(f"Planted ATO chains: {ato_chains} ({ato_count} attack events)")


if __name__ == "__main__":
    save_outputs(generate_stream())

import sqlite3
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "fraud_sim.sqlite"
CSV_PATH = BASE_DIR / "data" / "simulation_results.csv"

st.set_page_config(page_title="Agentic Fraud Detection (Meko)", layout="wide")
st.title("Agentic Fraud Detection — Shared Meko Memory vs. Isolated Agents")

if not CSV_PATH.exists():
    st.error("Run `python run_simulation.py` first to generate `data/simulation_results.csv`.")
    st.stop()

df = pd.read_csv(CSV_PATH)

modes = df["run_mode"].unique().tolist()
selected_mode = st.selectbox("Select Run Mode for Detailed Inspection", modes, index=0)

mode_df = df[df["run_mode"] == selected_mode]

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Events", len(mode_df))
col2.metric("Planted ATO Chains", int(mode_df[mode_df["is_ato_attack"]]["attack_id"].nunique()))
col3.metric("Blocked Events", int((mode_df["decision"] == "Block").sum()))
col4.metric("Step-Up Events", int((mode_df["decision"] == "Step-Up").sum()))

st.subheader("Decision Breakdown by Mode")
counts_df = df.groupby(["run_mode", "decision"]).size().reset_index(name="count")
fig = px.bar(counts_df, x="run_mode", y="count", color="decision", barmode="group")
st.plotly_chart(fig, use_container_width=True)

st.subheader("Decision Trace Explorer")
only_ato = st.checkbox("Show ATO attack events only", value=True)
filtered = mode_df[mode_df["is_ato_attack"]] if only_ato else mode_df
st.dataframe(
    filtered[["event_id", "timestamp", "account_id", "channel", "attack_id", "attack_step", "risk_score", "decision", "explanation"]].head(100),
    use_container_width=True,
)

if DB_PATH.exists():
    conn = sqlite3.connect(DB_PATH)
    patterns_count = conn.execute("SELECT COUNT(*) FROM confirmed_patterns").fetchone()[0]
    signals_count = conn.execute("SELECT COUNT(*) FROM shared_signals").fetchone()[0]
    conn.close()
    st.caption(f"Meko Shared Memory Mirror — Signals stored: {signals_count} | Confirmed patterns promoted: {patterns_count}")

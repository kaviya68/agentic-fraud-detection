# Agentic Fraud Detection with Meko Shared Memory

Multi-agent account takeover (ATO) detection system across `login`, `device`, `password_reset`, and `transaction` events, comparing **Shared Meko Memory** (`shared_meko`) against **Isolated Agents** (`isolated_no_memory`).

## Meko Datapack
- **Datapack Name:** `Agentic_Fraud_Detection`
- **Datapack ID:** `dde9719d-231f-4b65-a682-5fd85ffec01c`

## Project Structure
- `data/generate_events.py` — Generates 2,000 synthetic events with planted multi-step ATO attack chains (`events_2000.json`, `events_2000.csv`, `fraud_sim.sqlite`).
- `memory/meko_client.py` — Meko MCP shared memory client + SQLite mirror for signals, confirmed patterns, and decision traces.
- `agents/fraud_agents.py` — `LoginAgent`, `DeviceAgent`, `SupportAgent`, `TransactionAgent`, and `FraudDecisionAgent`.
- `run_simulation.py` — Runs `shared_meko` and `isolated_no_memory` evaluations and prints trace walkthroughs.
- `dashboard/app.py` — Streamlit + Plotly dashboard for metrics, mode comparison, and trace exploration.

## How to Run
1. Install dependencies:
   ```cmd
   pip install faker pandas python-dotenv streamlit plotly

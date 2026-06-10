# Detection Engineering Copilot

A standalone chat app for the detection team: ask in plain English about detections (ESCU, internal repos, MITRE techniques), have the AI adapt the SPL to our Splunk environment, execute it read-only, and summarize results and performance.

**Brain:** RockAI (OpenAI-compatible proxy) · **UI:** Streamlit · **Execution:** Splunk REST API

```
Browser ──▶ app.py (Streamlit chat)
               │
               ▼
            agent.py ◀──function calls──▶ RockAI (/v1/chat/completions)
               │
       ┌───────┴────────┐
       ▼                ▼
 detection_store    splunk_client
 (SQLite FTS5 over  (REST wrapper w/ guardrails:
  ESCU + internal    read-only, 7d cap, blocked
  repo YAML)         commands, audit log)
```

## Setup

1. **Install**
   ```bash
   python -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Build the detection index** (re-run nightly via Airflow after `git pull`):
   ```bash
   git clone https://github.com/splunk/security_content.git /data/repos/security_content
   python scripts/index_detections.py \
       --repo /data/repos/security_content \
       --repo /data/repos/internal_detections
   ```

3. **Configure environment variables** (use your secrets manager, not a .env in git):
   ```bash
   export ROCKAI_BASE_URL="https://rockai.blackrock.internal/v1"
   export ROCKAI_API_KEY="..."
   export ROCKAI_MODEL="gpt-4o"          # whatever RockAI exposes
   export SPLUNK_HOST="https://splunk-sh.blackrock.internal:8089"
   export SPLUNK_TOKEN="..."             # token for the READ-ONLY service account
   ```

4. **Fill in `config/environment.yaml`** with your real indexes, sourcetypes,
   datamodel acceleration status, and macro overrides. This file is what makes
   SPL adaptation accurate — garbage in, garbage out.

5. **Run**
   ```bash
   streamlit run app.py
   ```

## Safety model

- Dedicated **read-only Splunk service account** with capped search quota — the real backstop.
- Server-side guardrails in `splunk_client.py` (not prompt-based): destructive
  commands regex-blocked, 7-day lookback clamp, 1000-result cap, 5-minute job timeout.
- Every executed search written to `copilot_audit.log` — forward it into its own
  Splunk index for who/what/when accountability.

## Things to verify before first run

- RockAI passes through the `tools` parameter (function calling). Test with a
  trivial one-tool request before debugging anything else.
- Your workstation/VM can reach the search head management port (8089).
- The service account can see the indexes listed in `environment.yaml`.

## Extending

- Add a tool = one function + one schema entry in `tools/schemas.py` + one line
  in `agent.py`'s dispatch table. Ideas: `save_adapted_detection` (write the
  tuned SPL back to your internal git repo via PR), `compare_detection_runs`,
  Sigma rule conversion via `sigma-cli`.
- If BlackRock ever gets an MCP-native client, wrap these same functions with
  FastMCP — signatures are already tool-shaped.

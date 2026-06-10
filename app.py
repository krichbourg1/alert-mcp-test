"""
app.py — Streamlit chat frontend for the Detection Engineering Copilot.

Run:  streamlit run app.py
Team members hit http://<host>:8501 in a browser. No VS Code involved.

The UI streams agent events live: you see each tool call (detection search,
Splunk execution) as a status step, then the final summary as a chat message.
"""

import json

import streamlit as st

from agent import Agent

st.set_page_config(
    page_title="Detection Copilot",
    page_icon="🛡️",
    layout="wide",
)

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
if "messages" not in st.session_state:
    st.session_state.messages = []   # OpenAI-format history (no system msg)
if "agent" not in st.session_state:
    st.session_state.agent = Agent()

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.title("🛡️ Detection Copilot")
    st.caption("ESCU + internal repos → adapted to our Splunk → tested → summarized")

    st.markdown("**Try asking:**")
    EXAMPLES = [
        "What detections do we have for Duo?",
        "Show me detections for T1110.003 and test the best one",
        "Run the Okta MFA fatigue detection over the last 24h and summarize",
        "Which of our authentication datamodels are accelerated?",
    ]
    for ex in EXAMPLES:
        if st.button(ex, use_container_width=True):
            st.session_state.queued_prompt = ex

    st.divider()
    if st.button("🗑️ Clear conversation", use_container_width=True):
        st.session_state.messages = []
        st.rerun()

# ---------------------------------------------------------------------------
# Render history
# ---------------------------------------------------------------------------
for m in st.session_state.messages:
    if m["role"] in ("user", "assistant") and m.get("content"):
        with st.chat_message(m["role"]):
            st.markdown(m["content"])

# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------
prompt = st.chat_input("Ask about detections, MITRE techniques, or Splunk searches…")
if not prompt and "queued_prompt" in st.session_state:
    prompt = st.session_state.pop("queued_prompt")

if prompt:
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    with st.chat_message("assistant"):
        status = st.status("Working…", expanded=True)
        final_text = None

        try:
            for event in st.session_state.agent.run(st.session_state.messages):
                if event["type"] == "tool_call":
                    try:
                        pretty_args = json.dumps(json.loads(event["args"]), indent=2)
                    except (json.JSONDecodeError, TypeError):
                        pretty_args = event["args"]
                    status.write(f"**→ {event['name']}**")
                    status.code(pretty_args, language="json")

                elif event["type"] == "tool_result":
                    status.write(
                        f"✓ `{event['name']}` returned in {event['elapsed']}s")
                    with status.expander("result preview"):
                        st.code(event["preview"], language="json")

                elif event["type"] == "final":
                    final_text = event["content"]

            status.update(label="Done", state="complete", expanded=False)
        except Exception as e:
            status.update(label="Error", state="error")
            final_text = (f"Something went wrong talking to RockAI or Splunk: "
                          f"`{type(e).__name__}: {e}`")

        if final_text:
            st.markdown(final_text)
            st.session_state.messages.append(
                {"role": "assistant", "content": final_text})

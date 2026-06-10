"""
tools/splunk_client.py — Splunk REST wrapper with server-side guardrails.

All safety controls live HERE (not in the prompt): time-range caps, result
caps, destructive-command blocking, and audit logging. The model can be
talked out of a prompt rule; it cannot be talked out of this code.

Auth: Splunk authentication token via SPLUNK_TOKEN env var, against a
dedicated read-only service account. Never use a personal account.
"""

import json
import logging
import os
import re
import time

import requests

SPLUNK_HOST = os.environ.get("SPLUNK_HOST", "https://splunk-sh.blackrock.internal:8089")
SPLUNK_TOKEN = os.environ.get("SPLUNK_TOKEN", "")
VERIFY_TLS = os.environ.get("SPLUNK_VERIFY_TLS", "true").lower() == "true"

MAX_RESULTS_HARD_CAP = 1000
MAX_LOOKBACK_DAYS = 7
JOB_POLL_INTERVAL = 2
JOB_TIMEOUT_SECONDS = 300

# Commands that must never run, even read-only-role belt-and-suspenders.
BLOCKED_COMMANDS = re.compile(
    r"\|\s*(delete|outputlookup|outputcsv|sendemail|script|runshellscript|"
    r"collect|mcollect|meventcollect|summaryindex)\b",
    re.IGNORECASE,
)

# Audit log — point this at a file that gets forwarded into its own Splunk index.
audit = logging.getLogger("copilot.audit")
audit.setLevel(logging.INFO)
_handler = logging.FileHandler(os.environ.get("AUDIT_LOG", "copilot_audit.log"))
_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
audit.addHandler(_handler)


class SplunkClient:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {SPLUNK_TOKEN}"})
        self.session.verify = VERIFY_TLS

    # ------------------------------------------------------------------
    def _validate_spl(self, spl: str) -> str | None:
        """Return an error string if the SPL is not allowed, else None."""
        if BLOCKED_COMMANDS.search(spl):
            return ("Blocked: SPL contains a write/output/destructive command. "
                    "This copilot is read-only.")
        return None

    @staticmethod
    def _clamp_earliest(earliest: str) -> str:
        """Clamp relative lookbacks to MAX_LOOKBACK_DAYS. Anything we can't
        parse confidently gets forced to the max lookback."""
        m = re.fullmatch(r"-(\d+)([smhd])(@\w+)?", earliest.strip())
        if m:
            value, unit = int(m.group(1)), m.group(2)
            seconds = value * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
            if seconds <= MAX_LOOKBACK_DAYS * 86400:
                return earliest
        return f"-{MAX_LOOKBACK_DAYS}d"

    # ------------------------------------------------------------------
    def run_search(self, spl: str, earliest: str = "-24h", latest: str = "now",
                   max_results: int = 100) -> dict:
        err = self._validate_spl(spl)
        if err:
            audit.info(json.dumps({"action": "blocked", "spl": spl}))
            return {"error": err}

        earliest = self._clamp_earliest(earliest)
        max_results = min(int(max_results), MAX_RESULTS_HARD_CAP)

        # Ensure the SPL starts with a generating command
        spl = spl.strip()
        if not spl.startswith("|") and not spl.lower().startswith("search "):
            spl = "search " + spl

        audit.info(json.dumps({"action": "run_search", "spl": spl,
                               "earliest": earliest, "latest": latest}))

        # 1. Create the job
        r = self.session.post(
            f"{SPLUNK_HOST}/services/search/jobs",
            data={"search": spl, "earliest_time": earliest, "latest_time": latest,
                  "output_mode": "json", "max_count": max_results},
            timeout=30,
        )
        r.raise_for_status()
        sid = r.json()["sid"]

        # 2. Poll until done
        deadline = time.time() + JOB_TIMEOUT_SECONDS
        while time.time() < deadline:
            jr = self.session.get(
                f"{SPLUNK_HOST}/services/search/jobs/{sid}",
                params={"output_mode": "json"}, timeout=30,
            )
            jr.raise_for_status()
            content = jr.json()["entry"][0]["content"]
            if content.get("isDone"):
                break
            if content.get("isFailed"):
                msgs = content.get("messages", [])
                return {"sid": sid, "error": "Search failed", "messages": msgs}
            time.sleep(JOB_POLL_INTERVAL)
        else:
            self.session.delete(f"{SPLUNK_HOST}/services/search/jobs/{sid}")
            return {"sid": sid, "error": f"Search timed out after {JOB_TIMEOUT_SECONDS}s. "
                                         "Narrow the time range or add index filters."}

        # 3. Fetch results
        rr = self.session.get(
            f"{SPLUNK_HOST}/services/search/jobs/{sid}/results",
            params={"output_mode": "json", "count": max_results}, timeout=60,
        )
        rr.raise_for_status()
        results = rr.json().get("results", [])

        return {
            "sid": sid,
            "result_count": len(results),
            "event_count": content.get("eventCount"),
            "scan_count": content.get("scanCount"),
            "run_duration_seconds": content.get("runDuration"),
            "results": results,
        }

    # ------------------------------------------------------------------
    def get_job_performance(self, sid: str) -> dict:
        r = self.session.get(
            f"{SPLUNK_HOST}/services/search/jobs/{sid}",
            params={"output_mode": "json"}, timeout=30,
        )
        r.raise_for_status()
        c = r.json()["entry"][0]["content"]
        scan, events = c.get("scanCount", 0) or 0, c.get("eventCount", 0) or 0
        return {
            "sid": sid,
            "run_duration_seconds": c.get("runDuration"),
            "scan_count": scan,
            "event_count": events,
            "result_count": c.get("resultCount"),
            "scan_to_event_ratio": round(scan / events, 1) if events else None,
            "note": ("High scan:event ratio means Splunk read far more raw events than "
                     "matched — tighten index/sourcetype filters or move terms earlier."),
            "performance": c.get("performance", {}),
        }

    # ------------------------------------------------------------------
    def list_indexes(self) -> list:
        r = self.session.get(
            f"{SPLUNK_HOST}/services/data/indexes",
            params={"output_mode": "json", "count": 200}, timeout=30,
        )
        r.raise_for_status()
        return [
            {"name": e["name"], "total_events": e["content"].get("totalEventCount")}
            for e in r.json()["entry"]
            if not e["name"].startswith("_")
        ]

    def get_sourcetypes(self, index: str) -> list:
        out = self.run_search(
            f"| tstats count where index={index} by sourcetype",
            earliest="-24h", max_results=200,
        )
        return out.get("results", out)

    def check_datamodel(self, name: str) -> dict:
        r = self.session.get(
            f"{SPLUNK_HOST}/services/admin/summarization",
            params={"output_mode": "json", "count": 100}, timeout=30,
        )
        if r.status_code != 200:
            return {"name": name, "error": "Could not query summarization endpoint",
                    "fallback": "Run: | rest /services/admin/summarization"}
        for e in r.json().get("entry", []):
            if name.lower() in e["name"].lower():
                c = e["content"]
                return {"name": name, "accelerated": True,
                        "complete_pct": c.get("summary.complete"),
                        "last_updated": c.get("summary.mod_time")}
        return {"name": name, "accelerated": False,
                "note": "Not accelerated — tstats summariesonly=true will return nothing. "
                        "Rewrite against raw indexes per the environment manifest."}

    def expand_macro(self, macro_name: str) -> dict:
        base = macro_name.split("(")[0]
        r = self.session.get(
            f"{SPLUNK_HOST}/servicesNS/-/-/admin/macros/{base}",
            params={"output_mode": "json"}, timeout=30,
        )
        if r.status_code == 404:
            return {"macro": macro_name, "exists": False,
                    "note": "Macro not defined in this environment. Check the manifest "
                            "macro_overrides, or inline the ESCU definition."}
        r.raise_for_status()
        c = r.json()["entry"][0]["content"]
        return {"macro": macro_name, "exists": True,
                "definition": c.get("definition"), "args": c.get("args")}

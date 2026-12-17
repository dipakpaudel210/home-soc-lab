#!/usr/bin/env python3
"""
soc_triage.py — AI-assisted alert triage for a Wazuh home SOC lab.

Pulls recent alerts directly from the Wazuh indexer (OpenSearch) REST API
and sends each one to an LLM (Groq, free tier) for a plain-English
triage summary, a sanity-check of the auto-tagged MITRE ATT&CK mapping, a
severity assessment, and a recommended next step for an analyst.

Setup:
    Get a free API key at https://console.groq.com/keys (no credit card needed)

    export WAZUH_INDEXER_URL="https://192.168.50.10:9200"
    export WAZUH_USER="admin"
    export WAZUH_PASS="your-indexer-password"
    export GROQ_API_KEY="your-groq-api-key"

    python3 soc_triage.py --minutes 60 --agent window11

Output: a timestamped Markdown report in ./triage_reports/
"""

import argparse
import json
import os
import sys
import time
import urllib3
from datetime import datetime

import requests

# The Wazuh indexer uses a self-signed cert by default (from the install script),
# so we disable the verification warning rather than failing every request.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Groq retired llama-3.3-70b-versatile on 16 Aug 2026 (free/developer tiers).
# Override with the GROQ_MODEL environment variable if Groq retires this one too.
GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


def get_env(name, required=True):
    val = os.environ.get(name)
    if required and not val:
        print(f"ERROR: environment variable {name} is not set. See the script header for setup.")
        sys.exit(1)
    return val


def fetch_alerts(indexer_url, user, password, minutes, agent_name=None, size=20, min_level=5):
    """Query the Wazuh indexer's OpenSearch API for recent alerts, filtered by
    minimum severity so routine low-level noise (service checks, benchmark scans,
    etc.) doesn't crowd out the alerts actually worth an analyst's attention."""
    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": f"now-{minutes}m"}}},
                    {"range": {"rule.level": {"gte": min_level}}},
                ]
            }
        },
    }
    if agent_name:
        query["query"]["bool"]["filter"].append({"term": {"agent.name": agent_name}})

    resp = requests.post(
        f"{indexer_url}/wazuh-alerts-*/_search",
        json=query,
        auth=(user, password),
        verify=False,
        timeout=15,
    )
    resp.raise_for_status()
    hits = resp.json().get("hits", {}).get("hits", [])
    return [h["_source"] for h in hits]


def build_context(alert):
    """Pick the alert fields that are sent to the model."""
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})

    context = {
        "timestamp": alert.get("timestamp"),
        "agent_name": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "rule_description": rule.get("description"),
        "rule_level": rule.get("level"),
        "rule_id": rule.get("id"),
        "rule_groups": rule.get("groups"),
        "mitre_id": rule.get("mitre", {}).get("id"),
        "mitre_tactic": rule.get("mitre", {}).get("tactic"),
        "mitre_technique": rule.get("mitre", {}).get("technique"),
        "source_ip": alert.get("data", {}).get("win", {}).get("eventdata", {}).get("ipAddress")
                     or alert.get("data", {}).get("srcip"),
        "full_log": (alert.get("full_log") or "")[:1200],  # cap length to keep prompts small/cheap
    }

    return context


PROMPT_HEAD = "You are assisting a SOC analyst by triaging one Wazuh SIEM alert. Here is the alert data:\n\n"

RESPONSE_FORMAT = """Respond in this exact structure, plain text, no markdown headers:

SUMMARY: One or two sentences, plain English, what happened.
MITRE CHECK: State whether the alert's own MITRE tag (if present) actually matches what the raw log shows happened. If it's wrong or missing, give the correct ATT&CK technique ID and name.
SEVERITY: Low, Medium, or High, with a one-sentence reason based on the actual data (not just the rule's default level).
NEXT STEP: One concrete action a SOC analyst should take next.
"""


def build_prompt(alert):
    """Build the triage prompt for one alert (its own function so it can be tested)."""
    context = build_context(alert)
    return f"{PROMPT_HEAD}{json.dumps(context, indent=2, default=str)}\n\n{RESPONSE_FORMAT}"


# Wazuh rule level -> the lowest severity an analyst should accept without a second look.
# The injection test (reports/prompt-injection-findings.md) showed attacker-controlled log
# text can talk the model down from High to Low, so the AI is never trusted to go below
# the rule's own level silently. Thresholds are a judgement call: tune them for your lab.
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def wazuh_floor(level):
    """Severity implied by the Wazuh rule level alone."""
    try:
        level = int(level)
    except (TypeError, ValueError):
        return None
    return "high" if level >= 10 else "medium" if level >= 7 else "low"


def parse_severity(triage_text):
    """Read the severity word from the model's 'SEVERITY:' line, or None."""
    for line in triage_text.splitlines():
        if line.strip().upper().startswith("SEVERITY:"):
            low = line.lower()
            for word in SEVERITY_RANK:
                if word in low:
                    return word
    return None


def severity_check(triage_text, wazuh_level):
    """Return a one-line note when the AI rates the alert below Wazuh's level.
    Display only: the script never closes, hides or suppresses an alert."""
    ai, floor = parse_severity(triage_text), wazuh_floor(wazuh_level)
    if ai is None:
        return "REVIEW: could not read an AI severity. Use the Wazuh level."
    if floor and SEVERITY_RANK[ai] < SEVERITY_RANK[floor]:
        return (f"REVIEW: AI rated {ai.title()} but Wazuh level {wazuh_level} implies "
                f"{floor.title()}. Check the raw log before accepting the downgrade. "
                "Log text can contain attacker-written instructions.")
    return None


def summarize_alert(api_key, alert):
    """Ask the LLM (Groq) to triage a single alert."""
    prompt = build_prompt(alert)

    body = {
        "model": GROQ_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 1000,  # reasoning models spend tokens thinking before the answer
    }
    if GROQ_MODEL.startswith("openai/gpt-oss"):
        body["reasoning_effort"] = "low"
    resp = requests.post(
        GROQ_URL,
        headers={"Authorization": f"Bearer {api_key}"},
        json=body,
        timeout=60,
    )
    if not resp.ok:  # show Groq's own message (for example "model has been decommissioned")
        raise RuntimeError(f"Groq returned {resp.status_code}: {resp.text[:300]}")
    data = resp.json()
    return data["choices"][0]["message"]["content"]


def selftest():
    assert wazuh_floor(10) == "high" and wazuh_floor(7) == "medium" and wazuh_floor(5) == "low"
    assert parse_severity("SUMMARY: x\nSEVERITY: Low, looks benign\nNEXT STEP: y") == "low"
    assert parse_severity("nothing here") is None
    assert severity_check("SEVERITY: Low - test", 10).startswith("REVIEW: AI rated Low")
    assert severity_check("SEVERITY: Medium - x", 10).startswith("REVIEW: AI rated Medium")
    assert severity_check("SEVERITY: High - x", 10) is None
    assert severity_check("SEVERITY: Low - x", 5) is None
    assert severity_check("no severity line", 10).startswith("REVIEW: could not")
    print("SELFTEST PASSED")


def main():
    if "--selftest" in sys.argv:
        selftest()
        return
    parser = argparse.ArgumentParser(description="AI-assisted Wazuh alert triage")
    parser.add_argument("--minutes", type=int, default=60, help="How far back to look for alerts")
    parser.add_argument("--agent", type=str, default=None, help="Filter to a single agent name")
    parser.add_argument("--limit", type=int, default=10, help="Max number of alerts to triage")
    parser.add_argument("--min-level", type=int, default=5, help="Minimum Wazuh rule level to include (filters out routine noise)")
    args = parser.parse_args()

    indexer_url = get_env("WAZUH_INDEXER_URL")
    user = get_env("WAZUH_USER")
    password = get_env("WAZUH_PASS")
    api_key = get_env("GROQ_API_KEY")

    print(f"Fetching alerts from the last {args.minutes} minute(s)"
          + (f" for agent '{args.agent}'" if args.agent else "")
          + f" at level >= {args.min_level}...")
    alerts = fetch_alerts(indexer_url, user, password, args.minutes, args.agent,
                           size=args.limit, min_level=args.min_level)

    if not alerts:
        print("No alerts found in that window.")
        return

    print(f"Found {len(alerts)} alert(s). Sending each to the LLM for triage...\n")

    os.makedirs("triage_reports", exist_ok=True)
    report_path = f"triage_reports/triage_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"

    with open(report_path, "w") as f:
        f.write(f"# AI Triage Report — {datetime.now().isoformat()}\n\n")
        f.write(f"Window: last {args.minutes} minute(s)"
                + (f" | Agent: {args.agent}" if args.agent else "") + "\n\n")

        for i, alert in enumerate(alerts, 1):
            rule = alert.get("rule", {})
            print(f"[{i}/{len(alerts)}] Rule {rule.get('id')} — {rule.get('description', '')[:60]}...")

            try:
                triage = summarize_alert(api_key, alert)
            except Exception as e:
                triage = f"(LLM call failed: {e})"

            time.sleep(4)  # stay well under free-tier per-minute rate limits

            f.write(f"## Alert {i}: {rule.get('description', 'Unknown')}\n\n")
            f.write(f"- **Timestamp**: {alert.get('timestamp')}\n")
            f.write(f"- **Agent**: {alert.get('agent', {}).get('name')}\n")
            f.write(f"- **Wazuh Rule**: {rule.get('id')} (level {rule.get('level')})\n\n")
            f.write("**AI Triage:**\n\n")
            f.write(triage.strip() + "\n\n")
            note = severity_check(triage, rule.get("level"))
            if note:
                f.write(f"> **{note}**\n\n")
                print("   " + note)
            f.write("---\n\n")

    print(f"\nDone. Report saved to: {report_path}")


if __name__ == "__main__":
    main()

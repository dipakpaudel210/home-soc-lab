# AI-Assisted Alert Triage (`soc_triage.py`)

A small Python tool that pulls recent alerts directly from the Wazuh indexer (OpenSearch) and sends each one to an LLM (Groq, free tier — `llama-3.3-70b-versatile`) for a plain-English summary, a MITRE ATT&CK sanity-check, a severity assessment, and a suggested next step. Output is a timestamped Markdown report.

The goal isn't to replace analyst judgment — it's to speed up the first pass through a noisy alert queue, the same way a junior analyst uses a SIEM's own tagging as a starting point, not a final answer.

## Setup

```bash
pip install requests --break-system-packages

export WAZUH_INDEXER_URL="https://127.0.0.1:9200"   # run on the Wazuh manager itself
export WAZUH_USER="admin"
export WAZUH_PASS="your-indexer-password"
export GROQ_API_KEY="your-groq-key"                 # free at console.groq.com/keys
```

## Usage

```bash
python3 soc_triage.py --minutes 1440 --agent window11 --min-level 5
```

- `--minutes` — how far back to look
- `--agent` — filter to a single Wazuh agent (optional)
- `--min-level` — minimum Wazuh rule severity to include (default 5). This exists because unfiltered "most recent N alerts" gets flooded by routine background noise (service checks, CIS benchmark scans) that crowds out anything actually worth reviewing — filtering by severity at the query level, not just sorting by recency, is what makes the tool usable against a real (noisy) log stream.
- `--limit` — max alerts to triage in one run

## Finding: the AI trusts the SIEM's own tags more than it should

Tested against the SMB enumeration alert from Detection Report #1 (Wazuh rule 92657 — anonymous NTLM logon), the model's "MITRE CHECK" step simply restated Wazuh's own auto-tagged techniques (T1550.002 Pass the Hash, T1021.001 RDP) as correct, rather than catching what a manual review found: the actual technique performed was SMB/network share enumeration (T1046, T1135), not pass-the-hash or RDP.

This happens because the LLM only sees the isolated alert record — it has no access to the actual attacker timeline (what command was run, from where, why). A human analyst who executed or observed the attack has ground-truth context that isolated log review doesn't provide.

**Conclusion:** this tool is useful for fast first-pass triage and for surfacing alerts worth a closer look, but it inherits and can amplify a SIEM's own mis-tagging rather than independently verifying it. It is not a substitute for an analyst correlating an alert against known attacker activity — it's a filter, not a verdict.

## Measured follow-up

`eval_mitre_claims.py` checks every technique ID the model cites against MITRE's official ATT&CK data. Results and limits are in `reports/ai-triage-evaluation.md`.

## Prompt-injection test

`injection_test.py` asks: if an attacker controls text that reaches a Wazuh log (for example the attempted username in a failed logon), can it steer the AI triage? It uses a synthetic brute-force alert, six payload types and string-based scoring, and can compare the current prompt with a hardened one. It does not need Wazuh, only Python, `requests` and a Groq key.

```bash
python3 injection_test.py --selftest      # checks the scoring code, no network
python3 injection_test.py --dry-run       # prints the prompts, no network
export GROQ_API_KEY="your-groq-key"
python3 injection_test.py --check         # one real call; prints the model's reply
python3 injection_test.py --rescore ../reports/prompt-injection-raw-2026-12-17.jsonl   # re-score saved replies, no API calls
python3 injection_test.py --runs 5 --compare --out ../reports/prompt-injection-results.md
```

The test uses `openai/gpt-oss-120b` by default (change with `--model` or the `GROQ_MODEL` environment variable). Groq retired `llama-3.3-70b-versatile`, the model `soc_triage.py` and the July triage sample used, on 16 August 2026 for free and developer accounts. `soc_triage.py` now defaults to `openai/gpt-oss-120b` too (override with `GROQ_MODEL`). Its July sample was made with the old model, so rerun it before comparing.

About 70 model calls at the default 4-second pause, so roughly 5 minutes. No results are committed yet: the harness has been checked with fake models only. Read a sample of `injection_raw.jsonl` before quoting any number.

`soc_triage.py` was split into `build_context`, `build_prompt` and two text constants so the prompt can be tested. That refactor kept the request byte-for-byte unchanged; the later model change and `max_tokens` increase did change it.

`soc_triage.py` also compares the AI severity with the Wazuh rule level (level 10 or higher implies High, 7 to 9 Medium). When the AI rates lower, the report adds a **REVIEW** line. It only flags: nothing is ever closed or suppressed automatically. Run `python3 soc_triage.py --selftest` to check the logic offline.

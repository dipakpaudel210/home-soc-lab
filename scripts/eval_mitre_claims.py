#!/usr/bin/env python3
"""Check the MITRE ATT&CK claims in an AI triage report against the official dataset.

Reads a report written by soc_triage.py, pulls out every technique ID the model
mentions in its "MITRE CHECK" section, and compares it with MITRE's own
enterprise-attack data:

  - does the ID exist (and is it current, not revoked or deprecated)?
  - does the model's text contain the official name for that ID?

A technique whose official name is missing from the model's own sentence is
flagged as a *candidate* mismatch. The script cannot tell a typo from a
hallucination, so every flag still needs a human to read it. Results are only
as good as that review.

Usage:
    python3 eval_mitre_claims.py reports/ai-triage-sample.md \
        --attack /path/to/enterprise-attack.json --csv out.csv
If --attack is omitted the dataset is downloaded once to ./enterprise-attack.json.
"""
import argparse
import csv
import json
import os
import re
import sys
import urllib.request

ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
              "master/enterprise-attack/enterprise-attack.json")
ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def load_attack(path):
    if not os.path.exists(path):
        print(f"Downloading ATT&CK data to {path} ...", file=sys.stderr)
        urllib.request.urlretrieve(ATTACK_URL, path)
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    techniques = {}
    objs = bundle["objects"]
    by_stix = {o["id"]: o for o in objs}
    replaced_by = {o["source_ref"]: o["target_ref"] for o in objs
                   if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"}
    version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), "unknown")
    for obj in objs:
        if obj.get("type") != "attack-pattern":
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                inactive = bool(obj.get("revoked") or obj.get("x_mitre_deprecated"))
                tid = ref["external_id"]
                # An ID can appear on a revoked older object and a current one.
                # Keep the current one; only report INACTIVE if no current object exists.
                if tid in techniques and not techniques[tid]["inactive"] and inactive:
                    continue
                new = ""
                tgt = by_stix.get(replaced_by.get(obj["id"], ""))
                if inactive and tgt:
                    ids = [r["external_id"] for r in tgt.get("external_references", [])
                           if r.get("source_name") == "mitre-attack"]
                    new = f"{ids[0]} {tgt['name']}" if ids else tgt["name"]
                techniques[tid] = {"name": obj["name"], "inactive": inactive, "replacement": new}
    techniques["_version"] = version
    return techniques


def parse_alerts(text):
    """Split a soc_triage.py report into alerts with the fields we need."""
    alerts = []
    for block in re.split(r"\n## Alert ", text)[1:]:
        num = re.match(r"(\d+):", block)
        rule = re.search(r"\*\*Wazuh Rule\*\*: (\d+) \(level (\d+)\)", block)
        mitre = re.search(r"MITRE CHECK:\s*(.*?)(?=\n\s*SEVERITY:)", block, re.S)
        sev = re.search(r"SEVERITY:\s*(\w+)", block)
        title = block.split("\n", 1)[0].split(":", 1)[1].strip()
        alerts.append({
            "alert": int(num.group(1)) if num else None,
            "rule": rule.group(1) if rule else "",
            "level": int(rule.group(2)) if rule else None,
            "title": title,
            "mitre_text": " ".join(mitre.group(1).split()) if mitre else "",
            "severity": sev.group(1) if sev else "",
        })
    return alerts


def evaluate(alerts, techniques):
    rows = []
    for a in alerts:
        text = a["mitre_text"]
        ids = list(dict.fromkeys(ID_RE.findall(text)))
        # Wazuh tag was absent when the model itself says so.
        wazuh_untagged = bool(re.search(r"\bnull\b|missing|does not (?:include|have)|no MITRE", text, re.I))
        for tid in ids:
            info = techniques.get(tid)
            if info is None:
                status, official = "ID_NOT_FOUND", ""
            else:
                official = info["name"]
                present = official.lower() in text.lower()
                if info["inactive"]:
                    status = "REVOKED_ID"
                    official = f"{official} (revoked; MITRE now points to {info['replacement'] or 'n/a'})"
                elif present:
                    status = "NAME_PRESENT"
                else:
                    status = "NAME_NOT_IN_TEXT"
            rows.append({**a, "technique_id": tid, "official_name": official,
                         "status": status, "wazuh_untagged": wazuh_untagged})
        if not ids:
            rows.append({**a, "technique_id": "", "official_name": "",
                         "status": "NO_TECHNIQUE_CLAIMED", "wazuh_untagged": wazuh_untagged})
    return rows


def names_to_ids(techniques):
    """Official name -> IDs, to see which technique the model's wrong name belongs to."""
    out = {}
    for tid, info in techniques.items():
        if tid.startswith("_") or info["inactive"]:
            continue
        out.setdefault(info["name"].lower(), []).append(tid)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report")
    ap.add_argument("--attack", default="enterprise-attack.json")
    ap.add_argument("--csv", help="write rows to this CSV file")
    args = ap.parse_args()

    techniques = load_attack(args.attack)
    with open(args.report, encoding="utf-8") as fh:
        alerts = parse_alerts(fh.read())
    rows = evaluate(alerts, techniques)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    print(f"ATT&CK data version: {techniques['_version']}")
    print(f"Alerts parsed: {len(alerts)}")
    for r in rows:
        print(f"#{r['alert']:>2} rule {r['rule']} L{r['level']} sev={r['severity']:<6} "
              f"{r['technique_id'] or '-':<10} {r['status']:<20} official='{r['official_name']}'")


if __name__ == "__main__":
    main()

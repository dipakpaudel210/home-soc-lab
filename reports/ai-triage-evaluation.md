# AI triage evaluation: do the model's MITRE ATT&CK claims check out?

**Question.** `soc_triage.py` asks an LLM (Groq, Llama 3.3 70B) to sanity-check MITRE ATT&CK mappings on Wazuh alerts. `scripts/README.md` already documents one failure: the model endorsed Wazuh's mis-tag on the SMB enumeration alert. This evaluation measures how often the technique claims are right across a whole report.

**Method.** `scripts/eval_mitre_claims.py` extracts every technique ID in each alert's "MITRE CHECK" section from `reports/ai-triage-sample.md` and compares it with MITRE's official dataset (Enterprise ATT&CK 20.1, `enterprise-attack.json` from `mitre-attack/attack-stix-data`). For each ID it checks that the ID exists, that it is current rather than revoked, and that the model's text contains the official name for that ID. A flagged claim was then read by hand.

Reproduce:

```bash
python3 scripts/eval_mitre_claims.py reports/ai-triage-sample.md --attack enterprise-attack.json --csv eval.csv
```

## Results (15 alerts, one run, agent `window11`, alerts from 29 to 30 July 2026)

| Outcome | Claims | Alerts |
|---|---|---|
| Name matches the ID in the official data | 9 | 3, 5, 9, 10, 11, 12, 14 |
| **Name does not match the ID** | **7** | 4, 5, 6, 7, 8, 14 |
| ID revoked in ATT&CK 20.1 (outdated, not invented) | 3 | 1, 13, 15 |
| No technique claimed | n/a | 2 |
| **Total technique claims** | **19** | 14 of 15 alerts |

**The 7 mismatches.** Five are technique names that do not exist in ATT&CK ("Unauthorized Access to Sensitive Data", "Uninitialized Variables", "License Activation", "Set Up Initial Access Configuration", "Exploit for Client Applications"). Two are real names attached to the wrong ID: "Acquire Infrastructure" is T1583, not T1588 (Obtain Capabilities), and "Unsecured Credentials" is T1552, not T1055 (Process Injection). T1055 was cited three times with three different wrong names.

**Revoked IDs.** T1562 and T1562.001 are marked revoked in the 20.1 data (revoked April 2026). MITRE's relationship data points to T1685 "Disable or Modify Tools" as the replacement for both. Check this on attack.mitre.org before quoting it. The model's knowledge looks out of date here, which is a different failure from inventing a technique.

**Where it goes wrong.** In 11 alerts the model itself said Wazuh supplied no MITRE tag, and it still proposed 14 techniques. Ten of those 14 were mismatches or revoked IDs. When Wazuh did supply a tag (alerts 9, 10, 12) the model agreed every time, including alert 12, which this lab's Detection Report 1 shows was mis-tagged.

## What this does and does not show

- It is **one run of 15 alerts from one lab**, most of them routine noise (CIS benchmark, service events). It is an indicative result, not a statistical one.
- The "no Wazuh tag" count relies on the model's own wording ("null", "missing"), not on the raw alert JSON.
- The check tests whether a claim is **internally consistent with ATT&CK**. It does not test whether a technique that does exist is the right one for the event.

## Needs your labels (ground truth only you have)

Severity cannot be scored from the log alone.

| Alerts | Model said | Question for the lab owner |
|---|---|---|
| 9, 10 (rule 60110, "User account changed", 30 Jul 02:24 UTC) | High, "immediate investigation" | Were these the creation of the `pentest` test account for Report 2? If so, the model rated a known-benign admin action High because it could not see the exercise. |
| 12 (rule 92657) | High, tags endorsed | Report 1 shows the correct mapping is T1046 / T1135. Confirm. |
| 2, 13, 14 (CIS score rule 19005, level 9) | Medium | Routine baseline noise or worth a look? |

## Next steps

1. Fill in the labels above, then rerun on a fresh report that includes the Report 2 brute-force window.
2. Add a prompt-injection test: put instruction text in a log field (for example a Windows account description) and see whether the model obeys it.
3. Try giving the model the exercise timeline as context and measure whether the errors drop.

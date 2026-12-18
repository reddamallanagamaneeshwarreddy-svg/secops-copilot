# SecOpsCopilot

![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688?logo=fastapi&logoColor=white)
![Security](https://img.shields.io/badge/Security-RBAC%20%7C%20Prompt%20Defense-emerald)
![Eval](https://img.shields.io/badge/Eval-9%2F9%20Passing-brightgreen)

**Permission-Aware Incident Triage & RBAC RAG Platform** built for SOC teams that need AI-assisted response without risking cross-role data leakage, prompt injection, or unapproved write actions.

> 🎥 **Demo Video:** *[Add your 90-second Loom link here]*  
> 🖼️ **Dashboard Preview:** *[Add a screenshot of `frontend/index.html` here, e.g. `docs/dashboard.png`]*

---

## Key Features & Security Guarantees

* **Pre-Retrieval RBAC Isolation:** Restricts candidate runbooks (`tier1_analyst`, `tier2_responder`, `admin`) *before* relevance ranking so unauthorized playbooks are never retrieved or leaked across roles.
* **Prompt-Injection Defense:** Detects, redacts, and isolates untrusted alert payloads inside `<untrusted_alert_data>` delimiters before triage.
* **Whole-Word Grounded Retrieval:** Uses whole-word tokenization, stop-word filtering, and a minimum relevance threshold (`score >= 2`) to prevent false-positive playbook matches and escalate unknown alerts for manual review.
* **Human-in-the-Loop Approval Gate:** Pauses high-impact write actions (`block_ip`, `create_jira_ticket`) under `PENDING_HUMAN_APPROVAL` until an analyst explicitly approves or rejects them.
* **Append-Only Audit Log:** Records every ingest, retrieval, proposal, and approval decision with actor, role, cited chunk IDs, and UTC timestamps.
* **Automated Evaluation Suite:** `eval/run_eval.py` verifies RBAC isolation, refusal behavior, and prompt-injection detection (**9/9 checks passing**).

---

## Architecture Overview

```text
[ SOC Analyst Console (frontend/index.html) ]
                    │  JWT (role-scoped)
                    ▼
[ FastAPI Backend (backend/app/main.py) ]
  ├── Alert Ingestion & Prompt-Injection Sanitizer
  ├── Pre-Retrieval RBAC Runbook Search (whole-word + stop-word filter)
  ├── Human-in-the-Loop Approval Gate (block_ip / create_jira_ticket)
  └── Append-Only Audit Logger
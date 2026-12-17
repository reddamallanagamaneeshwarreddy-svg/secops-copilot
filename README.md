# SecOpsCopilot

Permission-aware SOC incident triage & RBAC RAG platform with human-in-the-loop approval gates and immutable audit logging.

## Problem Statement
Security Operations Center (SOC) teams face high alert fatigue, but enterprises cannot deploy unconstrained AI chatbots over sensitive playbooks or production security controls due to data-leakage, hallucination, and prompt-injection risks.

SecOpsCopilot turns manual alert investigation into a human-verified workflow:
- **Pre-Retrieval RBAC RAG:** Filters runbook chunks in PostgreSQL (`pgvector`) by the analyst's JWT role *before* similarity search runs.
- **Prompt-Injection Defense:** Treats alert logs and ticket bodies as untrusted input wrapped in strict delimiters.
- **Human-in-the-Loop Approval Gate:** The agent can run read-only investigation tools automatically, while every state-changing write action pauses in a `pending_approvals` queue.
- **Immutable Audit Trail:** An append-only `audit_logs` table (protected by a PostgreSQL trigger) records every retrieval, tool call, approval, and rejection.

## Tech Stack
- **Backend:** Python, FastAPI, Pydantic
- **Database & Vector Store:** PostgreSQL 16 + `pgvector`
- **Auth:** JWT with role claims (`tier1_analyst`, `tier2_responder`, `admin`)
- **Frontend:** Dark-mode SOC analyst dashboard
- **Infra:** Docker & Docker Compose

## Quick Start
1. Copy `.env.example` to `.env`.
2. Start PostgreSQL (`pgvector`):
   ```bash
   docker compose up -d db

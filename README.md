# MDFC Triage Sentinel

An autonomous security operations agent that automatically analyzes **Microsoft Defender for Cloud Attack Path** alerts using a multi-agent LangGraph pipeline. Built to reduce analyst toil in cloud security operations.

![Python](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.109-green)
![LangGraph](https://img.shields.io/badge/LangGraph-0.2-purple)
![OpenAI](https://img.shields.io/badge/OpenAI-GPT--4o-orange)
![Azure](https://img.shields.io/badge/Azure-Defender%20for%20Cloud-0078D4)

---

## What It Does

When Microsoft Defender for Cloud surfaces a high-severity Attack Path alert, security teams face a flood of findings to manually triage. This agent automates that workflow:

1. **Fetches** attack paths from Defender for Cloud (on-demand or via webhook)
2. **Classifies** each affected resource as PROD, DEV, or IGNORED using subscription tags and a configurable name list
3. **Analyzes** resource context — VM power state, NSG exposure, open ports (22/3389/1433), active CVEs from Defender
4. **Generates** a structured security verdict with confidence level, patch priority, and business impact summary
5. **Creates Jira tickets** for confirmed findings (optional, requires Jira configuration)
6. **Pauses for human approval** before executing any action (Human-in-the-Loop)

---

## Architecture

```
Microsoft Defender for Cloud
         │
         ▼
  FastAPI Webhook / REST API
         │
         ▼
  LangGraph Supervisor
  ┌──────┴──────────────────┐
  │                         │
  ▼                         ▼
ContextAgent          NetworkAgent
(resource metadata,   (NSG rules,
 environment tag,      exposed ports,
 VM power state)       internet access)
         │
         ▼
    ThreatHunter
 (CVE data, active
  alerts, attack
  path context)
         │
         ▼
  Verdict Engine
  (PROD + internet-exposed + CVE → Critical)
         │
         ▼
  Action Node ← HITL interrupt (human approves first)
  ┌───────┴──────────┐
  │                  │
  ▼                  ▼
Jira Ticket     Alert Dismiss
  Creation
         │
         ▼
   PostgreSQL
 (state persistence,
  analysis history,
  deduplication)
```

**Key design decisions:**
- **Supervisor pattern** — a central LLM-based router decides which agent runs next, with rule-based fallback if the model is unavailable
- **HITL interrupts** — the graph pauses before any write action (Jira creation, alert dismissal); operators approve via API
- **Per-subscription client cache** — Azure SDK clients are initialized once per subscription and reused
- **Idempotent processing** — deduplication by attack path ID prevents re-analysis of the same finding

---

## Tech Stack

| Layer | Technology |
|---|---|
| API | FastAPI + uvicorn |
| Agent orchestration | LangGraph 0.2 (StateGraph + MemorySaver) |
| LLM | OpenAI GPT-4o via langchain-openai |
| Azure integration | azure-identity, azure-mgmt-* SDKs |
| State persistence | PostgreSQL 15 + SQLAlchemy 2 |
| Issue tracking | Jira REST API v3 (optional) |
| Containerization | Docker + docker-compose |

---

## Setup

### Prerequisites

- Python 3.11+
- Docker and docker-compose (for containerized deployment)
- An Azure account with **Microsoft Defender for Cloud** enabled
- An OpenAI API key
- Azure CLI installed and authenticated (`az login`) for local development

### 1. Clone and configure

```bash
git clone https://github.com/ahmetfkoc/mdfc-triage-sentinel.git
cd mdfc-triage-sentinel
cp .env.example .env
```

Edit `.env` with your values:

```env
OPENAI_API_KEY=sk-...
AZURE_SUBSCRIPTION_ID=your-subscription-id
# Optional — leave blank to use az login for local dev
AZURE_TENANT_ID=...
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
# Optional — Jira integration
JIRA_SERVER=https://your-org.atlassian.net
JIRA_EMAIL=your@email.com
JIRA_API_TOKEN=...
JIRA_PROJECT_KEY=SEC
```

### 2. Configure production subscriptions

Edit `src/config/prod_subscriptions.py` to list your organization's production Azure subscription names. Resources in these subscriptions receive higher severity verdicts.

```python
PROD_SUBSCRIPTION_NAMES: frozenset = frozenset({
    "prod-platform-east",
    "saas-core-prod",
    # ... your subscriptions
})
```

### 3. Run with Docker (recommended)

```bash
docker-compose up --build
```

This starts:
- **sentinel** — FastAPI service on port 8000
- **postgres** — PostgreSQL 15 on port 5432

### 4. Run locally (development)

```bash
pip install -r requirements.txt
# Start PostgreSQL separately, then:
uvicorn src.api.main:app --reload --port 8000
```

---

## Usage

### REST API

```bash
# Health check
curl http://localhost:8000/health

# List all high/critical attack paths from Defender
curl http://localhost:8000/attack-paths/mdfc

# Analyze a specific attack path
curl -X POST http://localhost:8000/attack-paths/{attack-path-id}/analyze

# View analysis history
curl http://localhost:8000/attack-paths/history

# Create a Jira ticket for a confirmed finding
curl -X POST http://localhost:8000/attack-paths/{attack-path-id}/create-ticket
```

### CLI

```bash
# List available attack paths
python analyze_attack_path.py --list --limit 20

# Analyze by ID
python analyze_attack_path.py --id <attack-path-id>

# Analyze by index from the list
python analyze_attack_path.py --index 0

# JSON output (for pipeline integration)
python analyze_attack_path.py --id <id> --json

# Debug logging (shows all Azure API calls)
python analyze_attack_path.py --id <id> --debug
```

### Webhook (event-driven)

Configure Defender for Cloud to send alerts to:
```
POST http://your-host:8000/webhook/mdfc
```

The agent processes alerts in the background and pauses at the HITL checkpoint. Approve or reject via:

```bash
# View pending investigations
curl http://localhost:8000/investigations

# Approve (creates Jira ticket)
curl -X POST http://localhost:8000/investigation/{alert-id}/approve \
  -H "Content-Type: application/json" \
  -d '{"approved": true, "comment": "Confirmed — internet-exposed prod VM with critical CVE"}'

# Reject (dismisses the alert)
curl -X POST http://localhost:8000/investigation/{alert-id}/approve \
  -H "Content-Type: application/json" \
  -d '{"approved": false, "comment": "False positive — dev environment, no public exposure"}'
```

---

## Environment Classification

Resources are classified to determine alert severity:

| Rule | Classification |
|---|---|
| Subscription name contains `eu` (case-insensitive) | IGNORED |
| Subscription tag `psec-sensitivity=high` | PROD |
| Subscription tag `psec-sensitivity=low` | DEV |
| Subscription name in `PROD_SUBSCRIPTION_NAMES` | PROD |
| Azure metadata lookup fails | PROD (fail-safe) |
| Anything else | DEV |

PROD resources with internet exposure receive Critical/High verdicts. DEV resources receive lower priority. IGNORED resources are excluded from patch targets entirely.

---

## Azure Permissions Required

The Service Principal or CLI identity needs these roles:

| Role | Scope | Purpose |
|---|---|---|
| Security Reader | Subscription | Read Defender alerts and attack paths |
| Reader | Subscription | Read resource metadata and tags |
| Network Contributor | Subscription | Read NSG rules (read-only operations) |

For the action node (alert dismissal):
| Security Admin | Subscription | Dismiss Defender alerts |

---

## Project Structure

```
mdfc-triage-sentinel/
├── src/
│   ├── api/
│   │   ├── main.py          # FastAPI app, all endpoints
│   │   └── schemas.py       # Pydantic request/response models
│   ├── graph/
│   │   ├── state.py         # TriageState TypedDict (shared agent state)
│   │   ├── supervisor.py    # LLM-based router + StateGraph definition
│   │   ├── workers.py       # ContextAgent, NetworkAgent, ThreatHunter
│   │   ├── action.py        # Jira creation + alert dismissal (HITL-gated)
│   │   └── checkpointer.py  # PostgreSQL LangGraph checkpointer
│   ├── tools/
│   │   ├── config.py        # Azure SDK client management (singleton)
│   │   ├── azure.py         # Resource metadata, VM state, NSG analysis
│   │   ├── defender.py      # Attack path queries, CVE data, alert details
│   │   ├── arg.py           # Azure Resource Graph KQL queries
│   │   └── jira.py          # JiraManager — ticket CRUD, deduplication
│   ├── llm/
│   │   └── client.py        # OpenAI GPT-4o wrapper (langchain-openai)
│   ├── services/
│   │   ├── attack_path_pipeline.py  # Main analysis pipeline
│   │   ├── attack_path_jira.py      # Jira integration service
│   │   └── alert_pipeline.py        # Alert ingestion pipeline
│   └── config/
│       ├── prod_subscriptions.py    # Production subscription registry
│       └── logging_config.py        # Structured logging setup
├── analyze_attack_path.py   # CLI entry point
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.

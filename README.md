# SOC Multi-Agent Threat Hunting System

> An AI-powered Security Operations Centre platform that uses a team of specialised LLM agents to autonomously hunt for threats, debate findings, enrich indicators of compromise, and auto-escalate cases — all running locally on a single machine with no cloud dependency.

**Authors:** Sruthi & Vishnu

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [How It Works](#how-it-works)
  - [Data Collection](#1-data-collection)
  - [Detection Layer](#2-detection-layer-sigmaamp-yara)
  - [AI Agent Layer](#3-ai-agent-layer)
  - [Threat Intelligence Enrichment](#4-threat-intelligence-enrichment)
  - [Verdict Scoring](#5-verdict-scoring)
  - [SOAR — TheHive Case Creation](#6-soar--thehive-case-creation)
  - [Evaluation Metrics](#7-evaluation-metrics)
- [Infrastructure](#infrastructure)
- [Installation](#installation)
- [Running the System](#running-the-system)
- [Attack Simulation](#attack-simulation)
- [Running Tests](#running-tests)
- [Environment Variables](#environment-variables)
- [MITRE ATT&CK Coverage](#mitre-attck-coverage)

---

## Overview

Traditional SOC analysts manually triage thousands of alerts per shift. Most are false positives, and real threats get buried. This system replaces that bottleneck with four specialised AI agents that each reason about a different attack surface simultaneously, debate when they disagree, and produce a structured verdict in under five minutes.

**What it does:**

- Pulls live alerts from Wazuh, Zeek, and Suricata (with a synthetic fallback for demos)
- Runs every alert through Sigma and YARA detection rules to pre-tag MITRE ATT&CK techniques
- Distributes alerts to four specialist LLM agents (Endpoint, Network, Identity, Intel)
- Triggers an AutoGen multi-agent debate if agent confidence scores diverge significantly
- Enriches extracted IOCs against MISP, OpenCTI, and Cortex simultaneously
- Computes a weighted confidence score and maps it to a verdict: `benign`, `suspicious`, or `malicious`
- Auto-creates a structured investigation case in TheHive for any non-benign verdict
- Records every hunt to SQLite for evaluation reporting and tracks false positive rates

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         DATA COLLECTION                             │
│  Wazuh Manager API  ──  Zeek JSON logs  ──  Suricata EVE JSON       │
│                    └──────────┬──────────┘                          │
│                         Synthetic fallback                          │
└──────────────────────────────┬──────────────────────────────────────┘
                               │  Alert objects (Pydantic)
┌──────────────────────────────▼──────────────────────────────────────┐
│                     DETECTION LAYER                                 │
│         Sigma Rules (YAML)  ──  YARA Rules (pattern matching)       │
│         alert.tags ← MITRE technique IDs appended on match          │
└──────────────────────────────┬──────────────────────────────────────┘
                               │  Tagged Alert objects
┌──────────────────────────────▼──────────────────────────────────────┐
│                     AI AGENT LAYER  (LangGraph StateGraph)          │
│                                                                     │
│   ┌─────────────┐  ┌──────────────┐  ┌──────────────┐              │
│   │  Endpoint   │  │   Network    │  │   Identity   │              │
│   │   Agent     │  │    Agent     │  │    Agent     │              │
│   │  (CrewAI)   │  │  (CrewAI)   │  │  (CrewAI)   │              │
│   └──────┬──────┘  └──────┬───────┘  └──────┬───────┘              │
│          └────────────────┼──────────────────┘                      │
│                           │ if |max_conf - min_conf| > 0.3          │
│                    ┌──────▼──────┐                                  │
│                    │  AutoGen    │                                   │
│                    │   Debate    │                                   │
│                    │ (3 rounds)  │                                   │
│                    └──────┬──────┘                                  │
│                           │                                         │
│                    ┌──────▼──────┐                                  │
│                    │    Intel    │  ← MISP + OpenCTI + Cortex       │
│                    │    Agent    │                                   │
│                    └──────┬──────┘                                  │
└──────────────────────────┬──────────────────────────────────────────┘
                           │  List[AgentFinding]
┌──────────────────────────▼──────────────────────────────────────────┐
│                     VERDICT ENGINE                                  │
│    Weighted average:  endpoint×0.35 + network×0.30 +               │
│                       intel×0.20 + identity×0.15                   │
│    < 0.30 → benign   0.30–0.60 → suspicious   ≥ 0.60 → malicious   │
└──────────┬────────────────────────────┬────────────────────────────┘
           │                            │
    ┌──────▼──────┐              ┌──────▼──────┐
    │   SQLite    │              │   TheHive   │
    │  MetricsDB  │              │    Case     │
    │ (evaluation)│              │  + IOCs     │
    └─────────────┘              └─────────────┘
           │
    ┌──────▼──────────────────────────┐
    │     Streamlit Dashboard         │
    │  Hunt · Cases · Metrics pages   │
    └─────────────────────────────────┘
```

---

## Tech Stack

### AI & Agent Orchestration

| Component | Library | Purpose |
|---|---|---|
| Workflow graph | LangGraph | Stateful directed agent pipeline with conditional edges |
| Agent roles | CrewAI | Defines specialist personas per agent |
| Multi-agent debate | AutoGen | RoundRobinGroupChat debate when agents disagree |
| LLM | phi3:latest via Ollama | Local inference, no cloud API, fully offline |
| Agent memory | FAISS + sentence-transformers | Vector similarity search over past hunts |

### Security Infrastructure (Docker)

| Service | Version | Port | Purpose |
|---|---|---|---|
| Wazuh Manager | 4.14.5 | 55000 | Endpoint detection, SIEM, alert REST API |
| Wazuh Dashboard | 4.14.5 | 443 | Web UI for alert visualisation |
| Wazuh Indexer | 4.14.5 | 9200 | OpenSearch — log storage and search |
| MISP | latest | 8443 | IOC threat intelligence feeds |
| OpenCTI | 5.x | 8080 | Threat knowledge graph (actors, campaigns, TTPs) |
| TheHive | 5.7.3 | 9000 | Security incident response and case management |
| Cortex | 3.x | 9001 | Automated IOC analysis (VirusTotal, Shodan, etc.) |
| Redis/Valkey | 7.x | 6379 | Pub/sub messaging and shared agent state |

### Detection

| Technology | Files | What it catches |
|---|---|---|
| Sigma rules | `detection/rules/sigma/*.yml` | LSASS dump, encoded PowerShell, PsExec, C2 beacon |
| YARA rules | `detection/rules/yara/*.yar` | Mimikatz strings, base64-encoded payloads |

### Data & Storage

| Component | Technology |
|---|---|
| Hunt metrics | SQLAlchemy ORM → SQLite |
| Vector store | FAISS IndexFlatL2 |
| Config | python-dotenv + Pydantic Settings |
| Logging | loguru (structured, file-rotated) |

### UI

| Component | Technology |
|---|---|
| Dashboard | Streamlit |
| Charts | Plotly |
| Theme | Custom dark CSS injected via `st.markdown` |

---

## Project Structure

```
soc-project/
│
├── shared/                     # Foundation layer
│   ├── schemas.py              # Pydantic models: Alert, IOC, AgentFinding, HuntResult
│   ├── config.py               # Settings object loaded from .env
│   └── logger.py               # loguru setup
│
├── data/                       # Data utilities
│   ├── log_generator.py        # Synthetic alert generator (demo/test fallback)
│   ├── metrics.py              # MetricsDB — SQLAlchemy ORM, hunt recording
│   ├── redis_client.py         # Valkey/Redis connection helper
│   └── db.py                   # SQLAlchemy engine and session factory
│
├── llm/                        # LLM abstraction
│   ├── llm_client.py           # Ollama HTTP client, JSON mode, retry logic
│   └── prompts.py              # System prompt templates per agent role
│
├── detection/                  # Rule-based detection (runs before agents)
│   ├── rule_engine.py          # Sigma + YARA rule loader and matcher
│   └── rules/
│       ├── sigma/              # 4 Sigma YAML rules
│       └── yara/               # 2 YARA rules
│
├── agents/                     # AI agent layer
│   ├── graph_state.py          # HuntState TypedDict for LangGraph
│   ├── coordinator.py          # LangGraph StateGraph — main workflow
│   ├── endpoint_agent.py       # Host/process/file activity analyst
│   ├── network_agent.py        # Network traffic analyst
│   ├── identity_agent.py       # User account and auth analyst
│   ├── intel_agent.py          # Threat intel correlation agent
│   └── debate_node.py          # AutoGen RoundRobinGroupChat debate
│
├── memory/                     # Agent long-term memory
│   ├── context_manager.py      # FAISS index: store and recall past hunts
│   └── vector_store.py         # Low-level FAISS/ChromaDB wrapper
│
├── collection/                 # Data ingestion
│   ├── endpoint/
│   │   └── wazuh_agent.py      # Wazuh REST API client, JWT auth, alert normalisation
│   └── network/
│       ├── zeek_parser.py      # Zeek JSON log parser (conn, dns, http)
│       └── suricata_parser.py  # Suricata EVE JSON parser
│
├── intel/                      # Threat intelligence clients
│   ├── misp_client.py          # MISP IOC lookup via REST API
│   └── opencti_client.py       # OpenCTI GraphQL queries (indicators, actors)
│
├── siem/
│   └── opensearch_client.py    # OpenSearch alert index client
│
├── soar/                       # Security Orchestration, Automation & Response
│   ├── thehive_client.py       # TheHive case + observable + task creation
│   └── cortex_client.py        # Cortex async IOC analysis job client
│
├── verdict/
│   └── scorer.py               # VerdictEngine — weighted scoring and verdict mapping
│
├── attack_sim/                 # Adversary simulation
│   ├── atomic_runner.py        # Atomic Red Team PowerShell executor
│   └── scenarios.py            # 3 named MITRE ATT&CK scenarios + detection validator
│
├── ui/                         # Streamlit web dashboard
│   ├── dashboard.py            # Entry point — page config, sidebar, landing page
│   ├── theme.py                # Dark SOC theme CSS
│   └── pages/
│       ├── 1_hunt.py           # Run threat hunts, view agent reasoning live
│       ├── 2_cases.py          # Past hunts, TheHive cases, quality ratings
│       └── 3_metrics.py        # Plotly charts — verdict, confidence, duration
│
├── tests/                      # pytest test suite
│   ├── test_schemas.py         # Pydantic model validation tests
│   ├── test_verdict.py         # VerdictEngine scoring logic tests
│   ├── test_log_generator.py   # Synthetic data generator tests
│   └── test_agents.py          # RuleEngine and LLMClient mock tests
│
├── docker-compose.yml          # Full infrastructure definition
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
└── .gitignore                  # Excludes .env, *.db, logs/, __pycache__/
```

---

## How It Works

### 1. Data Collection

The system uses a **3-tier alert collection hierarchy** with automatic fallback:

**Tier 1 — Wazuh Live Pull** (`collection/endpoint/wazuh_agent.py`)  
Authenticates to the Wazuh Manager REST API using JWT. Fetches recent alerts and normalises them into `Alert` Pydantic objects. Wazuh rule levels (0–15) map to our severity enum. MITRE technique IDs are extracted directly from Wazuh's `rule.mitre.id` field. If the JWT expires mid-session, the client automatically re-authenticates.

**Tier 2 — OpenSearch Query** (`siem/opensearch_client.py`)  
Queries the Wazuh Indexer (OpenSearch at port 9200) for alerts indexed from any source. Falls back to this if Wazuh API is unavailable.

**Tier 3 — Synthetic Generator** (`data/log_generator.py`)  
Generates realistic fake alerts covering known attack scenarios. Used for demos when live infrastructure is offline.

Network-layer collection is handled by:
- **ZeekParser** — tails `conn.log`, `dns.log`, `http.log`. Detects C2 keepalive connections (>300s duration), potential exfiltration (>10MB transfers), DGA malware via Shannon entropy on DNS query names (threshold: 3.5 bits/char), and suspicious HTTP user-agents.
- **SuricataParser** — tails `eve.json`, filters for `event_type=alert`, maps Suricata priority and category to MITRE techniques.

---

### 2. Detection Layer — Sigma & YARA

Every alert is passed through the `RuleEngine` before reaching any AI agent. This pre-tags alerts with MITRE technique IDs, reducing LLM hallucination.

**Sigma Rules** (`detection/rules/sigma/`)

YAML-based pattern matching against structured log fields:

| Rule | Technique | What it detects |
|---|---|---|
| `lsass_memory_access.yml` | T1003.001 | Process accessing LSASS memory (credential dumping) |
| `powershell_encoded_command.yml` | T1059.001 | `-EncodedCommand` flag in PowerShell execution |
| `psexec_lateral_movement.yml` | T1021.002 | PSEXESVC service creation (PsExec remote execution) |
| `c2_beaconing.yml` | T1071.001 | Periodic outbound connections to same external IP |

**YARA Rules** (`detection/rules/yara/`)

Binary/string pattern matching on raw alert data:

| Rule | What it catches |
|---|---|
| `mimikatz_strings.yar` | `sekurlsa::`, `lsadump::`, `privilege::`, `kerberos::` in log data |
| `encoded_powershell.yar` | Long base64 strings following `-EncodedCommand` or `-enc` |

When a rule fires, its MITRE technique ID is appended to `alert.tags`. Agents receive pre-labelled data.

---

### 3. AI Agent Layer

The agent workflow is a **LangGraph `StateGraph`** compiled into a runnable. All shared data lives in `HuntState` — a `TypedDict` that every node reads from and writes back to.

```
ingest → endpoint_agent → network_agent → identity_agent
                                                │
                               (conditional) ───┤ divergence > 0.3?
                                                │
                                          debate_node
                                                │
                                         intel_agent
```

Each agent:
1. Filters `state["alerts"]` to its relevant sources
2. Queries FAISS for the 3 most similar past hunts (agent memory)
3. Calls `LLMClient.chat()` with a role-specific system prompt and the filtered alerts as context
4. Parses the JSON response into an `AgentFinding` Pydantic object

**LLM Configuration** (`llm/llm_client.py`)

All agents share a single `LLMClient` that wraps Ollama's HTTP API:
- Model: `phi3:latest` (3.8B parameters, runs in ~5GB RAM)
- `"format": "json"` — Ollama's native JSON mode enforces schema compliance
- `temperature: 0` — deterministic output, minimises hallucination
- `num_predict: 450` — caps response length
- Timeout: 300s — accounts for cold model load

**AgentFinding schema:**
```python
class AgentFinding(BaseModel):
    agent_name: str
    summary: str
    confidence: float          # 0.0 – 1.0
    verdict: str               # "benign" | "suspicious" | "malicious"
    iocs: list[IOC]
    mitre_techniques: list[str]
    recommended_action: str
```

**AutoGen Debate** (`agents/debate_node.py`)

Triggered when `max(confidences) - min(confidences) > 0.3`. Three `AssistantAgent` objects (Analyst_A, Analyst_B, Moderator) run a `RoundRobinGroupChat` for up to 3 rounds. The debate summary is stored in `state["debate_result"]` and used by the Intel agent as additional context.

**Agent Memory** (`memory/context_manager.py`)

Past hunt summaries are embedded using `sentence-transformers` (`all-MiniLM-L6-v2`, 384 dimensions) and stored in a FAISS `IndexFlatL2` index. On each new hunt, the top-3 most similar past hunts are retrieved via L2 distance and injected into each agent's prompt.

---

### 4. Threat Intelligence Enrichment

The Intel agent queries three TI platforms in parallel for every extracted IOC:

**MISP** (`intel/misp_client.py`)  
Calls `/attributes/restSearch` with the IOC value. Returns matching event context: threat level, tags, event name, and associated malware families.

**OpenCTI** (`intel/opencti_client.py`)  
Makes raw GraphQL POST requests to the OpenCTI API. Two operations:
- `search_indicator(value)` — returns labels, confidence score, and linked threat actors for an IOC
- `get_technique_actors(technique_id)` — given a MITRE ID, returns all known APT groups that use it

**Cortex** (`soar/cortex_client.py`)  
Submits async analysis jobs to Cortex. Polls `GET /api/job/{id}` until completion. Returns structured enrichment reports from configured analysers (VirusTotal, Shodan, AbuseIPDB, etc.).

---

### 5. Verdict Scoring

`VerdictEngine` (`verdict/scorer.py`) applies a weighted average over all `AgentFinding` confidence scores:

| Agent | Weight | Rationale |
|---|---|---|
| Endpoint | 35% | Kernel-level events are hardest to fake |
| Network | 30% | C2 timing patterns are highly reliable |
| Intel | 20% | TI correlation adds strong signal |
| Identity | 15% | Auth anomalies need wider context |

Weights are normalised by the set of agents that actually ran (not all 4 are guaranteed). The score maps to:

```
score < 0.30  →  benign
0.30 ≤ score < 0.60  →  suspicious
score ≥ 0.60  →  malicious
```

---

### 6. SOAR — TheHive Case Creation

For any verdict of `suspicious` or `malicious`, `TheHiveClient.create_case_from_hunt()` is called automatically by the coordinator:

1. **Case created** — title includes hunt ID and verdict; description contains all agent summaries formatted as markdown; severity mapped from score (0.3→2, 0.6→3, 0.9→4)
2. **Observables attached** — each extracted IOC added as an observable with type `ip`, `domain`, or `hash`
3. **Task created** — title "Recommended Action"; description taken from the highest-confidence agent's `recommended_action` field

Analysts log into TheHive at `http://localhost:9000` and find a fully structured case ready for investigation.

---

### 7. Evaluation Metrics

Every hunt records a row to SQLite via SQLAlchemy:

| Field | Type | Description |
|---|---|---|
| `hunt_id` | str | UUID |
| `timestamp` | datetime | When the hunt ran |
| `verdict` | str | benign / suspicious / malicious |
| `score` | float | Weighted confidence score |
| `duration_s` | float | Wall-clock hunt duration |
| `debate_triggered` | bool | Whether AutoGen debate fired |
| `techniques_detected` | int | Unique MITRE technique count |
| `avg_confidence` | float | Mean agent confidence |
| `false_positive` | bool | Set when analyst rates quality < 2 |
| `reasoning_quality` | int | 1–5 analyst rating |

The Metrics page visualises these as Plotly charts: verdict distribution, confidence over time, hunt duration trend, and debate fire rate.

---

## Infrastructure

All services run in Docker Desktop (Windows 11, WSL2 backend):

```bash
# Start everything
docker compose up -d

# Check health
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

**Port allocation (no conflicts):**

```
443   — Wazuh Dashboard
55000 — Wazuh Manager API
9200  — Wazuh Indexer (OpenSearch)
6379  — Redis/Valkey
11434 — Ollama
8443  — MISP
8080  — OpenCTI
9010  — MinIO (OpenCTI file storage)
5672  — RabbitMQ (OpenCTI worker queue)
9000  — TheHive
9001  — Cortex
9999  — Elasticsearch (Cortex backend)
3000  — Open WebUI (Ollama web interface)
```

---

## Installation

### Prerequisites

- Windows 11 with Docker Desktop (WSL2 backend, 32GB RAM recommended)
- Python 3.11+
- Ollama installed locally — https://ollama.ai
- Atomic Red Team — https://github.com/redcanaryco/atomic-red-team

### 1. Pull the LLM model

```bash
ollama pull phi3:latest
```

### 2. Start infrastructure

```bash
docker compose up -d
```

Wait ~2 minutes for all services to become healthy:

```bash
docker ps
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment

```bash
cp .env.example .env
# Edit .env with your actual API keys from each service
```

Key values to fill in:

| Variable | Where to get it |
|---|---|
| `WAZUH_PASS` | Set during Wazuh deployment |
| `MISP_KEY` | MISP UI → Administration → Auth Keys |
| `OPENCTI_TOKEN` | OpenCTI UI → Profile → API Access |
| `THEHIVE_API_KEY` | TheHive UI → Organisation → API Keys |
| `CORTEX_API_KEY` | Cortex UI → Organisation → API Keys |

---

## Running the System

### Start the dashboard

```bash
cd soc-project
python -m streamlit run ui/dashboard.py --server.port 8502
```

Open `http://localhost:8502` in your browser.

### Pages

| Page | URL | What it does |
|---|---|---|
| Home | `/` | System overview and status |
| Hunt | `/1_hunt` | Run a threat hunt manually or with live Wazuh alerts |
| Cases | `/2_cases` | Past hunts, TheHive case links, reasoning quality rating |
| Metrics | `/3_metrics` | Plotly evaluation charts |

### Running a hunt via Python

```python
from agents.coordinator import HuntCoordinator

coordinator = HuntCoordinator()
result = coordinator.run_hunt(
    hypothesis="Possible LSASS credential dumping detected",
    use_synthetic=False   # True to use generated alerts for demo
)

print(result.verdict)     # malicious / suspicious / benign
print(result.score)       # 0.0 – 1.0
print(result.all_mitre_techniques)
```

---

## Attack Simulation

Uses Atomic Red Team to simulate real MITRE ATT&CK techniques against the local system. Wazuh detects these identically to real attacks.

### Run a single technique

```python
from attack_sim.atomic_runner import AtomicRunner

runner = AtomicRunner()
result = runner.run("T1003.001")   # LSASS memory access
print(result)
```

### Run a full scenario

```python
from attack_sim.scenarios import run_and_validate
from siem.opensearch_client import OpenSearchClient

# Runs all techniques in the scenario, waits 90s, measures detection rate
result = run_and_validate("credential_abuse", siem=OpenSearchClient())
print(result["detection_rate"])   # e.g. 0.75 (75% detected)
```

### Available scenarios

| Scenario | Techniques | Description |
|---|---|---|
| `credential_abuse` | T1003.001, T1078 | LSASS dump + valid account abuse |
| `lateral_movement` | T1021.002, T1570 | SMB remote services + tool transfer |
| `c2_beaconing` | T1071.001, T1095 | HTTP C2 protocol + non-standard C2 |

---

## Running Tests

```bash
cd soc-project
pytest tests/ -v
```

| Test file | What it covers |
|---|---|
| `test_schemas.py` | Pydantic model field validation and defaults |
| `test_verdict.py` | VerdictEngine scoring math and threshold mapping |
| `test_log_generator.py` | Synthetic alert generation and scenario coverage |
| `test_agents.py` | RuleEngine Sigma/YARA matching, LLMClient mock |

---

## Environment Variables

See `.env.example` for the full list. Core variables:

```env
# LLM
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=phi3:latest
OLLAMA_FALLBACK_MODEL=phi3:latest

# Wazuh
WAZUH_URL=https://localhost:55000
WAZUH_USER=admin
WAZUH_PASS=your_password
WAZUH_VERIFY_SSL=false

# OpenSearch
OS_HOST=localhost
OS_PORT=9200
OS_USER=admin
OS_PASS=admin

# Threat Intelligence
MISP_URL=http://localhost:8443
MISP_KEY=your_misp_key
OPENCTI_URL=http://localhost:8080
OPENCTI_TOKEN=your_opencti_token

# SOAR
THEHIVE_URL=http://localhost:9000
THEHIVE_API_KEY=your_thehive_key
CORTEX_URL=http://localhost:9001
CORTEX_API_KEY=your_cortex_key

# Storage
REDIS_URL=redis://localhost:6379
DB_URL=sqlite:///soc_hunts.db
VECTOR_STORE_BACKEND=faiss

# Attack Simulation
ATOMIC_PATH=C:\AtomicRedTeam
```

---

## MITRE ATT&CK Coverage

| Technique ID | Name | Detected By |
|---|---|---|
| T1003.001 | OS Credential Dumping: LSASS Memory | Sigma rule + Wazuh |
| T1059.001 | PowerShell | Sigma rule + YARA |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Sigma rule + Wazuh |
| T1071.001 | Application Layer Protocol: Web Protocols | Sigma rule + Zeek |
| T1078 | Valid Accounts | Wazuh auth logs |
| T1095 | Non-Application Layer Protocol | Suricata |
| T1570 | Lateral Tool Transfer | Wazuh file events |

---

## Authors

**Sruthi** — Cybersecurity engineering: Docker infrastructure, Wazuh deployment, Sigma/YARA detection rules, Atomic Red Team attack simulation, TheHive case management, Zeek/Suricata network monitoring, MISP/OpenCTI/Cortex threat intelligence integration.

**Vishnu** — AI engineering: LangGraph workflow orchestration, CrewAI agent design, AutoGen multi-agent debate, phi3/Ollama LLM integration, FAISS vector memory, Pydantic data models, VerdictEngine weighted scoring, Streamlit dashboard, SQLAlchemy metrics pipeline.

# Threat Hunter AI (TEPES)

**Enterprise-Grade AI-Powered Threat Hunting Platform**

Reduce threat hunting from 2-4 hours per technique to under 30 seconds. TEPES combines MITRE ATT&CK intelligence, Sigma detection rules, automated Elasticsearch query generation, and AI-powered natural language search into a unified threat hunting platform.

## Features

- **MITRE ATT&CK Integration**: Full corpus of 1,100+ techniques with AI-searchable descriptions, mitigations, and detection guidance
- **Sigma Rule Engine**: 3,000+ detection rules mapped to ATT&CK techniques with automatic Elasticsearch/Splunk query conversion
- **AI-Powered Search**: Natural language queries across all knowledge bases using ChromaDB + Sentence Transformers
- **Hunting Plan Generator**: Automated hunting plans with detection rules, ES queries, and mapped IR procedures
- **IR Playbook Manager**: Custom incident response playbooks mapped to MITRE techniques
- **Threat Intelligence**: IOC management with daily update support and automated correlation
- **LLM Integration**: Ollama/Mixtral for intelligent analysis and contextual recommendations
- **REST API**: Full-featured FastAPI backend for integration with SOC tooling
- **CLI Interface**: `threat_hunt.py` for rapid command-line threat hunting

## Quick Start

### Prerequisites

- Python 3.10+
- Docker & Docker Compose (recommended)
- Ollama with Mixtral model (for LLM features)
- 16GB+ RAM recommended

### Installation

```bash
# Clone the repository
git clone <your-repo-url>
cd threat-hunter-ai

# Option 1: Docker (Recommended)
cp .env.example .env
docker-compose up -d

# Option 2: Local Installation
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Download and ingest data
python scripts/download_mitre.py
python scripts/download_sigma.py
python scripts/ingest_all.py
```

### Usage

```bash
# CLI - Hunt by MITRE ATT&CK technique
python threat_hunt.py T1486

# CLI - Natural language hunt
python threat_hunt.py --query "ransomware encrypting files"

# CLI - Search Sigma rules
python threat_hunt.py --sigma "credential dumping"

# CLI - IR Playbook lookup
python threat_hunt.py --playbook ransomware

# API Server
python -m src.main
# Then: curl http://localhost:8000/api/v1/hunt/T1486
```

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                   CLI / REST API                     │
├─────────────────────────────────────────────────────┤
│                 Hunting Engine                        │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐            │
│  │  MITRE   │ │  Sigma   │ │ Playbook │            │
│  │ ATT&CK   │ │  Rules   │ │ Manager  │            │
│  └──────────┘ └──────────┘ └──────────┘            │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐            │
│  │  Threat  │ │    ES    │ │   LLM    │            │
│  │  Intel   │ │ Queries  │ │ Service  │            │
│  └──────────┘ └──────────┘ └──────────┘            │
├─────────────────────────────────────────────────────┤
│              Vector Store (ChromaDB)                 │
│           Sentence Transformers Embeddings           │
├─────────────────────────────────────────────────────┤
│         Data Layer (MITRE, Sigma, IOCs)              │
└─────────────────────────────────────────────────────┘
```

## Configuration

See `config/settings.yaml` for all configuration options including:

- LLM provider settings (Ollama endpoint, model selection)
- ChromaDB persistence paths
- Elasticsearch connection details
- Sigma rule conversion targets
- IOC feed URLs
- Logging configuration

## API Documentation

Once running, visit `http://localhost:8000/docs` for interactive Swagger documentation.

### Key Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/v1/hunt/{technique_id}` | GET | Generate hunting plan for ATT&CK technique |
| `/api/v1/hunt/query` | POST | Natural language threat hunt |
| `/api/v1/attack/techniques` | GET | List all ATT&CK techniques |
| `/api/v1/attack/techniques/{id}` | GET | Get technique details |
| `/api/v1/sigma/rules` | GET | List Sigma rules |
| `/api/v1/sigma/search` | POST | Search Sigma rules |
| `/api/v1/playbooks` | GET | List IR playbooks |
| `/api/v1/iocs` | GET | List current IOCs |
| `/api/v1/health` | GET | Health check |

## Testing

```bash
pytest tests/ -v --cov=src
```

## License

MIT License - See LICENSE file for details.

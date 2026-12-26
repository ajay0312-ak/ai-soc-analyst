# AI SOC Analyst

A locally running, AI-powered Security Operations Center assistant that analyzes SSH authentication logs, detects suspicious login activity, and generates AI-assisted investigation reports.

## 1. Features

- SSH authentication log analysis.
- Repeated failed-login detection.
- Source IP identification.
- Configurable detection threshold and time window.
- Modular DetectionAgent.
- Security alert validation using Pydantic.
- Local AI investigation using Qwen 2.5 3B Instruct.
- Evidence references and MITRE ATT&CK mapping.
- Risk assessment and recommended next steps.
- FastAPI REST API.
- Web-based security dashboard.
- Structured security audit logging.
- Automated tests using pytest.

## 2. Technology Stack

- Python 3.12
- FastAPI and Uvicorn
- Pydantic
- llama.cpp
- Qwen 2.5 3B Instruct (GGUF)
- CUDA acceleration
- HTML, CSS and JavaScript
- Pytest

## 3. Architecture

Security Logs
    |
    v
FastAPI Backend
    |
    v
DetectionAgent
    |
    v
SSH Log Analyzer
    |
    v
Security Alerts
    |
    v
Local Qwen Investigation Agent
    |
    v
Investigation Report

Security workflow events are recorded in logs/audit.jsonl.

## 4. Project Structure

ai-soc-analyst/
|-- app/
|   |-- agents/
|   |-- api/
|   |-- audit/
|   |-- core/
|   |-- integrations/
|   |-- models/
|   |-- orchestration/
|   |-- schemas/
|   |-- services/
|   |-- tools/
|-- data/
|-- logs/
|-- static/
|-- tests/
|-- main.py
|-- requirements.txt
|-- README.md

## 5. Run the Project

Activate the Python environment:

    source ~/ai-workspace/.venv/bin/activate

Start the local Qwen model server in one terminal:

    ~/ai-workspace/src/llama.cpp/build/bin/llama-server \
      -m ~/ai-workspace/models/qwen2.5-3b-instruct-q4_k_m.gguf \
      -ngl 99 -c 2048 \
      --host 127.0.0.1 --port 8080

Start the FastAPI application in another terminal:

    cd ~/ai-workspace/projects/ai-soc-analyst
    source ~/ai-workspace/.venv/bin/activate
    uvicorn main:app --host 127.0.0.1 --port 8000

Open the dashboard:

    http://127.0.0.1:8000

API documentation:

    http://127.0.0.1:8000/docs

## 6. API Endpoints

- GET /health
- POST /api/v1/analyze
- POST /api/v1/investigate

## 7. Run Tests

    pytest -v

Current verified result: 14 tests passed.

## 8. Security Considerations

- The application is configured for local access.
- AI-generated hypotheses require human verification.
- Detection results do not independently prove malicious activity.
- The application provides investigation assistance, not autonomous incident response.
- Do not expose the service publicly without authentication, authorization, audit-log protection and security hardening.

## 9. Project Status

Core SSH detection, local AI investigation, dashboard integration, audit logging and automated tests have been implemented and demonstrated.


## Screenshots

### 1. AI SOC Analyst Dashboard
![AI SOC Analyst Dashboard](docs/screenshots/dashboard.png)

### 2. Detected Security Alerts
![Detected Security Alerts](docs/screenshots/detected-alerts.png)

### 3. AI Investigation Report
![AI Investigation Report](docs/screenshots/investigation-report.png)

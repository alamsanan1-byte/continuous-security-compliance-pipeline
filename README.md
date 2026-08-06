# Continuous Security Compliance Monitoring Pipeline

A portfolio data-engineering project designed around the work of a **Data Engineer in Compliance Engineering**: ingest security telemetry, normalize it, evaluate regulatory/security controls automatically, persist the results, and generate auditable evidence.

The project uses only synthetic data. It is designed to show the intersection of **data engineering + cyber security + compliance automation** without using sensitive or proprietary information.

## Why this project exists

Traditional compliance checks are often periodic and manual. This project models a small continuous-assurance system: security events enter a pipeline, automated controls assess them, failed controls become structured findings, and evidence is written for later audit or investigation.

This demonstrates the same core problems found in security telemetry, database activity monitoring, regulatory monitoring, automated evidencing, and data-product pipelines.

## Architecture

```mermaid
flowchart TD
    A[Structured database events] --> C[Python ingestion + normalization]
    B[Unstructured authentication logs] --> C
    C --> D[Automated compliance controls]
    D --> E[(SQLite data store)]
    D --> F[JSON audit evidence]
```

## What it monitors

| Control | Security/compliance use case | Severity |
|---|---|---|
| CTRL-001 | Privileged admin login outside approved hours | High |
| CTRL-002 | Sensitive database access by a non-approved role | High |
| CTRL-003 | Privileged data change performed without MFA | Critical |
| CTRL-004 | Large database export over the approved threshold | High |
| CTRL-005 | Repeated failed authentication attempts | Medium |

Each failed control includes a SHA-256 evidence hash so evidence can be identified consistently and duplicate findings are constrained in the data store.

## Data engineering features

- Ingests **structured JSONL** database telemetry and **unstructured text** authentication logs.
- Parses and normalizes both formats into a common event model.
- Runs explainable, deterministic compliance rules over normalized telemetry.
- Loads normalized events and findings into a relational **SQLite** store.
- Produces machine-readable **JSON compliance evidence**.
- Uses parameterized SQL inserts and explicit schemas.
- Includes automated **unittest** coverage for ingestion, controls and end-to-end execution.
- Uses deterministic synthetic test data so the pipeline is safe to demonstrate publicly.
- Is ready for Git/GitHub version control and CI extension.

## Repository structure

```text
continuous-compliance-pipeline/
├── src/
│   ├── __init__.py
│   ├── generate_data.py       # synthetic security telemetry generator
│   └── pipeline.py            # ingestion, transformation, controls and loading
├── tests/
│   └── test_pipeline.py       # automated tests
├── requirements.txt
├── .gitignore
└── README.md
```

## Run it

From the project folder:

```bash
python -m venv .venv
```

Activate the environment on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

or macOS/Linux:

```bash
source .venv/bin/activate
```

Then:

```bash
python -m src.generate_data --output data
python -m src.pipeline --input data
python -m unittest discover -s tests -v
```

The pipeline creates:

- `output/compliance.db` — relational store containing normalized events and compliance findings.
- `output/compliance_evidence.json` — audit-friendly evidence bundle with failed controls and evidence hashes.

## Useful SQL analysis

After running the pipeline, you can query the database with SQLite:

```sql
SELECT control_id, severity, COUNT(*) AS findings
FROM findings
GROUP BY control_id, severity
ORDER BY findings DESC;
```

```sql
SELECT user, resource, action, COUNT(*) AS activity_count
FROM events
WHERE resource IN ('customer_profiles', 'transactions')
GROUP BY user, resource, action
ORDER BY activity_count DESC;
```

## How to explain it in an interview

> I built a Python and SQL security compliance data pipeline that ingests both structured database telemetry and unstructured authentication logs. It normalizes the data, automatically tests five security controls, stores events and findings in SQLite, and produces hashed JSON evidence for audit. I also wrote automated tests using synthetic telemetry so the pipeline can be safely and repeatedly demonstrated.

### Natural next steps

For an enterprise-scale version, I would replace local files with event streaming or cloud object storage, use a managed warehouse/lakehouse, orchestrate pipeline jobs, add schema/data-quality monitoring, and publish metrics to a security dashboard. The compliance rules could be configuration-driven and mapped to an organisation's regulatory control framework. AI could assist with summarising findings or prioritisation, while deterministic rules would remain the source of truth for control pass/fail decisions.

## CV project entry

**Continuous Security Compliance Monitoring Pipeline — Python, SQL, SQLite**  
- Built an end-to-end security telemetry pipeline to ingest and normalize structured JSONL and unstructured authentication logs for automated compliance monitoring.
- Implemented five explainable security controls covering privileged access, sensitive-data access, MFA enforcement, large exports and failed authentication activity.
- Designed a relational SQLite data model for telemetry and compliance findings and generated SHA-256-backed JSON evidence for auditability.
- Added deterministic synthetic data generation and automated tests covering ingestion, control detection and end-to-end pipeline execution.

## CV Skills Used

**Python • SQL • SQLite • ETL/Data Pipelines • Data Ingestion • Data Transformation • Structured & Unstructured Data • Security Telemetry • Database Activity Monitoring • Security Monitoring • Compliance Automation • Continuous Control Monitoring • Audit Evidence • SHA-256 Hashing • Data Modelling • Automated Testing (unittest) • Git/Version-Control-Ready Development • Problem Solving • Technical Documentation**

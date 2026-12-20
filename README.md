# ADAPT-RAG
## AI-Powered Automated Penetration Testing Framework

> **Project status:** Source code published on GitHub. Feature completion, testing results, and production deployment must be verified before they are described as complete.

ADAPT-RAG is an AI-assisted cybersecurity project designed to support authorized web application security assessments. Its intended approach combines security-scanning workflows with Retrieval-Augmented Generation (RAG), allowing assessment findings to be explained using relevant security knowledge and helping users understand possible remediation steps.

**Repository:** https://github.com/lekkha-venkat/ADAPT-RAG

---

## Table of Contents

- [Project Overview](#project-overview)
- [Problem Statement](#problem-statement)
- [Objectives](#objectives)
- [Planned Capabilities](#planned-capabilities)
- [Technology and Architecture](#technology-and-architecture)
- [Repository Structure](#repository-structure)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Running the Application](#running-the-application)
- [Testing and Evaluation](#testing-and-evaluation)
- [Security and Responsible Use](#security-and-responsible-use)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Author](#author)

---

## Project Overview

Security testing tools can produce technical findings that are difficult for beginners or non-specialist stakeholders to interpret. Security teams also need to connect detected issues with trusted references, assess their impact, and communicate practical remediation guidance.

ADAPT-RAG aims to bring these activities into one web-based workflow. The project is intended to:

1. Organize authorized security assessments.
2. Collect findings from configured security-analysis tools.
3. Retrieve relevant information from security knowledge sources.
4. Use an AI language model to help explain findings.
5. Present findings and remediation guidance through a web interface.
6. Support the preparation of assessment reports.

The application should be used as an aid to security professionals, not as a replacement for manual verification or professional judgement.

## Problem Statement

Traditional vulnerability assessment workflows may require users to move between multiple tools, reference sources, and reporting formats. This can make it harder to interpret findings consistently and prepare clear remediation guidance.

ADAPT-RAG explores how RAG and language-model capabilities can assist with security knowledge retrieval and explanation while keeping technical findings and supporting evidence available for review.

## Objectives

- Develop a web-based interface for managing security assessment activities.
- Connect the frontend to backend APIs.
- Explore the use of RAG for retrieving relevant cybersecurity knowledge.
- Support the analysis and explanation of vulnerability findings.
- Present remediation recommendations in understandable language.
- Organize assessment results for reporting and review.
- Evaluate the application using repeatable tests and authorized lab targets.

## Planned Capabilities

The following describes the intended project capabilities. Mark a capability as complete only after it has been implemented and tested in the current codebase.

| Capability | Intended purpose | Verification needed |
|---|---|---|
| Authentication | Provide controlled access to the application | Test login, logout, session handling, and access restrictions |
| Dashboard | Summarize projects and assessment activity | Confirm displayed values are based on application data |
| Project management | Organize assessment projects | Test create, view, update, and delete operations |
| Analysis workbench | Provide an interface for assessment workflows | Verify each control and its backend integration |
| Security scanning | Collect technical security findings | Verify scanner integration and evidence on an authorized lab |
| Knowledge base | Store or manage security reference material | Test ingestion, indexing, and retrieval |
| RAG workflow | Retrieve relevant context for analysis | Evaluate retrieval relevance and source traceability |
| AI-assisted analysis | Explain findings and suggest remediation | Validate outputs against trusted references and human review |
| Reports | Present assessment results | Verify report content, accuracy, and export formats |

## Technology and Architecture

The repository includes a frontend, backend, and Docker Compose configuration. The project design has been described as using the following technologies; confirm the actual dependencies and configured services in the repository before treating this list as definitive.

| Area | Technology / component |
|---|---|
| Frontend | React and TypeScript |
| Frontend build tooling | Vite |
| Styling | Tailwind CSS |
| Backend API | FastAPI (verify backend dependency files) |
| Relational database | PostgreSQL (if enabled in the current Compose configuration) |
| Cache / task broker | Redis (if enabled) |
| Vector database | Qdrant (if enabled) |
| Background processing | Celery (if enabled) |
| AI / language model | Provider configured through environment variables |
| Version control | Git and GitHub |
| Container orchestration | Docker Compose |

### High-level architecture

```text
User
 |
 v
React + TypeScript frontend
 |
 v
Backend API
 |
 +--------------------+---------------------+
 |                    |                     |
 v                    v                     v
Assessment logic   Knowledge retrieval   Report generation
 |                    |
 v                    v
Security tools     Vector database
 |                    |
 +----------+---------+
            |
            v
      AI / LLM provider
            |
            v
   Explanations and remediation
            |
            v
       Frontend results
```

This is a conceptual view. Update it to match the implemented modules, actual API routes, and enabled services.

## Repository Structure

The repository currently includes the following main areas (confirm exact filenames in the latest GitHub version):

```text
ADAPT-RAG/
├── backend/
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── context/
│   │   ├── pages/
│   │   └── services/
│   ├── package.json
│   └── vite.config.ts
├── .env.example
├── .gitignore
└── docker-compose.yml
```

Additional documentation can be organized as follows:

```text
docs/
├── architecture.md
├── installation.md
├── user-guide.md
├── api-documentation.md
├── testing-report.md
└── screenshots/
```

## Getting Started

### Prerequisites

Install the tools required by the services you intend to run:

- Git
- Docker Desktop with Docker Compose, if using the Compose setup
- Node.js and npm, if running the frontend directly
- Python version required by the backend dependency/configuration files, if running the backend directly

Check the repository's dependency files for the exact supported versions. Do not assume versions that are not specified by the project.

### Clone the repository

```bash
git clone https://github.com/lekkha-venkat/ADAPT-RAG.git
cd ADAPT-RAG
```

### Inspect the project files

Before starting services, review:

- `docker-compose.yml`
- `.env.example`
- Backend dependency and configuration files
- `frontend/package.json`
- Any backend or frontend setup instructions

If the repository does not yet contain all required setup instructions, add them after verifying the actual configuration.

## Configuration

1. Create a local `.env` file using `.env.example` as a guide, if the application expects a root-level environment file.
2. Fill in values locally using credentials and services you are authorized to use.
3. Keep `.env` out of Git.
4. Use placeholders only in `.env.example`.
5. Never put API keys, passwords, private tokens, or production credentials in source code or documentation.

Example placeholder format:

```dotenv
SECRET_KEY=replace_with_a_secure_random_value
POSTGRES_USER=your_database_user
POSTGRES_PASSWORD=replace_with_a_secure_password
POSTGRES_DB=your_database_name
GEMINI_API_KEY=
OPENAI_API_KEY=
ANTHROPIC_API_KEY=
```

The names and required values must be checked against the application's actual settings and Compose file. Do not copy this example blindly if the project uses different variable names.

## Running the Application

The exact commands depend on the current backend setup and Compose configuration. First inspect `docker-compose.yml` and the backend/frontend dependency files.

If Docker Compose is the supported startup method, a typical workflow is:

```bash
docker compose config
docker compose up --build
```

Run these commands only after creating and checking the local environment configuration. Review the output for missing variables, failed health checks, and service startup errors.

If running components separately, follow the instructions in their respective dependency files. Add the verified commands, service URLs, and default ports to `docs/installation.md`.

Do not publish local credentials or expose development services directly to the public internet.

## Testing and Evaluation

Record actual test evidence. Do not invent accuracy, precision, recall, F1-score, scan counts, response times, or other results.

Recommended test areas:

| Test area | Example verification |
|---|---|
| Frontend | Pages load; navigation and forms behave correctly |
| Authentication | Valid and invalid login; protected pages reject unauthorized access |
| Backend API | Expected success and error responses |
| Database | Application can connect and perform required operations |
| Background tasks | Jobs are queued, processed, and report failures clearly |
| Knowledge ingestion | Supported documents are processed and indexed |
| Retrieval | Relevant documents are returned for representative queries |
| AI analysis | Explanations are grounded in retrieved context and reviewed |
| Scanning | Only authorized lab targets are assessed |
| Reporting | Report fields match the underlying findings |

For AI/RAG evaluation, consider recording:

- Retrieval relevance and source correctness.
- Whether explanations match the evidence.
- Whether remediation advice is technically appropriate.
- Unsupported or hallucinated statements.
- Response time under a documented test setup.

Add the actual test environment, test cases, results, limitations, and date to `docs/testing-report.md`.

## Security and Responsible Use

ADAPT-RAG is intended for authorized security testing, education, and defensive assessment.

- Scan only systems that you own or have explicit written permission to test.
- Use deliberately vulnerable training applications or isolated lab environments for demonstrations.
- Confirm target authorization and scope before every assessment.
- Do not use the application to access, disrupt, or damage systems.
- Protect credentials and assessment data.
- Apply authentication, authorization, input validation, rate limits, and audit logging before any shared deployment.
- Review AI-generated findings and remediation advice manually.
- Do not treat an AI explanation as proof that a vulnerability exists.

If a security issue is discovered in this project, report it privately to the maintainer rather than publishing exploit details or secrets in a public issue.

## Limitations

The capabilities and reliability of this project depend on the modules actually implemented, the security tools configured, the quality of retrieved knowledge, and the selected AI provider.

AI-generated explanations can be incomplete or incorrect. Scanner results can contain false positives and false negatives. Every important finding must be checked against technical evidence and, where appropriate, manually reproduced in an authorized environment.

This repository documentation does not claim that the application is production-ready, independently audited, or validated against a particular benchmark.

## Roadmap

- [ ] Verify repository contains no secrets or private configuration.
- [ ] Document exact backend and frontend setup instructions.
- [ ] Complete and validate the README and architecture documentation.
- [ ] Verify authentication and role/access controls.
- [ ] Verify database, cache, vector database, and background-worker integrations.
- [ ] Validate knowledge ingestion and RAG retrieval.
- [ ] Validate AI explanations against trusted references.
- [ ] Test scanning against an authorized lab target.
- [ ] Record reproducible test results.
- [ ] Add genuine application screenshots.
- [ ] Review deployment security before making the application publicly accessible.

## Contributing

Contributions should be made through a clear branch and pull-request workflow.

1. Fork the repository.
2. Create a branch for your change.
3. Make a focused change.
4. Run relevant tests.
5. Describe the change and test evidence in the pull request.

Do not include secrets, personal data, or unauthorized target information in commits or issues.

## License

No license is asserted by this README. Add a `LICENSE` file only after choosing a license and confirming that you have the right to license all included code and assets. Until then, do not assume that the repository is open for reuse.

## Author

**Lekkha Venkat**

GitHub: https://github.com/lekkha-venkat

---

*Documentation note: This README is a project documentation starting point based on the repository structure and project description available at the time it was prepared. Verify all technology choices, commands, service names, and feature-completion claims against the current source code before publishing updates.*

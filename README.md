# SENTINEL AI

Production-quality AI code review platform. Analyzes source code, detects bugs and security vulnerabilities, evaluates quality, proposes verified fixes, and generates tests.

## Assumptions

The following default decisions (Section 10) are applied:
- **LLM Provider:** Anthropic is the default provider, with the LLM gateway configurable for OpenAI, Google, and Hugging Face endpoints.
- **Deployment Model:** Multi-tenant design with per-user isolation (single-team use is a subset).
- **Source Retention:** Hash and findings only by default; source snapshots are opt-in per project with a configurable retention period.
- **Languages:** Python and TypeScript/JavaScript first (full depth), followed by Java, Go, and C/C++ after Phase 9.
- **Project Directory:** `sentinel-ai/` with separate `backend/`, `frontend/`, `infra/`, `benchmarks/`, and `docs/` directories.

## Local Development (Phase 0)

### Prerequisites
- Docker & Docker Compose
- Python 3.12+
- Node.js 20+

### Quick Start
1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Start services with Docker Compose:
   ```bash
   docker compose up -d --build
   ```
3. Check health:
   - Backend API: `http://localhost:8000/health`
   - OpenAPI Docs: `http://localhost:8000/docs`
   - Frontend: `http://localhost:5173`

### Running Tests
Backend:
```bash
cd backend
pytest
```

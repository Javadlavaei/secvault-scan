# secvault-scan

Defensive AppSec scanner combining a single-pass C++20 entropy and secret detector, Python AST SAST rules, an HTTP security header auditor, OASIS SARIF 2.1.0 export, SQLite WAL persistence, a FastAPI API + CLI, and a React 18 / TypeScript console.

## Components

- **`engine-cpp/` (C++20, C ABI):** Single-pass, ReDoS-safe secret detector and Shannon entropy engine exported via `extern "C"` (`sv_core_version`, `sv_shannon_entropy`, `sv_scan_buffer`). Automatically redacts matched values (`ab***yz`) before leaving native memory.
- **`backend/` (Python 3.12, FastAPI, SQLite WAL):**
  - `native_bridge.py`: `ctypes` loader for `libsecvault_core.so` with a pure-Python fallback.
  - `ast_sast.py`: AST visitor covering shell execution, `eval`/`exec`, unsafe deserialization, interpolated SQL, weak hashing, disabled TLS verification, and `DEBUG = True`.
  - `headers_audit.py`: Evaluates CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Set-Cookie` flags into a 0–100 score and A–F grade.
  - `sarif.py`: Exports OASIS SARIF 2.1.0 JSON for CI code-scanning integration.
  - `cli.py`: `secvault scan <path> [--sarif out.sarif] [--json] [--fail-on critical|high|medium|low]`.
- **`frontend/` (TypeScript 5.6, React 18, Vite 5):** Scan submission, severity filtering, finding status triage (`open` / `suppressed` / `fixed`), SARIF download, and HTTP header audit console.

## Rules

| Rule | CWE | Severity | Category | Check |
|------|-----|----------|----------|-------|
| `SEC001` | CWE-798 | critical | secret | AWS access key ID (`AKIA...`) |
| `SEC002` | CWE-798 | critical | secret | GitHub token (`ghp_`, `gho_`, `ghu_`, `github_pat_`) |
| `SEC003` | CWE-321 | critical | secret | Embedded PEM private key header |
| `SEC004` | CWE-798 | high | secret | Hardcoded JSON Web Token |
| `SEC005` | CWE-798 | high | secret | High-entropy hardcoded credential assignment (Shannon >= 3.4) |
| `SAST001` | CWE-78 | critical/high | sast | `os.system`, `os.popen`, or `subprocess.*(..., shell=True)` |
| `SAST002` | CWE-95 | critical | sast | `eval()` / `exec()` |
| `SAST003` | CWE-502 | high | sast | `pickle.load(s)` or `yaml.load()` without `SafeLoader` |
| `SAST004` | CWE-89 | critical | sast | Interpolated SQL string in `.execute()` / `.executemany()` |
| `SAST005` | CWE-327 | medium | sast | `hashlib.md5()` / `sha1()` without `usedforsecurity=False` |
| `SAST006` | CWE-295 | high | sast | TLS verification disabled (`verify=False`) |
| `SAST007` | CWE-798 | medium | sast | `DEBUG = True` in source |

## Throughput

Command: `make -C engine-cpp bench` (`g++ -O3 -std=c++20 -Wall -Wextra -Werror`, 5.00 MB synthetic source buffer):

```text
scanned_mb=5.00 findings=254 elapsed_ms=20.98 throughput_mb_s=238.37
```

## Setup & CLI

```bash
# 1. Build and test C++20 core
make -C engine-cpp lib test bench

# 2. Install backend dependencies and run checks
pip install -r backend/requirements.txt
ruff check backend/src backend/tests
PYTHONPATH=backend/src pytest -v backend/tests

# 3. Build frontend console
cd frontend
npm install --no-audit --no-fund
npx tsc --noEmit
npm run build
cd ..

# 4. Run API + UI server
PYTHONPATH=backend/src uvicorn secvault.app:app --host 127.0.0.1 --port 8000
```

CLI usage:

```bash
PYTHONPATH=backend/src python3 -m secvault.cli scan ./src --sarif report.sarif --fail-on high
```

## Docker

```bash
docker compose up --build
```

## License

MIT

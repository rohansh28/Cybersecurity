# DependencyGuard

**Risk-prioritized analysis of suspicious Python dependency updates.**

DependencyGuard is an educational research prototype based on the proposed architecture in the accompanying assignment. It compares two source versions of a Python package, flags selected suspicious patterns in added or modified functions, builds a simple dependency graph, estimates changed-code reachability, and produces an explainable priority score.

> **Research status:** Initial prototype. It has not been validated against a representative malware dataset and is not a production security scanner. Static analysis is approximate and can produce false positives and false negatives.

## Features

- AST-based function extraction and version comparison
- Initial suspicious-pattern rules:
  - environment variable access
  - network-related calls
  - dynamic execution (`exec`, `eval`, `compile`)
  - process spawning
  - base64 decoding combined with dynamic execution
- Simple dependency graph support using NetworkX
- Approximate application-to-function reachability
- Explainable 0–100 priority score
- Streamlit dashboard

## Quick start

Use Python 3.10 or newer.

```bash
# 1. Create and activate a virtual environment (recommended)
python -m venv .venv

# Windows PowerShell:
.venv\Scripts\Activate.ps1

# macOS/Linux:
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the dashboard
streamlit run app.py
```

## Run the sample analysis

The repository includes a harmless demonstration package pair under `examples/`:

- `examples/old_package/`
- `examples/new_package/`
- `examples/sample_app/`

In the dashboard, select these folders and run the analysis. The new version contains a demonstration function that reads an environment variable and makes an HTTP request. **Do not put real credentials in the sample files.** The tool only parses source; it does not execute the package.

## Project structure

```text
DependencyGuard/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── modules/
│   ├── __init__.py
│   ├── version_diff.py
│   ├── suspicious_rules.py
│   ├── dependency_graph.py
│   ├── reachability.py
│   └── risk_scoring.py
└── examples/
    ├── old_package/
    ├── new_package/
    └── sample_app/
```

## Current analysis limitations

- Function matching is based on function names and source text; complex refactors may be misclassified.
- The call graph is a lightweight approximation, not a complete Python call graph.
- Dynamic imports, reflection, callbacks, decorators, monkey-patching and aliasing can hide call paths.
- Dependency exposure is only as complete as the dependency information supplied by the user.
- The score is a prioritisation heuristic, **not** a probability that a package is malicious.
- A suspicious API such as network access or environment access is not proof of malicious intent.

## Safety

DependencyGuard does not install or execute scanned packages. It reads Python source files for static inspection. Analyse untrusted packages in a separate, disposable environment and do not run their installation scripts.

## Roadmap

- Improve import resolution and call graph construction
- Parse `requirements.txt` and lockfiles more comprehensively
- Add test fixtures and manually labelled reachability cases
- Evaluate precision, recall, false-positive rate, reachability accuracy and runtime
- Explore isolated dynamic analysis as a separate future extension

## Academic context

This repository implements an initial prototype of the proposed DependencyGuard architecture. It should be presented as a work in progress, not as a validated replacement for tools such as Socket, Snyk or OSV-Scanner.

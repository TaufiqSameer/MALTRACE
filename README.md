# MALTRACE

**An Explainable AI-Driven Android Malware Detection and Analysis Framework**

MALTRACE is a static Android application analysis framework designed to inspect APK files, extract security-relevant evidence, and support explainable malware detection.

The project aims to combine multiple layers of Android application analysis, including manifest inspection, DEX analysis, native library inspection, file structure analysis, and eventually machine learning-based classification.

The primary objective is not just to classify an APK as malicious or benign, but to provide understandable evidence that helps analysts investigate potentially suspicious applications.

> **Project status:** Under active development. Some analysis modules are implemented as independent prototypes and are not yet integrated into a complete analysis pipeline.

---

## 1. Objectives

- Perform static analysis of Android APK files.
- Extract structural and behavioral indicators from application components.
- Identify potentially suspicious permissions, API invocations, embedded endpoints, and native-library characteristics.
- Preserve evidence provenance and analysis limitations.
- Develop explainable malware detection using machine learning.
- Generate analyst-oriented reports supported by extracted evidence.

## 2. Architecture

MALTRACE currently uses a hybrid Rust and Python architecture.

| Component | Responsibility |
|---|---|
| Rust engine | File hashing, entropy calculation, file identification, and APK structural inspection |
| Python analyzers | Manifest, DEX, ELF, native string, and endpoint analysis |
| FastAPI | Backend API layer |
| Future correlation engine | Correlate evidence from independent analysis layers |
| Future ML module | Malware classification and explainability |
| Future frontend | Analyst dashboard and report visualization |

The Rust engine communicates with Python through a command-line interface. It prints JSON results to standard output, while Python invokes the executable through `subprocess.run()` with a timeout.

## 3. Current Capabilities

### Rust engine
- MD5, SHA-1, and SHA-256 calculation.
- File entropy calculation.
- File magic-byte identification.
- File extension and signature mismatch detection.
- APK ZIP entry inspection.
- ZIP64 metadata handling.
- Hidden archive-entry detection.
- Decompression resource limits.
- Per-entry error handling.
- Central-directory verification status.

### Python analysis prototypes
- Android manifest inspection using Androguard.
- Permission and component extraction.
- DEX metadata extraction.
- Preliminary sensitive API invocation identification.
- ELF metadata and imported-symbol inspection.
- Native library string extraction.
- Embedded URL and endpoint extraction.

### Backend
- FastAPI application initialization.
- Health-check endpoint.
- Rust engine subprocess integration.
- JSON result parsing and timeout handling.

These capabilities are implemented at different levels of maturity. They are not yet orchestrated into a complete upload-to-report workflow.

## 4. Technology Stack

| Technology | Purpose |
|---|---|
| Rust | Core APK structural analysis |
| Python | Analysis modules and backend integration |
| FastAPI | REST API |
| Androguard | Android APK and DEX analysis |
| pyelftools | ELF inspection |
| Goblin | Rust binary-format inspection |
| Serde / Serde JSON | Rust JSON serialization |

## 5. Project Structure

```text
MALTRACE/
│
├── backend/
│   ├── app/
│   │   ├── analyzers/
│   │   ├── services/
│   │   │   └── rust_engine.py
│   │   └── main.py
│   │
│   ├── requirements.txt
│   └── test_rust_engine.py
│
├── rust-engine/
│   ├── src/
│   │   ├── apk/
│   │   ├── entropy.rs
│   │   ├── hashing.rs
│   │   ├── magic.rs
│   │   └── main.rs
│   │
│   ├── Cargo.toml
│   └── Cargo.lock
│
├── .gitignore
└── README.md
```

The structure above represents the current intended layout; adjust individual entries if your local repository differs.

## 6. Setup and Execution

### Prerequisites

- Rust toolchain and Cargo.
- Python 3.13.
- Required Python dependencies from `backend/requirements.txt`.

### Build the Rust engine

From the repository root:

```powershell
cd rust-engine
cargo build --release
```

### Run the Rust engine directly

```powershell
cargo run --release -- "path\to\application.apk"
```

The engine prints its JSON analysis result to standard output.

### Run the Python backend

From the repository root:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Start FastAPI:

```powershell
uvicorn app.main:app --reload
```

The backend is available at:

```text
http://127.0.0.1:8000
```

Health check:

```text
http://127.0.0.1:8000/health
```

### Test Rust-Python integration

```powershell
python test_rust_engine.py
```

## 7. Security and Safety Guidelines

MALTRACE is designed for static analysis.

- APK files are inspected without installing or executing them.
- Real malware samples should only be handled in an isolated analysis environment.
- Malware samples must never be committed to the Git repository.
- Samples should be stored separately from source code.
- Uploaded files must be subject to file-size limits and type validation.
- Archive inspection must respect decompression and resource limits.
- External analysis tools should have execution timeouts.
- Analysis reports should describe observed evidence and limitations rather than present unsupported definitive verdicts.

Static analysis results must be interpreted carefully. For example:

- A declared permission does not prove that the application uses it.
- An API invocation does not prove that the method executes.
- An embedded URL does not prove that a network request occurs.
- High entropy alone does not establish malicious intent.

## 8. Current Limitations

- Analysis modules are not yet integrated into a unified orchestration pipeline.
- API invocation extraction is preliminary and requires cross-reference-based analysis.
- Static analysis cannot establish all runtime behavior.
- Reflection, dynamic loading, and obfuscated code can limit visibility.
- Flutter and other cross-platform applications may place significant application logic outside conventional DEX code.
- No complete evidence correlation or ML classification pipeline is currently available.

## 9. Development Roadmap

1. Complete infrastructure hardening and Rust-Python integration.
2. Build the upload-to-report vertical slice.
3. Improve Android analysis modules and code-origin attribution.
4. Implement evidence correlation and analyst-oriented reporting.
5. Collect a representative APK dataset and develop ML baselines.
6. Build the frontend dashboard.
7. Validate detection performance, explainability, and analysis coverage.

## 10. Research Direction

MALTRACE focuses on evidence-driven Android malware analysis.

Its intended contribution is the combination of multi-layer static analysis, evidence provenance, cross-layer correlation, analysis coverage reporting, and explainable machine learning.

The framework aims to communicate not only what suspicious indicators were identified, but also where they originated, how reliable the observations are, and what the analysis could not inspect.

---

**MALTRACE — Explainable Android Malware Analysis**
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any
PROJECT_ROOT = Path(__file__).resolve().parents[3]
RUST_ENGINE_DIR = PROJECT_ROOT / "rust-engine"
EXECUTABLE_NAME = (
    "rust-engine.exe"
    if platform.system() == "Windows"
    else "rust-engine"
)
DEFAULT_EXECUTABLE = (
    RUST_ENGINE_DIR / "target" / "release" / EXECUTABLE_NAME
)
RUST_ENGINE_PATH = Path(
    os.environ.get("MALTRACE_RUST_ENGINE", DEFAULT_EXECUTABLE)
)
DEFAULT_TIMEOUT = 120
class RustEngineError(Exception):
    """Raised when the Rust analysis engine fails."""
def analyze_apk(
    apk_path: str | Path,
    timeout: int = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    apk_path = Path(apk_path).resolve()
    if not apk_path.is_file():
        raise RustEngineError("APK file does not exist.")
    if not RUST_ENGINE_PATH.is_file():
        raise RustEngineError(
            f"Rust engine executable not found: {RUST_ENGINE_PATH}"
        )
    try:
        result = subprocess.run(
            [str(RUST_ENGINE_PATH), str(apk_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise RustEngineError(
            f"Rust analysis exceeded the {timeout}-second timeout."
        ) from exc

    except OSError as exc:
        raise RustEngineError(
            f"Could not execute Rust engine: {exc}"
        ) from exc

    if result.returncode != 0:
        raise RustEngineError(
            f"Rust engine exited with code {result.returncode}: "
            f"{result.stderr.strip()}"
        )

    try:
        return json.loads(result.stdout)

    except json.JSONDecodeError as exc:
        raise RustEngineError(
            "Rust engine returned invalid JSON."
        ) from exc

"""Bridge adapter connecting the Python backend to the Rust `sentinel-parser` JSONL CLI."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .models import validate_raw_fragment, validate_record


class ParserBridgeError(RuntimeError):
    """Raised when the parser CLI bridge encounters a fatal execution error."""


class ParserUnavailableError(ParserBridgeError):
    """Raised when the compiled Rust `sentinel-parser` CLI binary is not available."""


class ParserAdapter(Protocol):
    def parse_fragments(self, fragments: Iterable[Any]) -> "ParserBatchResult": ...


@dataclass
class ParserBatchResult:
    records: list[dict[str, Any]] = field(default_factory=list)
    stderr_lines: list[str] = field(default_factory=list)
    parser_errors: int = 0
    dropped_invalid_fragments: int = 0


def find_parser_binary(explicit_path: str | Path | None = None) -> Path | None:
    """Locate a compiled `sentinel-parser` executable if built on this host."""
    if explicit_path is not None:
        candidate = Path(explicit_path)
        return candidate if candidate.is_file() else None

    env_path = os.environ.get("SENTINEL_PARSER_BIN")
    if env_path:
        candidate = Path(env_path)
        if candidate.is_file():
            return candidate

    repo_root = Path(__file__).resolve().parent.parent
    exe_suffix = ".exe" if os.name == "nt" else ""
    for profile in ("release", "debug"):
        candidate = repo_root / "parser" / "target" / profile / f"sentinel-parser{exe_suffix}"
        if candidate.is_file():
            return candidate

    on_path = shutil.which("sentinel-parser")
    return Path(on_path) if on_path else None


class RustParserCliAdapter:
    """Streams `RawFragment` JSONL to `sentinel-parser` stdin and reads `Record` JSONL from stdout."""

    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        command: list[str] | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self.explicit_binary_path = binary_path
        self.command = list(command) if command is not None else None
        self.timeout_s = max(0.5, float(timeout_s))

    def _resolve_command(self) -> list[str]:
        if self.command is not None:
            return self.command
        found = find_parser_binary(self.explicit_binary_path)
        if found is None:
            raise ParserUnavailableError(
                "Compiled Rust `sentinel-parser` CLI binary not found. "
                "Build it with `cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser` "
                "(requires Visual Studio C++ Build Tools `link.exe` on Windows or GCC on Linux)."
            )
        return [str(found)]

    def parse_fragments(self, fragments: Iterable[Any]) -> ParserBatchResult:
        cmd = self._resolve_command()
        result = ParserBatchResult()

        stdin_lines: list[str] = []
        for raw in fragments:
            valid = validate_raw_fragment(raw)
            if valid is None:
                result.dropped_invalid_fragments += 1
                result.parser_errors += 1
                continue
            stdin_lines.append(json.dumps(valid))

        if not stdin_lines:
            return result

        stdin_payload = "\n".join(stdin_lines) + "\n"
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self.timeout_s,
                check=False,
            )
        except OSError as exc:
            raise ParserBridgeError(f"Failed executing parser CLI {cmd}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise ParserBridgeError(f"Parser CLI timed out after {self.timeout_s}s") from exc

        for err_line in (proc.stderr or "").splitlines():
            stripped = err_line.strip()
            if stripped:
                result.stderr_lines.append(stripped)
                if "error" in stripped.lower() or "invalid" in stripped.lower():
                    result.parser_errors += 1

        if proc.returncode != 0:
            raise ParserBridgeError(
                f"Parser CLI exited with code {proc.returncode}: {' | '.join(result.stderr_lines[-3:])}"
            )

        for out_line in (proc.stdout or "").splitlines():
            stripped = out_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except ValueError as exc:
                result.parser_errors += 1
                result.stderr_lines.append(f"Invalid JSON emitted on parser stdout: {exc}")
                continue
            valid_rec = validate_record(parsed)
            if valid_rec is None:
                result.parser_errors += 1
                continue
            result.records.append(valid_rec)

        return result

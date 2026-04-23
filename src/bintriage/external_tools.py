from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def run_external_analysis(path: Path, external_tool: str) -> dict[str, object]:
    requested = _normalize_external_mode(external_tool)
    results: dict[str, object] = {}
    if "r2" in requested:
        payload = _run_r2(path)
        if payload:
            results["radare2"] = payload
    if "ghidra" in requested:
        payload = _run_ghidra(path)
        if payload:
            results["ghidra"] = payload
    return results


def _normalize_external_mode(external_tool: str) -> set[str]:
    if external_tool == "all":
        return {"r2", "ghidra"}
    if external_tool == "auto":
        return {"r2"}
    if external_tool in {"r2", "ghidra"}:
        return {external_tool}
    return set()


def _run_r2(path: Path) -> dict[str, object] | None:
    rabin2 = _resolve_rabin2()
    if rabin2 is None:
        return None
    result: dict[str, object] = {"backend": "rabin2", "path": rabin2}
    version = _safe_run([rabin2, "-v"])
    if version and version.stdout:
        result["version"] = version.stdout.splitlines()[0].strip()
    info = _safe_run([rabin2, "-Ij", str(path)])
    if info and info.stdout:
        parsed = _load_json_prefix(info.stdout)
        core = {}
        if isinstance(parsed, dict):
            if isinstance(parsed.get("core"), dict):
                core = parsed["core"]
            elif isinstance(parsed.get("info"), dict):
                core = parsed["info"]
        result["info"] = {
            "arch": core.get("arch"),
            "bits": core.get("bits"),
            "baddr": core.get("baddr"),
            "class": core.get("class"),
        }
    symbols = _safe_run([rabin2, "-qs", str(path)])
    if symbols and symbols.stdout:
        symbol_names = []
        for line in symbols.stdout.splitlines():
            parts = line.split()
            if parts:
                symbol_names.append(parts[-1])
        if symbol_names:
            result["symbols"] = sorted(set(symbol_names))[:100]
    return result if len(result) > 1 else None


def _run_ghidra(path: Path) -> dict[str, object] | None:
    analyze_headless = _resolve_analyze_headless()
    if analyze_headless is None:
        return None
    script_dir = Path(__file__).with_name("ghidra")
    script_name = "bintriage_export.java"
    with tempfile.TemporaryDirectory(prefix="bintriage-ghidra-") as tmpdir:
        cmd = [
            analyze_headless,
            tmpdir,
            "bintriage",
            "-import",
            str(path),
            "-scriptPath",
            str(script_dir),
            "-postScript",
            script_name,
            "-deleteProject",
        ]
        completed = _safe_run(cmd, timeout=90)
        if not completed or not completed.stdout:
            return None
        for line in completed.stdout.splitlines():
            marker = "BINTRIAGE_GHIDRA_JSON="
            if marker in line:
                raw = line.split(marker, 1)[1].strip()
                payload = _load_json_prefix(raw)
                if isinstance(payload, dict):
                    payload.setdefault("path", analyze_headless)
                    return payload
                return None
    return None


def _load_json_prefix(text: str) -> dict[str, object] | list[object] | None:
    decoder = json.JSONDecoder()
    text = text.lstrip()
    if not text:
        return None
    try:
        value, _ = decoder.raw_decode(text)
    except json.JSONDecodeError:
        return None
    return value


def _resolve_rabin2() -> str | None:
    override = os.environ.get("BINTRIAGE_RABIN2")
    if override and Path(override).exists():
        return override
    for name in ("rabin2", "rabin2.exe"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in _find_user_tool_candidates("rabin2.exe", ("radare2",)):
        return candidate
    return None


def _resolve_analyze_headless() -> str | None:
    override = os.environ.get("GHIDRA_HEADLESS")
    if override and Path(override).exists():
        return override
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if install_dir:
        for candidate in _ghidra_headless_candidates(Path(install_dir)):
            if candidate.exists():
                return str(candidate)
    for name in ("analyzeHeadless", "analyzeHeadless.bat", "analyzeHeadless.cmd"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in _find_user_tool_candidates("analyzeHeadless.bat", ("ghidra",)):
        return candidate
    return None


def _ghidra_headless_candidates(install_dir: Path) -> list[Path]:
    return [
        install_dir / "support" / "analyzeHeadless",
        install_dir / "support" / "analyzeHeadless.bat",
        install_dir / "support" / "analyzeHeadless.cmd",
        install_dir / "analyzeHeadless",
        install_dir / "analyzeHeadless.bat",
        install_dir / "analyzeHeadless.cmd",
    ]


def _find_user_tool_candidates(filename: str, prefixes: tuple[str, ...]) -> list[str]:
    tool_root = Path.home() / "Tools"
    if not tool_root.exists():
        return []
    matches: list[str] = []
    for prefix in prefixes:
        for entry in sorted((tool_root / prefix).glob("**/" + filename)):
            if entry.is_file():
                matches.append(str(entry))
    for entry in sorted(tool_root.glob("**/" + filename)):
        if entry.is_file():
            path_text = str(entry)
            if path_text not in matches:
                matches.append(path_text)
    return matches


def _safe_run(args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str] | None:
    try:
        if args and Path(args[0]).suffix.lower() in {".bat", ".cmd"}:
            args = ["cmd.exe", "/d", "/c", *args]
        return subprocess.run(
            args,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None

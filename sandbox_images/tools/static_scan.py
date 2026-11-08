#!/usr/bin/env python3
"""SAST and secret-scanning driver of the sandbox tools image (network none, read-only rootfs, uid 10001).

The runner writes the request to /work/in/static_scan.json::

    {"tools": ["bandit", "opengrep", "gitleaks"], "sast_paths": [...], "secret_paths": [...] | null,
     "added_lines": {"path": [[start, end], ...]} | null, "timeout_s": 300, "max_report_bytes": 5242880,
     "jobs": 2}

For every requested tool the driver writes, in this order, to /work/out:

* ``<tool>.stderr``: the tool's diagnostics,
* ``<tool>.json``: the trimmed report (written under a temporary name and renamed, only on success),
* ``<tool>.status``: ``{"state": "ok" | "skipped" | "failed", "exit_code", "error", "reason", "warnings", ...}``.

The status is written last: a scan that is killed, crashes or runs out of time leaves no status and the
runner reports the tool as failed, so a missing or truncated report is never mistaken for a clean scan.

Repository file names are untrusted: tools receive them after ``--`` and prefixed with ``./`` so that a
file called ``-x.py`` can never be parsed as an option. Reports are reduced to the fields the worker parses,
to results on added lines, and to a bounded number of results per rule and file (most severe first), so
that a pull request cannot push its real findings out of the report by generating thousands of others.
"""

from __future__ import annotations

import contextlib
import json
import os
import posixpath
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

WORK = Path("/work")
SRC = WORK / "src"
OUT = WORK / "out"
REQUEST = WORK / "in" / "static_scan.json"
RULES = Path("/opt/prreview/rules")
# Fixed gitleaks configuration: a repository's own .gitleaks.toml / .gitleaksignore are never consulted.
GITLEAKS_CONFIG = Path("/opt/prreview/gitleaks.toml")

PYTHON_SUFFIXES = (".py", ".pyi")
JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
SUCCESS_EXIT_CODES = {"bandit": (0, 1), "opengrep": (0, 1), "gitleaks": (0,)}
# Fast secret scanner first, slow rule engine last; time left over by a tool rolls over to the next ones.
TOOL_ORDER = ("gitleaks", "bandit", "opengrep")
BUDGET_WEIGHT = {"gitleaks": 1, "bandit": 1, "opengrep": 2}
GRACE_S = 5.0
MAX_PER_GROUP = 50
MAX_RESULTS = 1000
REPORT_SHARE = 0.8
MAX_WARNING_FILES = 5
# Bandit silently skips every path that merely CONTAINS ".git", ".tox", "CVS", "__pycache__", ... (even files
# listed explicitly, e.g. .github/scripts/x.py). This exclusion replaces those defaults and never matches.
BANDIT_NO_EXCLUDE = "/nonexistent-prreview-exclude"

SEVERITY_RANK = {"CRITICAL": 4, "ERROR": 3, "HIGH": 3, "WARNING": 2, "MEDIUM": 2, "INFO": 1, "LOW": 1}
CONFIDENCE_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
PLACEHOLDER = re.compile(
    r"example|changeme|change_me|placeholder|dummy|sample|fake|test|your[_-]|xxxx|\*\*\*|<[^>]+>|\$\{|\{\{|redacted|secret123|password123",
    re.IGNORECASE,
)

Ranges = dict[str, list[tuple[int, int]]]
Status = dict[str, Any]


# ----------------------------------------------------------------------------------------------- helpers
def clip(value: Any, limit: int) -> Any:
    return value[:limit] if isinstance(value, str) else value


def as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def repo_path(path: Any, root: str = "") -> str:
    """Repository-relative POSIX path for a path reported by a tool ("././a.py", "/work/src/a.py", ...)."""
    text = str(path or "")
    for prefix in (root, f"{SRC}/"):
        if prefix and text.startswith(prefix):
            text = text[len(prefix) :]
    return posixpath.normpath(text).lstrip("/") if text else ""


def parse_added(raw: Any) -> Ranges | None:
    if raw is None:
        return None
    added: Ranges = {}
    for path, ranges in dict(raw).items():
        added[repo_path(path)] = sorted((as_int(lo, 0), as_int(hi, 0)) for lo, hi in ranges)
    return added


def on_added_lines(path: str, start: int, end: int, added: Ranges | None) -> bool:
    """Files without line information are kept whole (fail closed)."""
    if added is None or path not in added:
        return True
    end = max(start, end)
    return any(lo <= end and start <= hi for lo, hi in added[path])


def is_placeholder(value: str) -> bool:
    return len(value) < 8 or len(set(value)) <= 3 or bool(PLACEHOLDER.search(value))


def cap_results(
    items: list[dict[str, Any]],
    *,
    group: Callable[[dict[str, Any]], Any],
    priority: Callable[[dict[str, Any]], Any],
    budget_bytes: int,
    max_per_group: int = MAX_PER_GROUP,
    max_total: int = MAX_RESULTS,
) -> tuple[list[dict[str, Any]], int]:
    """Keep the most important results: per (rule, file) group, then per tool, then by report size."""
    groups: dict[Any, list[dict[str, Any]]] = {}
    for item in items:
        groups.setdefault(group(item), []).append(item)
    selected: list[dict[str, Any]] = []
    for members in groups.values():
        members.sort(key=priority)
        selected.extend(members[:max_per_group])
    selected.sort(key=priority)
    kept: list[dict[str, Any]] = []
    used = 0
    for item in selected[:max_total]:
        size = len(json.dumps(item)) + 2
        if used + size > budget_bytes:
            break
        kept.append(item)
        used += size
    return kept, len(items) - len(kept)


def omitted_warning(omitted: int, relevant: int) -> list[str]:
    if not omitted:
        return []
    return [
        f"{omitted} of {relevant} results on changed lines omitted from the report "
        f"(at most {MAX_PER_GROUP} per rule and file and {MAX_RESULTS} per tool, most severe first)"
    ]


def files_warning(what: str, entries: Iterable[tuple[str, str]]) -> list[str]:
    entries = list(entries)
    if not entries:
        return []
    shown = "; ".join(f"{path or '?'} ({reason})" for path, reason in entries[:MAX_WARNING_FILES])
    more = f"; and {len(entries) - MAX_WARNING_FILES} more" if len(entries) > MAX_WARNING_FILES else ""
    return [clip(f"{len(entries)} file(s) {what}: {shown}{more}", 600)]


# ------------------------------------------------------------------------------------- report trimming
def trim_bandit(data: Any, added: Ranges | None, budget_bytes: int) -> tuple[dict[str, Any], list[str], dict[str, int]]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise TypeError("unexpected bandit report structure")
    relevant: list[dict[str, Any]] = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        path = repo_path(item.get("filename"))
        line = as_int(item.get("line_number"), 1)
        span = [x for x in item.get("line_range") or [] if isinstance(x, int)] or [line]
        start, end = min(span), max(span)
        if not on_added_lines(path, start, end, added):
            continue
        cwe = item.get("issue_cwe")
        relevant.append(
            {
                "filename": path,
                "test_id": clip(str(item.get("test_id", "B000")), 20),
                "test_name": clip(str(item.get("test_name", "bandit")), 100),
                "issue_severity": clip(str(item.get("issue_severity", "LOW")), 20),
                "issue_confidence": clip(str(item.get("issue_confidence", "LOW")), 20),
                "issue_cwe": {"id": cwe.get("id")} if isinstance(cwe, dict) and cwe.get("id") else {},
                "issue_text": clip(str(item.get("issue_text", "")), 500),
                "line_number": line,
                "line_range": [start, end],
                "code": clip(item.get("code"), 500),
                "more_info": clip(item.get("more_info"), 300),
            }
        )
    kept, omitted = cap_results(
        relevant,
        group=lambda r: (r["test_id"], r["filename"]),
        priority=lambda r: (
            -SEVERITY_RANK.get(r["issue_severity"].upper(), 0),
            -CONFIDENCE_RANK.get(r["issue_confidence"].upper(), 0),
            r["filename"],
            r["line_number"],
        ),
        budget_bytes=budget_bytes,
    )
    errors = [e for e in data.get("errors") or [] if isinstance(e, dict)]
    warnings = omitted_warning(omitted, len(relevant)) + files_warning(
        "could not be analysed", ((repo_path(e.get("filename")), clip(str(e.get("reason", "")), 120)) for e in errors)
    )
    counts = {"results": len(data["results"]), "on_added_lines": len(relevant), "kept": len(kept)}
    return {"results": kept}, warnings, counts


def trim_opengrep(
    data: Any, added: Ranges | None, budget_bytes: int
) -> tuple[dict[str, Any], list[str], dict[str, int]]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise TypeError("unexpected opengrep report structure")
    relevant: list[dict[str, Any]] = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        if meta.get("category") not in (None, "security"):
            continue  # same rule as the worker-side parser
        path = repo_path(item.get("path"))
        start = as_int((item.get("start") or {}).get("line"), 1)
        end = max(start, as_int((item.get("end") or {}).get("line"), start))
        if not on_added_lines(path, start, end, added):
            continue
        cwes = meta.get("cwe") or []
        references = meta.get("references") or []
        relevant.append(
            {
                "check_id": clip(str(item.get("check_id", "opengrep")), 300),
                "path": path,
                "start": {"line": start},
                "end": {"line": end},
                "extra": {
                    "message": clip(str(extra.get("message", "")), 1500),
                    "severity": clip(str(extra.get("severity", "INFO")), 20),
                    "metadata": {
                        "category": meta.get("category"),
                        "cwe": [clip(str(c), 200) for c in ([cwes] if isinstance(cwes, str) else cwes)[:5]],
                        "confidence": clip(str(meta.get("confidence", "MEDIUM")), 20),
                        "references": [
                            clip(str(r), 300) for r in ([references] if isinstance(references, str) else references)[:1]
                        ],
                    },
                    "lines": clip(extra.get("lines"), 500),
                    "fix": clip(extra.get("fix"), 500),
                },
            }
        )
    kept, omitted = cap_results(
        relevant,
        group=lambda r: (r["check_id"], r["path"]),
        priority=lambda r: (
            -SEVERITY_RANK.get(r["extra"]["severity"].upper(), 0),
            -CONFIDENCE_RANK.get(r["extra"]["metadata"]["confidence"].upper(), 0),
            r["path"],
            r["start"]["line"],
        ),
        budget_bytes=budget_bytes,
    )
    problems: list[tuple[str, str]] = []
    for error in data.get("errors") or []:
        if not isinstance(error, dict):
            continue
        kind = error.get("type")
        kind = kind[0] if isinstance(kind, list) and kind else kind
        problems.append((repo_path(error.get("path")) if error.get("path") else "", clip(str(kind or "error"), 60)))
    warnings = omitted_warning(omitted, len(relevant)) + files_warning("not fully analysed", problems)
    counts = {"results": len(data["results"]), "on_added_lines": len(relevant), "kept": len(kept)}
    return {"results": kept}, warnings, counts


def redact_gitleaks(
    items: Any, root: str, added: Ranges | None, budget_bytes: int
) -> tuple[list[dict[str, Any]], list[str], dict[str, int]]:
    """Secrets are redacted here, inside the sandbox: their values never leave it."""
    if not isinstance(items, list):
        raise TypeError("unexpected gitleaks report structure")
    relevant: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        secret = str(item.get("Secret", ""))
        placeholder = is_placeholder(secret)
        match = str(item.get("Match", ""))
        if secret:
            match = match.replace(secret, "[REDACTED]")
        path = repo_path(item.get("File"), root)
        start = as_int(item.get("StartLine"), 1)
        end = max(start, as_int(item.get("EndLine"), start))
        if not on_added_lines(path, start, end, added):
            continue
        relevant.append(
            {
                "RuleID": clip(str(item.get("RuleID", "generic")), 100),
                "Description": clip(str(item.get("Description", "")), 300),
                "File": path,
                "StartLine": start,
                "EndLine": end,
                "Entropy": item.get("Entropy") if isinstance(item.get("Entropy"), (int, float)) else 0.0,
                "Match": match[:300],
                "Secret": f"[REDACTED len={len(secret)}]",
                "Placeholder": placeholder,
                "Verified": not placeholder,
            }
        )
    kept, omitted = cap_results(
        relevant,
        group=lambda r: (r["RuleID"], r["File"]),
        priority=lambda r: (r["Placeholder"], -float(r["Entropy"]), r["File"], r["StartLine"]),
        budget_bytes=budget_bytes,
    )
    counts = {"results": len(items), "on_added_lines": len(relevant), "kept": len(kept)}
    return kept, omitted_warning(omitted, len(relevant)), counts


# ------------------------------------------------------------------------------------------- execution
def select_files(paths: Iterable[str], root: Path = SRC) -> tuple[list[str], list[str]]:
    """Regular files inside the snapshot (no links, no escapes); returns (selected, missing)."""
    base = root.resolve()
    selected: list[str] = []
    missing: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        rel = posixpath.normpath(str(raw))
        if rel in seen:
            continue
        seen.add(rel)
        full = root / rel
        try:
            ok = (
                not rel.startswith(("/", "../"))
                and rel not in (".", "..")
                and not full.is_symlink()
                and full.is_file()
                and full.resolve().is_relative_to(base)
            )
        except OSError:
            ok = False
        (selected if ok else missing).append(rel)
    return selected, missing


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def run_tool(
    cmd: list[str], *, cwd: Path, timeout_s: float, stdout: Path | None, stderr: Path
) -> tuple[int | None, str]:
    """Run one tool in its own process group; returns (exit code, problem)."""
    with contextlib.ExitStack() as stack:
        err = stack.enter_context(stderr.open("wb"))
        out = stack.enter_context(stdout.open("wb")) if stdout else subprocess.DEVNULL
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed tool binaries, file names after "--"
                cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True
            )
        except OSError as exc:
            return None, f"could not be started ({exc.strerror or exc.__class__.__name__})"
        try:
            return proc.wait(timeout=max(1.0, timeout_s)), ""
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            return None, f"timed out after {timeout_s:.0f}s"


def evaluate(
    tool: str,
    code: int | None,
    problem: str,
    content: bytes | None,
    trim: Callable[[Any], tuple[Any, list[str], dict[str, int]]],
) -> tuple[Status, bytes | None]:
    """Status of one tool run and the trimmed report to publish (only when the scan completed)."""
    if problem:
        return {"state": "failed", "exit_code": code, "error": problem}, None
    if code is None or code not in SUCCESS_EXIT_CODES[tool]:
        detail = f"killed by signal {-code}" if code is not None and code < 0 else f"exited with status {code}"
        return {"state": "failed", "exit_code": code, "error": detail}, None
    if content is None:
        return {"state": "failed", "exit_code": code, "error": "produced no report"}, None
    if not content.strip():
        # e.g. opengrep exits 0 with no output when a worker is killed for exceeding the memory limit
        return {
            "state": "failed",
            "exit_code": code,
            "error": "produced an empty report (killed? out of memory?)",
        }, None
    try:
        report, warnings, counts = trim(json.loads(content))
    except (TypeError, ValueError):
        return {"state": "failed", "exit_code": code, "error": "produced an unreadable report"}, None
    return {"state": "ok", "exit_code": code, "warnings": warnings, "counts": counts}, json.dumps(report).encode()


def finish(
    tool: str, code: int | None, problem: str, raw: Path, trim: Callable[[Any], tuple[Any, list[str], dict[str, int]]]
) -> Status:
    try:
        content: bytes | None = raw.read_bytes()
    except FileNotFoundError:
        content = None
    status, report = evaluate(tool, code, problem, content, trim)
    if report is not None:
        write_atomic(OUT / f"{tool}.json", report)
    return status


def scan_bandit(files: list[str], added: Ranges | None, budget_s: float, report_bytes: int, scratch: Path) -> Status:
    if not files:
        return {"state": "skipped", "reason": "no Python files to scan"}
    raw = scratch / "bandit.raw.json"
    cmd = ["bandit", "-f", "json", "-q", "-x", BANDIT_NO_EXCLUDE, "-o", str(raw), "--", *(f"./{p}" for p in files)]
    code, problem = run_tool(cmd, cwd=SRC, timeout_s=budget_s, stdout=None, stderr=OUT / "bandit.stderr")
    return finish("bandit", code, problem, raw, lambda data: trim_bandit(data, added, report_bytes))


def scan_opengrep(
    python: list[str],
    scripts: list[str],
    added: Ranges | None,
    budget_s: float,
    report_bytes: int,
    scratch: Path,
    jobs: int = 1,
) -> Status:
    if not python and not scripts:
        return {"state": "skipped", "reason": "no Python or JavaScript/TypeScript files to scan"}
    configs = ["--config", str(RULES / "custom")]
    if python:
        configs += ["--config", str(RULES / "opengrep" / "python")]
    if scripts:
        configs += [
            "--config",
            str(RULES / "opengrep" / "javascript"),
            "--config",
            str(RULES / "opengrep" / "typescript"),
        ]
    raw = scratch / "opengrep.raw.json"
    cmd = [
        "opengrep",
        "scan",
        "--json",
        "--quiet",
        "--disable-version-check",
        "--timeout",
        "20",
        # One worker per CPU of the container quota: the default (one per host CPU) exceeds the memory limit.
        "--jobs",
        str(max(1, jobs)),
        *configs,
        "--",
        *(f"./{p}" for p in [*python, *scripts]),
    ]
    code, problem = run_tool(cmd, cwd=SRC, timeout_s=budget_s, stdout=raw, stderr=OUT / "opengrep.stderr")
    return finish("opengrep", code, problem, raw, lambda data: trim_opengrep(data, added, report_bytes))


def scan_gitleaks(files: list[str], added: Ranges | None, budget_s: float, report_bytes: int, scratch: Path) -> Status:
    if not files:
        return {"state": "skipped", "reason": "no files to scan"}
    # Only the requested files are scanned. They live under <root>/r/ so that nothing from the repository can
    # sit at the scan root, where gitleaks would load a .gitleaks.toml or .gitleaksignore.
    root = scratch / "gitleaks"
    tree = root / "r"
    for rel in files:
        target = tree / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(SRC / rel, target)
        except OSError:
            shutil.copyfile(SRC / rel, target)
    raw = scratch / "gitleaks.raw.json"
    cmd = [
        "gitleaks",
        "dir",
        str(root),
        "--config",
        str(GITLEAKS_CONFIG),
        "--gitleaks-ignore-path",
        str(root),
        "--report-format",
        "json",
        "--report-path",
        str(raw),
        "--no-banner",
        "--exit-code",
        "0",
        "--log-level",
        "warn",
    ]
    code, problem = run_tool(cmd, cwd=root, timeout_s=budget_s, stdout=None, stderr=OUT / "gitleaks.stderr")
    return finish("gitleaks", code, problem, raw, lambda items: redact_gitleaks(items, f"{tree}/", added, report_bytes))


def tool_budget(deadline: float, tool: str, remaining_tools: list[str]) -> float:
    left = deadline - time.monotonic()
    total = sum(BUDGET_WEIGHT[t] for t in remaining_tools)
    return max(1.0, left * BUDGET_WEIGHT[tool] / total)


def main() -> int:
    try:
        request = json.loads(REQUEST.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"invalid scan request: {exc.__class__.__name__}", file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    tools = [t for t in TOOL_ORDER if t in (request.get("tools") or [])]
    added = parse_added(request.get("added_lines"))
    report_bytes = int(as_int(request.get("max_report_bytes"), 5 << 20) * REPORT_SHARE)
    deadline = time.monotonic() + max(5.0, as_int(request.get("timeout_s"), 300) - GRACE_S)
    sast, missing_sast = select_files(request.get("sast_paths") or [])
    secret_request = request.get("secret_paths")
    secrets, missing_secrets = select_files(
        request.get("sast_paths") or [] if secret_request is None else secret_request
    )
    python = [p for p in sast if p.endswith(PYTHON_SUFFIXES)]
    scripts = [p for p in sast if p.endswith(JS_SUFFIXES)]
    missing = {
        "bandit": [p for p in missing_sast if p.endswith(PYTHON_SUFFIXES)],
        "opengrep": [p for p in missing_sast if p.endswith(PYTHON_SUFFIXES + JS_SUFFIXES)],
        "gitleaks": missing_secrets,
    }
    scratch = Path(tempfile.mkdtemp(prefix=".prreview-scan-", dir=WORK))
    try:
        for index, tool in enumerate(tools):
            started = time.monotonic()
            budget_s = tool_budget(deadline, tool, tools[index:])
            try:
                if tool == "bandit":
                    status = scan_bandit(python, added, budget_s, report_bytes, scratch)
                elif tool == "opengrep":
                    jobs = as_int(request.get("jobs"), 1)
                    status = scan_opengrep(python, scripts, added, budget_s, report_bytes, scratch, jobs)
                else:
                    status = scan_gitleaks(secrets, added, budget_s, report_bytes, scratch)
            except Exception as exc:  # report the failure instead of leaving the tool without a status
                status = {
                    "state": "failed",
                    "exit_code": None,
                    "error": f"scanner driver error ({exc.__class__.__name__})",
                }
            status["warnings"] = [
                *status.get("warnings", []),
                *files_warning("not scanned (missing or not a regular file)", ((p, "skipped") for p in missing[tool])),
            ]
            status["duration_s"] = round(time.monotonic() - started, 2)
            write_atomic(OUT / f"{tool}.status", json.dumps(status).encode())
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Software composition analysis on the dependency DIFF of a pull request (CRA Annex I).

Only dependencies added or upgraded by the PR are queried against OSV.dev. Parsing is
pure data handling, so it runs in the worker; nothing from the repository is executed.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import PurePosixPath

import httpx
import yaml

from prreview.diff.lines import split_lines
from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import Evidence, EvidenceKind, Finding, FindingSource, Location, Severity
from prreview.domain.owasp import normalize_cwe, owasp_for_cwes

OSV_API = "https://api.osv.dev/v1"
MAX_PACKAGES = 1000  # OSV querybatch accepts up to 1000 queries per request
BATCH_SIZE = 250
MAX_VULN_DETAILS = 25

DEPENDENCY_FILES = re.compile(
    r"(^|/)(requirements[^/]*\.txt|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|"
    r"poetry\.lock|uv\.lock|Pipfile\.lock|package\.json)$"
)

_SEVERITY = {
    "CRITICAL": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


@dataclass(frozen=True)
class Dependency:
    ecosystem: str  # "PyPI" | "npm"
    name: str
    version: str


def is_dependency_file(path: str) -> bool:
    return bool(DEPENDENCY_FILES.search(path))


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_dependencies(path: str, content: str) -> set[Dependency]:
    name = PurePosixPath(path).name
    try:
        if name.startswith("requirements") and name.endswith(".txt"):
            return _requirements(content)
        if name in {"package-lock.json", "npm-shrinkwrap.json"}:
            return _package_lock(content)
        if name == "yarn.lock":
            return _yarn_lock(content)
        if name == "pnpm-lock.yaml":
            return _pnpm_lock(content)
        if name in {"poetry.lock", "uv.lock"}:
            data = tomllib.loads(content)
            return {
                Dependency("PyPI", _norm_py(p["name"]), str(p["version"]))
                for p in data.get("package", [])
                if "version" in p
            }
        if name == "Pipfile.lock":
            data = json.loads(content)
            return {
                Dependency("PyPI", _norm_py(n), str(v.get("version", "")).lstrip("="))
                for section in ("default", "develop")
                for n, v in data.get(section, {}).items()
                if str(v.get("version", "")).startswith("==")
            }
        if name == "package.json":
            data = json.loads(content)
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            return {
                Dependency("npm", n, v) for n, v in deps.items() if re.fullmatch(r"\d+\.\d+\.\d+([-+][\w.]+)?", str(v))
            }
    except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError, tomllib.TOMLDecodeError):
        # Untrusted documents with an unexpected structure (e.g. a JSON list) are treated as unparseable.
        return set()
    return set()


def _requirements(content: str) -> set[Dependency]:
    out: set[Dependency] = set()
    for raw in split_lines(content):
        line = raw.split("#", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
        if match:
            out.add(Dependency("PyPI", _norm_py(match.group(1)), match.group(3)))
    return out


def _npm_dependency(installed_as: str, meta: dict) -> Dependency:
    """The package OSV knows: an alias ("x": "npm:lodash@4.17.20") is installed under its alias name."""
    version = str(meta["version"])
    name = str(meta.get("name") or installed_as)
    if version.startswith("npm:"):
        name, _, version = version[len("npm:") :].rpartition("@")
    return Dependency("npm", name, version)


def _package_lock(content: str) -> set[Dependency]:
    data = json.loads(content)
    out: set[Dependency] = set()
    for key, meta in (data.get("packages") or {}).items():
        if not key or "version" not in meta:
            continue
        out.add(_npm_dependency(key.split("node_modules/")[-1], meta))
    if not out:

        def walk(deps: dict) -> None:
            for pkg, meta in deps.items():
                if "version" in meta:
                    out.add(_npm_dependency(pkg, meta))
                walk(meta.get("dependencies", {}))

        walk(data.get("dependencies", {}))
    return out


# name@range, name@npm:range or, for an alias, alias@npm:real-name@range (OSV only knows the real name).
_YARN_SELECTOR = re.compile(r"^@?[^@]+@npm:(?P<target>@?[^@]+)@|^(?P<name>@?[^@]+)(?:@|$)")


def _yarn_package(selector: str) -> str:
    match = _YARN_SELECTOR.match(selector)
    return (match.group("target") or match.group("name")) if match else selector


def _yarn_lock(content: str) -> set[Dependency]:
    out: set[Dependency] = set()
    current: list[str] = []
    for line in split_lines(content):
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            specs = [s.strip().strip('"') for s in line.rstrip(":").split(",")]
            current = [_yarn_package(s) for s in specs if s]
        match = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if match and current:
            for pkg in set(current):
                out.add(Dependency("npm", pkg, match.group(1)))
            current = []
    return out


def _pnpm_lock(content: str) -> set[Dependency]:
    data = yaml.safe_load(content) or {}
    out: set[Dependency] = set()
    for key in data.get("packages") or {}:
        spec = str(key).lstrip("/").split("(")[0]
        match = re.match(r"^(@?[^@]+)@(.+)$", spec) or re.match(r"^(@?[^/]+(?:/[^/]+)?)/(\d[^/]*)$", spec)
        if match:
            out.add(Dependency("npm", match.group(1), match.group(2)))
    return out


def dependency_count(changes: dict[str, set[Dependency]]) -> int:
    return sum(len(deps) for deps in changes.values())


def dependency_changes(path: str, base: str | None, head: str | None) -> set[Dependency]:
    if head is None:
        return set()
    return parse_dependencies(path, head) - (parse_dependencies(path, base) if base else set())


class OSVClient:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None, timeout_s: float = 20.0) -> None:
        self.transport = transport
        self.timeout = timeout_s

    async def scan(self, changes: dict[str, set[Dependency]], contents: dict[str, str]) -> list[Finding]:
        packages = [
            (path, dep) for path, deps in changes.items() for dep in sorted(deps, key=lambda d: (d.name, d.version))
        ][:MAX_PACKAGES]
        if not packages:
            return []
        async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
            results: list[dict] = []
            for start in range(0, len(packages), BATCH_SIZE):
                resp = await client.post(
                    f"{OSV_API}/querybatch",
                    json={
                        "queries": [
                            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                            for _, d in packages[start : start + BATCH_SIZE]
                        ]
                    },
                )
                resp.raise_for_status()
                results.extend(resp.json().get("results", []))
            findings: list[Finding] = []
            details: dict[str, dict] = {}
            for (path, dep), result in zip(packages, results, strict=False):
                for vuln in result.get("vulns", []) or []:
                    vid = vuln["id"]
                    if vid not in details and len(details) < MAX_VULN_DETAILS:
                        detail = await client.get(f"{OSV_API}/vulns/{vid}")
                        details[vid] = detail.json() if detail.status_code == 200 else {"id": vid}
                    findings.append(_finding(path, dep, details.get(vid, {"id": vid}), contents.get(path, "")))
        return findings


def _finding(path: str, dep: Dependency, vuln: dict, content: str) -> Finding:
    vid = vuln.get("id", "OSV")
    db = vuln.get("database_specific") or {}
    severity = _SEVERITY.get(str(db.get("severity", "MODERATE")).upper(), Severity.MEDIUM)
    cwes = [c for c in (normalize_cwe(x) for x in db.get("cwe_ids", [])) if c] or ["CWE-1395"]
    aliases = ", ".join(vuln.get("aliases", [])[:3])
    line = next((i for i, text in enumerate(split_lines(content), start=1) if dep.name in text), 1)
    finding = Finding(
        id=f"sca:osv:{short_id(path, dep.name, dep.version, vid)}",
        source=FindingSource.SCA,
        tool="osv",
        rule_id=vid,
        title=f"{dep.name}@{dep.version} has a known vulnerability ({vid})",
        description=f"{vuln.get('summary') or vuln.get('details', '')[:400]} {f'Aliases: {aliases}.' if aliases else ''}".strip(),
        severity=severity,
        confidence=0.95,
        cwe=cwes,
        owasp=sorted({*owasp_for_cwes(cwes), "A03:2025"}),
        location=Location(path=path, start_line=line),
        snippet=f"{dep.name}=={dep.version}" if dep.ecosystem == "PyPI" else f"{dep.name}@{dep.version}",
        remediation=f"Upgrade {dep.name} to a fixed version (see https://osv.dev/vulnerability/{vid}).",
        evidence=[
            Evidence(
                kind=EvidenceKind.KNOWN_VULNERABLE_DEPENDENCY,
                detail=f"OSV advisory {vid}",
                ref=f"https://osv.dev/vulnerability/{vid}",
            )
        ],
    )
    finding.fingerprint = compute_fingerprint(finding)
    return finding

"""Cheap, deterministic heuristics that point the security agent at risky changed lines.

They are *hints* for prioritisation, never findings on their own.
"""

from __future__ import annotations

import re

from prreview.domain.models import Hotspot, HotspotCategory, Language

_RULES: dict[str, list[tuple[HotspotCategory, re.Pattern[str]]]] = {
    "python": [
        (HotspotCategory.SQL, re.compile(r"\.(execute|executemany|raw|extra)\s*\(.*(%|\+|\.format\(|f[\"'])", re.I)),
        (HotspotCategory.SQL, re.compile(r"f[\"'](\s*)(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.I)),
        (
            HotspotCategory.COMMAND_EXEC,
            re.compile(r"\b(os\.system|os\.popen|subprocess\.\w+|commands\.getoutput)\s*\("),
        ),
        (HotspotCategory.CODE_EVAL, re.compile(r"(?<![\w.])(eval|exec|compile)\s*\(|__import__\s*\(")),
        (
            HotspotCategory.DESERIALIZATION,
            re.compile(
                r"\b(pickle|cPickle|dill|shelve|marshal)\.(loads?|Unpickler)|yaml\.(load|unsafe_load)\s*\(|jsonpickle\.decode"
            ),
        ),
        (
            HotspotCategory.FILESYSTEM,
            re.compile(
                r"\b(open|send_file|send_from_directory|os\.path\.join|Path)\s*\(.*(request|param|arg|input|user|filename)",
                re.I,
            ),
        ),
        (HotspotCategory.FILESYSTEM, re.compile(r"\b(tarfile|zipfile)\.\w+.*extract(all)?\s*\(")),
        (
            HotspotCategory.SSRF,
            re.compile(r"\b(requests|httpx|urllib\.request|aiohttp)\.\w*\s*\(.*(url|uri|host|endpoint|target)", re.I),
        ),
        (
            HotspotCategory.CRYPTO,
            re.compile(
                r"\b(md5|sha1)\s*\(|hashlib\.(md5|sha1)\b|\brandom\.(random|randint|choice|getrandbits)\s*\(|DES|ECB|verify\s*=\s*False"
            ),
        ),
        (
            HotspotCategory.AUTHZ,
            re.compile(
                r"\b(is_admin|is_staff|is_superuser|has_perm|permission|role|login_required|authorize|owner_id|user_id)\b",
                re.I,
            ),
        ),
        (
            HotspotCategory.TEMPLATE_XSS,
            re.compile(r"render_template_string|Markup\s*\(|\|\s*safe\b|mark_safe\s*\(|autoescape\s*=\s*False"),
        ),
        (
            HotspotCategory.LLM_PROMPT,
            re.compile(
                r"\b(openai|anthropic|ChatCompletion|chat\.completions|messages\s*=|PromptTemplate|system_prompt|langchain|llm\.(invoke|predict))",
                re.I,
            ),
        ),
        (
            HotspotCategory.REGEX,
            re.compile(r"re\.(compile|match|search|fullmatch)\s*\(.*(\(\.\*\)\+|\(\.\+\)\+|\(\\w\+\)\+)"),
        ),
        (
            HotspotCategory.CONCURRENCY,
            re.compile(
                r"\b(threading|asyncio\.(gather|create_task)|multiprocessing|Lock\(\)|select_for_update|os\.path\.exists)\b"
            ),
        ),
    ],
    "node": [
        (HotspotCategory.SQL, re.compile(r"\.(query|raw|execute)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", re.I)),
        (HotspotCategory.COMMAND_EXEC, re.compile(r"\b(child_process|exec|execSync|spawn|spawnSync|execFile)\s*\(")),
        (
            HotspotCategory.CODE_EVAL,
            re.compile(r"(?<![\w.])(eval|Function)\s*\(|new\s+Function\s*\(|vm\.(runIn\w+|Script)"),
        ),
        (HotspotCategory.DESERIALIZATION, re.compile(r"\b(serialize|unserialize|node-serialize|yaml\.load)\s*\(")),
        (
            HotspotCategory.FILESYSTEM,
            re.compile(
                r"\b(fs\.\w+|path\.(join|resolve)|sendFile|createReadStream)\s*\(.*(req\.|params|query|body|filename)",
                re.I,
            ),
        ),
        (
            HotspotCategory.SSRF,
            re.compile(
                r"\b(fetch|axios(\.\w+)?|got|request|http\.get|https\.get)\s*\(.*(url|uri|host|req\.|query|params)",
                re.I,
            ),
        ),
        (
            HotspotCategory.CRYPTO,
            re.compile(
                r"createHash\(\s*[\"'](md5|sha1)|Math\.random\s*\(|createCipher\s*\(|rejectUnauthorized\s*:\s*false"
            ),
        ),
        (
            HotspotCategory.AUTHZ,
            re.compile(r"\b(isAdmin|role|permission|authorize|req\.user|ownerId|userId|jwt\.(verify|decode))\b"),
        ),
        (
            HotspotCategory.TEMPLATE_XSS,
            re.compile(
                r"innerHTML\s*=|outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|res\.send\s*\(.*req\."
            ),
        ),
        (
            HotspotCategory.LLM_PROMPT,
            re.compile(
                r"\b(openai|anthropic|chat\.completions|messages\s*:|systemPrompt|langchain|generateText|streamText)\b",
                re.I,
            ),
        ),
        (HotspotCategory.REGEX, re.compile(r"new\s+RegExp\s*\(|/\(\.\*\)\+|/\(\.\+\)\+")),
        (HotspotCategory.CONCURRENCY, re.compile(r"\b(Promise\.all|setTimeout|Atomics|worker_threads|fs\.exists)\b")),
        (HotspotCategory.AUTHZ, re.compile(r"__proto__|constructor\.prototype|Object\.assign\s*\(\s*\{\}\s*,\s*req\.")),
    ],
}


def find_hotspots(
    path: str, language: Language, added_text: dict[int, str], symbol_for_line: dict[int, str]
) -> list[Hotspot]:
    rules = _RULES["python" if language is Language.PYTHON else "node"]
    found: list[Hotspot] = []
    seen: set[tuple[int, HotspotCategory]] = set()
    for line, code in sorted(added_text.items()):
        stripped = code.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        for category, pattern in rules:
            if (line, category) in seen or not pattern.search(code):
                continue
            seen.add((line, category))
            found.append(
                Hotspot(
                    path=path,
                    line=line,
                    category=category,
                    snippet=stripped[:240],
                    symbol=symbol_for_line.get(line),
                )
            )
    return found

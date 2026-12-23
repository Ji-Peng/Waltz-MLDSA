#!/usr/bin/env bash
# Scan repository files (and optional results/PDF metadata) for identifying
# traces, private paths, scheduler/cluster names, AI agent/model references,
# or internal project shorthand.
#
# Usage: repro/anon_check.sh [--patterns FILE] [--results-dir DIR]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PATTERN_FILE=""
RESULTS_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --patterns) PATTERN_FILE="$2"; shift 2 ;;
        --results-dir) RESULTS_DIR="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--patterns FILE] [--results-dir DIR]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

exec python3 - "${REPO_ROOT}" "${PATTERN_FILE}" "${RESULTS_DIR}" <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
pattern_file = sys.argv[2]
results_dir = sys.argv[3]

# Whole-file forbidden patterns (code, comments, and docs)
GENERIC_CASE_RE = re.compile(
    r"(/(?:home|Users|scratch)/|~/|\+08:00|\bSGT\b|Asia/|\b(?:TODO|FIXME)\b|agent/|paper/|\bAGENTS\b)"
)
SCHEDULER_RE = re.compile(
    r"\b(?:slurm|sbatch|srun|SLURM_[A-Za-z0-9_]*|xlogin|xcn[a-z][a-z0-9-]*)\b",
    re.IGNORECASE,
)

# Comment and documentation patterns (avoid false positives on code identifiers)
AI_MODEL_CI_RE = re.compile(
    r"\b(?:claude|gemini|gpt|codex|agy|mythos|opus|sonnet|haiku|carbon|hydrogen)\b",
    re.IGNORECASE,
)
# Match title-case "Neon" or effort-suffixed "neon-high" etc., avoiding Arm NEON / lscpu "neon".
AI_NEON_RE = re.compile(r"(?:\bNeon\b|\bneon-(?:low|medium|high|xhigh)\b)")

PLAN_SHORTHAND_CI_RE = re.compile(
    r"\b(?:milestone|spec[_ -]?v[0-9]+|feasibility|pass[ _-]+mark)\b",
    re.IGNORECASE,
)
# Standalone milestone IDs M1-M9 in comments/docs (skip math assignments like "M1 =").
MILESTONE_ID_RE = re.compile(r"(?<![A-Za-z0-9_])M[1-9](?![A-Za-z0-9_])(?!\s*=)")

URL_RE = re.compile(r"""https?://[^\s\)>"']+""")
ALLOWED_URL_SUBSTRS = (
    "github.com/pq-code-package/mldsa-native",
    "github.com/emp-toolkit",
    "github.com/openssl/openssl",
    "schemas.android.com/apk/res/android",
    "eprint.iacr.org",
    "csrc.nist.gov",
    "www.apache.org/licenses",
)

C_LIKE_EXTS = {".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".java", ".S", ".s"}
HASH_COMMENT_EXTS = {".sh", ".cmake"}
PY_EXTS = {".py"}


def collect_repo_files() -> list[str]:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            out = subprocess.check_output(
                ["git", "-C", str(repo_root), "ls-files"], text=True
            )
            return [line for line in out.splitlines() if line]
    except FileNotFoundError:
        pass

    files: list[str] = []
    for root, dirs, filenames in os.walk(repo_root):
        rel_root = Path(root).relative_to(repo_root)
        dirs[:] = [
            d
            for d in dirs
            if not (
                rel_root == Path(".")
                and (d == ".git" or d == "results" or d == "build" or d.startswith("build-"))
            )
            and d != "__pycache__"
        ]
        for fn in filenames:
            rel = (rel_root / fn).as_posix()
            if rel.startswith("./"):
                rel = rel[2:]
            files.append(rel)
    files.sort()
    return files


def extract_c_comments(text: str) -> list[tuple[int, str]]:
    """Extract // and /* ... */ comment text with 1-based line numbers."""
    out: list[tuple[int, str]] = []
    n = len(text)
    i = 0
    line = 1
    in_str = None
    while i < n:
        ch = text[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    line += 1
                i += 2
                continue
            if ch == in_str:
                in_str = None
            elif ch == "\n":
                line += 1
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i + 2)
            if j == -1:
                j = n
            out.append((line, text[i + 2 : j]))
            i = j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j == -1:
                j = n
            chunk = text[i + 2 : j]
            for offset, seg in enumerate(chunk.splitlines()):
                out.append((line + offset, seg))
            line += chunk.count("\n")
            i = j + 2 if j < n else n
            continue
        if ch == "\n":
            line += 1
        i += 1
    return out


def extract_hash_comments(text: str) -> list[tuple[int, str]]:
    """Extract # comments outside single/double quotes with 1-based line numbers."""
    out: list[tuple[int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        in_str = None
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            if in_str is not None:
                if ch == "\\" and in_str == '"' and i + 1 < n:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                i += 1
                continue
            if ch == "#":
                out.append((lineno, raw[i + 1 :]))
                break
            i += 1
    return out


def extract_py_comments_and_docstrings(text: str) -> list[tuple[int, str]]:
    """Extract Python # comments and triple-quoted strings (docstrings)."""
    import io
    import tokenize

    out: list[tuple[int, str]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                out.append((tok.start[0], tok.string[1:]))
            elif tok.type == tokenize.STRING:
                s = tok.string
                # Triple-quoted strings are typically docstrings / prose blocks
                if '"""' in s[:5] or "'''" in s[:5]:
                    start_line = tok.start[0]
                    for offset, seg in enumerate(s.splitlines()):
                        out.append((start_line + offset, seg))
    except tokenize.TokenError:
        return extract_hash_comments(text)
    return out


def comment_doc_lines(rel_path: str, text: str) -> list[tuple[int, str]]:
    p = Path(rel_path)
    ext = p.suffix
    if ext in C_LIKE_EXTS:
        return extract_c_comments(text)
    if ext in PY_EXTS:
        return extract_py_comments_and_docstrings(text)
    if ext in HASH_COMMENT_EXTS or p.name == "CMakeLists.txt":
        return extract_hash_comments(text)
    # Documentation, text, YAML, TeX, Dockerfile, etc.: scan every line.
    return list(enumerate(text.splitlines(), 1))


def scan_text(label: str, text: str, *, rel_path: str | None = None, is_doc: bool = False) -> int:
    hits = 0
    lines = text.splitlines()

    def report(kind: str, matches: list[tuple[int, str]]) -> None:
        nonlocal hits
        if not matches:
            return
        print(f"[anon_check] {kind} match in {label}:")
        for ln, content in matches[:5]:
            print(f"{ln}:{content}")
        hits += 1

    # 1. Whole-file checks
    generic_hits = []
    sched_hits = []
    for ln, line in enumerate(lines, 1):
        if GENERIC_CASE_RE.search(line):
            generic_hits.append((ln, line))
        if SCHEDULER_RE.search(line):
            sched_hits.append((ln, line))
    report("Generic", generic_hits)
    report("Scheduler/cluster", sched_hits)

    # 2. Comment & doc checks
    cd_lines = list(enumerate(lines, 1)) if is_doc or rel_path is None else comment_doc_lines(rel_path, text)
    ai_hits = []
    plan_hits = []
    for ln, seg in cd_lines:
        if AI_MODEL_CI_RE.search(seg) or AI_NEON_RE.search(seg):
            ai_hits.append((ln, lines[ln - 1] if 1 <= ln <= len(lines) else seg))
        if PLAN_SHORTHAND_CI_RE.search(seg) or MILESTONE_ID_RE.search(seg):
            plan_hits.append((ln, lines[ln - 1] if 1 <= ln <= len(lines) else seg))
    report("AI agent/model", ai_hits)
    report("Internal shorthand", plan_hits)

    # 3. Unlisted URLs (only on repository files, not result logs)
    if rel_path is not None:
        for ln, line in enumerate(lines, 1):
            for m in URL_RE.finditer(line):
                url = m.group(0)
                if not any(sub in url for sub in ALLOWED_URL_SUBSTRS):
                    print(f"[anon_check] Unlisted URL in {label}: {ln}:{url}")
                    hits += 1

    return hits


total_hits = 0
repo_files = collect_repo_files()

extra_patterns: list[str] = []
if pattern_file and os.path.isfile(pattern_file):
    with open(pattern_file, encoding="utf-8", errors="replace") as fp:
        extra_patterns = [ln.rstrip("\r\n") for ln in fp if ln.strip()]

for rel in repo_files:
    if rel.startswith("third_party/") or rel == "repro/anon_check.sh":
        continue
    full = repo_root / rel
    if not full.is_file():
        continue
    try:
        raw_bytes = full.read_bytes()
    except OSError:
        continue
    if b"\x00" in raw_bytes[:8192]:
        continue
    text = raw_bytes.decode("utf-8", errors="replace")
    total_hits += scan_text(rel, text, rel_path=rel)

    if extra_patterns:
        pf_hits = []
        for ln, line in enumerate(text.splitlines(), 1):
            if any(pat in line for pat in extra_patterns):
                pf_hits.append((ln, line))
        if pf_hits:
            print(f"[anon_check] Pattern-file match in {rel}:")
            for ln, line in pf_hits[:5]:
                print(f"{ln}:{line}")
            total_hits += 1

if results_dir and os.path.isdir(results_dir):
    res_root = Path(results_dir)
    for root, _, filenames in os.walk(res_root):
        for fn in sorted(filenames):
            if not fn.endswith((".txt", ".csv", ".tex", ".md", ".dat")):
                continue
            rf = Path(root) / fn
            try:
                text = rf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            total_hits += scan_text(str(rf), text, is_doc=True)
    pdf_path = res_root / "paper-results.pdf"
    if pdf_path.is_file():
        try:
            meta = subprocess.check_output(
                ["pdfinfo", str(pdf_path)], text=True, stderr=subprocess.DEVNULL
            )
            total_hits += scan_text(f"{pdf_path} (PDF metadata)", meta, is_doc=True)
        except (FileNotFoundError, subprocess.CalledProcessError):
            pass

if total_hits > 0:
    print(f"anon_check: FAILED ({total_hits} issue(s) found)", file=sys.stderr)
    sys.exit(1)

print("anon_check: PASS")
PY

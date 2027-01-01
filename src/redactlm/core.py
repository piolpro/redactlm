import os
import re

PATTERNS = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("BEARER", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.I)),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?\d[\d .()/-]{7,}\d)(?!\w)")),
]
SECRET_KINDS = {"PRIVATE_KEY", "OPENAI_KEY", "GITHUB_TOKEN", "AWS_KEY", "BEARER"}
PII_KINDS = {"EMAIL", "PHONE"}


def redact_text(text, kinds=None):
    kinds = set(kinds or SECRET_KINDS | PII_KINDS)
    counters = {}
    mapping = {}
    redacted = text
    for kind, pattern in PATTERNS:
        if kind not in kinds:
            continue
        def replace(match, kind=kind):
            value = match.group(0)
            if value not in mapping:
                counters[kind] = counters.get(kind, 0) + 1
                mapping[value] = "[{}_{}]".format(kind, counters[kind])
            return mapping[value]
        redacted = pattern.sub(replace, redacted)
    counts = {}
    for placeholder in mapping.values():
        kind = placeholder.strip("[]").rsplit("_", 1)[0]
        counts[kind] = counts.get(kind, 0) + 1
    return {"redacted": redacted, "replacement_count": len(mapping), "counts": counts}


def redact_file(input_path, output_path=None, kinds=None):
    with open(input_path, encoding="utf-8", errors="replace") as handle:
        result = redact_text(handle.read(), kinds)
    result["input"] = input_path
    if output_path:
        with open(output_path, "w", encoding="utf-8") as handle:
            handle.write(result["redacted"])
        result["output"] = output_path
    return result


def scan_directory(root, kinds=None):
    findings = []
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"}]
        for name in sorted(files):
            path = os.path.join(current, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    result = redact_text(handle.read(), kinds)
                if result["replacement_count"]:
                    findings.append({"path": path, "replacement_count": result["replacement_count"], "counts": result["counts"]})
            except OSError:
                pass
    return findings

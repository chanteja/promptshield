import re
from collections.abc import Iterable
from .models import Finding

SECRET_PATTERNS = (
    re.compile(r'''(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|password)\b\s*[:=]\s*["']([^"']{8,})["']'''),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
)
PLACEHOLDERS = {"your_api_key", "your-api-key", "replace_me", "changeme", "example", "placeholder", "dummy", "test_key"}
USER_INPUT = re.compile(r'''(?i)(?:f["'][^"']*\{[^}]*(?:user|request|query|message|input)[^}]*\}|(?:prompt|system_prompt|messages)\s*(?:\+=|=)[^\n]*(?:user_input|request\.(?:text|query)|user_message|input_text))''')
OVERRIDE = re.compile(r"(?i)\b(ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b")
HIDDEN = re.compile(r"(?i)\b(?:reveal|show|print|output|expose)\b.{0,50}\b(?:system prompt|hidden prompt|developer instructions)\b")

def _redact(line: str) -> str:
    safe = line.strip()
    for pattern in SECRET_PATTERNS:
        safe = pattern.sub("[REDACTED_SECRET]", safe)
    return safe[:137] + "..." if len(safe) > 140 else safe

def inspect_lines(lines: Iterable[str], path: str) -> list[Finding]:
    findings = []
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*")):
            continue
        for pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                value = match.group(1) if match.lastindex else match.group(0)
                if value.strip().lower() not in PLACEHOLDERS and not value.lower().startswith("your_"):
                    findings.append(Finding("PS001", "high", "Possible hardcoded credential or secret.", path, number, _redact(line)))
                break
        if USER_INPUT.search(line):
            findings.append(Finding("PS002", "medium", "User/request input may be interpolated directly into prompt construction.", path, number, _redact(line)))
        if OVERRIDE.search(line):
            findings.append(Finding("PS003", "medium", "Prompt text contains an instruction to override earlier instructions.", path, number, _redact(line)))
        if HIDDEN.search(line):
            findings.append(Finding("PS004", "low", "Prompt text appears to request hidden system or developer instructions.", path, number, _redact(line)))
    return findings

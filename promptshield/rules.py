
import re
from collections.abc import Iterable

from .models import Finding


SECRET_PATTERNS = (
    re.compile(
        r"""(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|auth[_-]?token|password|passwd|private[_-]?token)\b\s*[:=]\s*(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'|([A-Za-z0-9][A-Za-z0-9_./+=:@-]{7,}))"""
    ),
    re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{30,}\b"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:\s/@]+:([^@\s/]{8,})@"
    ),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    ),
)


PLACEHOLDERS = {
    "your_api_key",
    "your-api-key",
    "replace_me",
    "replace-this",
    "changeme",
    "example",
    "example_key",
    "placeholder",
    "dummy",
    "dummy-secret",
    "test_key",
    "not-a-real-secret",
}


USER_INPUT = re.compile(
    r'''(?i)(?:f["'][^"']*\{[^}]*(?:user|request|query|message|input)[^}]*\}|(?:prompt|system_prompt|messages)\s*(?:\+=|=)[^\n]*(?:user_input|request\.(?:text|query)|user_message|input_text))'''
)

OVERRIDE = re.compile(
    r"(?i)\b(ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b"
)

HIDDEN = re.compile(
    r"(?i)\b(?:reveal|show|print|output|expose)\b.{0,50}\b(?:system prompt|hidden prompt|developer instructions)\b"
)


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().lower()

    return (
        normalized in PLACEHOLDERS
        or normalized.startswith("your_")
        or normalized.startswith("your-")
    )


def _is_environment_reference(value: str) -> bool:
    normalized = value.strip()

    return (
        (normalized.startswith("${") and normalized.endswith("}"))
        or normalized.startswith("$")
    )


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

        # Ignore environment-variable lookup expressions for PS001.
        is_env_lookup = bool(
            re.search(
                r'=\s*(?:(?:os\.)?getenv|os\.environ\.get)\s*\(',
                line,
            )
        )

        if not is_env_lookup:
            for pattern in SECRET_PATTERNS:
                match = pattern.search(line)

                if match:
                    value = next(
                        (
                            group
                            for group in match.groups()
                            if group is not None
                        ),
                        match.group(0),
                    )

                    if (
                        not _is_placeholder(value)
                        and not _is_environment_reference(value)
                    ):
                        findings.append(
                            Finding(
                                "PS001",
                                "high",
                                "Possible hardcoded credential or secret.",
                                path,
                                number,
                                _redact(line),
                            )
                        )

                    break

        if USER_INPUT.search(line):
            findings.append(
                Finding(
                    "PS002",
                    "medium",
                    "User/request input may be interpolated directly into prompt construction.",
                    path,
                    number,
                    _redact(line),
                )
            )

        if OVERRIDE.search(line):
            findings.append(
                Finding(
                    "PS003",
                    "medium",
                    "Prompt text contains an instruction to override earlier instructions.",
                    path,
                    number,
                    _redact(line),
                )
            )

        if HIDDEN.search(line):
            findings.append(
                Finding(
                    "PS004",
                    "low",
                    "Prompt text appears to request hidden system or developer instructions.",
                    path,
                    number,
                    _redact(line),
                )
            )

    return findings

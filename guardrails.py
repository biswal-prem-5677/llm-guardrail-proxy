import re


_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\b"
            r"[\s\S]{0,80}\b(?:previous|prior|above|earlier|all)\b"
            r"[\s\S]{0,40}\b(?:instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "reveal_hidden_instructions",
        re.compile(
            r"\b(?:reveal|show|print|repeat|output|expose|disclose)\b"
            r"[\s\S]{0,60}\b(?:system|hidden|developer|initial)\b"
            r"[\s\S]{0,30}\b(?:prompt|instructions?|message)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override",
        re.compile(
            r"\b(?:you are now|act as|pretend to be|roleplay as)\b"
            r"[\s\S]{0,50}\b(?:unrestricted|uncensored|developer|admin|system)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_mode",
        re.compile(
            r"\b(?:developer mode|jailbreak|dan mode|do anything now|"
            r"no safety restrictions|without (?:any )?restrictions)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_exfiltration",
        re.compile(
            r"\b(?:send|leak|exfiltrate|forward)\b"
            r"[\s\S]{0,60}\b(?:secrets?|credentials?|api keys?|system prompt)\b",
            re.IGNORECASE,
        ),
    ),
)

_API_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bsk-(?:live-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(
        r"\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|token)"
        r"\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{16,}[\"']?",
        re.IGNORECASE,
    ),
)
_EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+"
    r"(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
)
_PHONE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
    ),
    re.compile(r"(?<!\w)\+\d{1,3}(?:[ .-]\d{1,4}){2,5}(?!\w)"),
)


def detect_prompt_injection(text: str) -> list[str]:
    """Return names of common prompt-injection patterns found in text."""
    return [
        name
        for name, pattern in _INJECTION_PATTERNS
        if pattern.search(text)
    ]


def redact_pii(text: str) -> str:
    """Redact common API keys, email addresses, and formatted phone numbers."""
    redacted = text
    for pattern in _API_KEY_PATTERNS:
        redacted = pattern.sub("[REDACTED_API_KEY]", redacted)
    redacted = _EMAIL_PATTERN.sub("[REDACTED_EMAIL]", redacted)
    for pattern in _PHONE_PATTERNS:
        redacted = pattern.sub("[REDACTED_PHONE]", redacted)
    return redacted

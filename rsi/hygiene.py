"""Public-repo hygiene checks, secret/PII scrubbing, and mojibake verification."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from pathlib import Path

MOJIBAKE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("utf8_latin1_c3", re.compile(r"Ã[\u0080-\u00bf€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]")),
    ("utf8_latin1_c2", re.compile(r"Â[\u0080-\u00bf]")),
    ("utf8_punctuation_e280", re.compile(r"â€")),
    ("replacement_char", re.compile(r"\ufffd")),
)

# SHA-256 digests of private/employer identifiers kept hashed so zero private terms appear in repo text.
PRIVATE_IDENTIFIER_HASHES: frozenset[str] = frozenset(
    {
        "01024cb77d37dbd95637e2e26477432509dbaa9a28f41c1ce99adf7c027557c4",
        "58f3875fdeed2126eac43714bc61c0da5027402e5e3ff13242db73f673c48bd4",
        "5ff82e0f10f553d79348e05c23eeabfc883159d5433c9c70ff0312ba4f7f17c2",
        "df470b65d9926cce9739937e19407ae4423f4fc6e715b0ff3748563e51938641",
        "ae717188d95641b046cfeef1c5c13e7c32e45a2e6a1179344cb91092f39f620c",
        "3729a69d1c3133f0a2dd9dfd4df826dee1bc78932484b9ed90843d15a5e833c9",
        "83f64d85652fbaf0f96209cdc8d8b446d9cee3058a736087a026d73d754c062c",
        "47951aff8b5c85f0612a8c44315053f57f1ded0cfaf00da0172e310cd3a6c2d1",
        "f69a19da14babc8e0ce896ba51717749b80453b361e41c643d007d89ff6815f5",
        "66b77e0208006b9742a2677d56a361061bb8962961cc5b127623fc7e3a922309",
        "00ea0b75cb94a6f186e80bce1743c4fe43f0adb61b866b14a2cb7c233f81fdc4",
        "1cfb570722c3d1f24766b43755272f46132d4a12ec0174ddf2735275bc2bc4e3",
        "237d1df0cfbda008574457d25aa483cbddd48d5ea42682a2b5cfb1450d5cdafe",
        "7ab75b6d661b5b59a652a5fea65070edaadfc76390415054a21e288084869179",
    }
)

_ALLOWED_REPO_URL_RE = re.compile(
    r"https?://github\.com/KleberMotta/operational-discipline(?:\.git)?",
    re.IGNORECASE,
)

# High-confidence secret patterns
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("anthropic_or_openai_key", re.compile(r"\bsk-(?:ant|proj|live|prod)-[A-Za-z0-9_-]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
)

# Broader patterns for scrubbing raw user transcripts before quarantine
_SCRUB_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "<REDACTED_PEM>",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
    ),
    ("<REDACTED_API_KEY>", re.compile(r"\bsk-[A-Za-z0-9_-]{10,}\b")),
    ("<REDACTED_AWS_KEY>", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("<REDACTED_GH_TOKEN>", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b")),
    ("<REDACTED_SLACK_TOKEN>", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        r"\1<REDACTED_TOKEN>",
        re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
    ),
    (
        r"\1\2:<REDACTED_PASSWORD>@",
        re.compile(r"([a-z][a-z0-9+.-]*://)([^:@/\s]+):([^@/\s]+)@"),
    ),
    (
        r"\1=<REDACTED_SECRET>",
        re.compile(r"(?i)\b(api_key|apikey|password|passwd|secret|access_token|auth_token)=([^\s&;,'\"]+)"),
    ),
)

_SCRUB_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("<REDACTED_EMAIL>", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "<REDACTED_TAX_ID>",
        re.compile(
            r"\b(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{11}|\d{14})\b"
        ),
    ),
    (
        "<REDACTED_PHONE>",
        re.compile(r"(?<!\d)(?:\+\d{1,3}[\s-]?)?\(?\d{2,3}\)?[\s-]?\d{4,5}-\d{4}(?!\d)"),
    ),
)


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_extra_denylist(path: Path | None = None) -> list[str]:
    """Load optional local denylist terms from file and/or OPDISC_DENYLIST_TERMS env var."""
    terms: list[str] = []
    env_raw = os.environ.get("OPDISC_DENYLIST_TERMS", "")
    for part in env_raw.split(","):
        cleaned = part.strip()
        if cleaned:
            terms.append(cleaned)
    if path and path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                terms.append(cleaned)
    return terms


def find_mojibake(text: str) -> list[str]:
    """Return any UTF-8 mojibake pattern names detected in `text` (without false-flagging valid Portuguese like NÃO)."""
    return [name for name, pattern in MOJIBAKE_PATTERNS if pattern.search(text)]


def find_real_secrets(text: str) -> list[str]:
    """Return names of any high-confidence real credential patterns detected in `text`."""
    hits: list[str] = []
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def find_private_identifiers(
    text: str,
    *,
    extra_denylist: Sequence[str] = (),
    allow_repo_url: bool = True,
) -> list[str]:
    """Detect forbidden private/employer identifiers via SHA-256 digests and optional plain terms."""
    cleaned = _ALLOWED_REPO_URL_RE.sub("", text) if allow_repo_url else text
    lowered = cleaned.lower()

    hits: list[str] = []
    seen_hits: set[str] = set()

    # Check single alphanumeric tokens and hyphenated tokens against hashed private denylist
    tokens = set(re.findall(r"[a-z0-9]+", lowered))
    tokens.update(re.findall(r"[a-z0-9]+-[a-z0-9]+", lowered))

    for tok in sorted(tokens):
        digest = _sha256(tok)
        if digest in PRIVATE_IDENTIFIER_HASHES and digest not in seen_hits:
            seen_hits.add(digest)
            hits.append(f"private_id_hash:{digest[:12]}")

    for term in extra_denylist:
        t = term.strip()
        if not t:
            continue
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(t)}(?![A-Za-z0-9])", cleaned, re.IGNORECASE):
            label = f"denylist:{t.lower()}"
            if label not in seen_hits:
                seen_hits.add(label)
                hits.append(label)

    return hits


def scrub_sensitive_text(
    text: str,
    *,
    extra_denylist: Sequence[str] = (),
) -> str:
    """Deterministically scrub secrets, PII, and private/employer identifiers from raw text."""
    out = text
    for replacement, pattern in _SCRUB_SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    for replacement, pattern in _SCRUB_PII_PATTERNS:
        out = pattern.sub(replacement, out)

    # Scrub any token matching hashed private identifiers
    def _replace_hyphen_or_word(match: re.Match[str]) -> str:
        val = match.group(0)
        if _sha256(val.lower()) in PRIVATE_IDENTIFIER_HASHES:
            return "<REDACTED_ORG>"
        return val

    out = re.sub(r"[A-Za-z0-9]+-[A-Za-z0-9]+", _replace_hyphen_or_word, out)
    out = re.sub(r"[A-Za-z0-9]+", _replace_hyphen_or_word, out)

    for term in extra_denylist:
        t = term.strip()
        if t:
            out = re.sub(
                rf"(?<![A-Za-z0-9]){re.escape(t)}(?![A-Za-z0-9])",
                "<REDACTED_ORG>",
                out,
                flags=re.IGNORECASE,
            )
    return out

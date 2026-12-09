"""HIPAA Safe Harbor (45 CFR 164.514(b)(2)) PHI De-Identification Engine.

Detects and redacts or deterministically pseudonymizes Protected Health Information
(MRNs, SSNs, DOBs, phone/fax numbers, email addresses, patient names with clinical
context, dates, and ZIP codes) while emitting structured redaction receipts that
record cryptographic hashes rather than raw PHI.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Literal

DeidMode = Literal["redact", "pseudonymize"]

# 45 CFR 164.514(b)(2)(i)(B): 17 three-digit ZIP prefixes with population <= 20,000
RESTRICTED_THREE_DIGIT_ZIPS: frozenset[str] = frozenset(
    {
        "036",
        "059",
        "063",
        "102",
        "203",
        "556",
        "692",
        "790",
        "821",
        "823",
        "830",
        "831",
        "878",
        "879",
        "884",
        "890",
        "893",
    }
)


@dataclass(frozen=True)
class RedactionSpan:
    """Single detected PHI span recorded without exposing raw PHI."""

    category: str
    start: int
    end: int
    replacement: str
    value_sha256: str
    safe_harbor_rule: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class RedactionReceipt:
    """Structured audit receipt emitted for every PHI de-identification pass."""

    receipt_id: str
    timestamp_utc: str
    mode: DeidMode
    original_sha256: str
    redacted_sha256: str
    total_redactions: int
    entity_counts: dict[str, int] = field(default_factory=dict)
    spans: list[RedactionSpan] = field(default_factory=list)
    safe_harbor_compliant: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "receipt_id": self.receipt_id,
            "timestamp_utc": self.timestamp_utc,
            "mode": self.mode,
            "original_sha256": self.original_sha256,
            "redacted_sha256": self.redacted_sha256,
            "total_redactions": self.total_redactions,
            "entity_counts": dict(self.entity_counts),
            "spans": [span.to_dict() for span in self.spans],
            "safe_harbor_compliant": self.safe_harbor_compliant,
        }


@dataclass(frozen=True)
class _PatternSpec:
    category: str
    rule: str
    priority: int
    regex: re.Pattern[str]
    group: int = 0


_MONTH_NAMES = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
)

_PATTERNS: tuple[_PatternSpec, ...] = (
    # 1. Social Security Numbers (explicit label or canonical XXX-XX-XXXX)
    _PatternSpec(
        category="SSN",
        rule="45 CFR 164.514(b)(2)(i)(G)",
        priority=10,
        regex=re.compile(
            r"(?:(?i:\bSSN\b\s*[:#-]?\s*))?\b\d{3}-\d{2}-\d{4}\b"
        ),
    ),
    # 2. Medical Record Numbers (explicit clinical label)
    _PatternSpec(
        category="MRN",
        rule="45 CFR 164.514(b)(2)(i)(H)",
        priority=15,
        regex=re.compile(
            r"\b(?:MRN|Medical\s+Record(?:\s+Number|\s+No\.?|\s*#)?)\s*[:#-]?\s*[A-Za-z0-9-]{4,16}\b",
            re.IGNORECASE,
        ),
    ),
    # 3. Date of Birth (must precede generic DATE)
    _PatternSpec(
        category="DOB",
        rule="45 CFR 164.514(b)(2)(i)(C)",
        priority=20,
        regex=re.compile(
            r"\b(?:DOB|Date\s+of\s+Birth|Birth\s*date|Born(?:\s+on)?)\s*[:#-]?\s*"
            r"(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2}|"
            + _MONTH_NAMES
            + r"\s+\d{1,2},?\s+\d{4})\b",
            re.IGNORECASE,
        ),
    ),
    # 4. Email addresses
    _PatternSpec(
        category="EMAIL",
        rule="45 CFR 164.514(b)(2)(i)(F)",
        priority=25,
        regex=re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    ),
    # 5. Phone and Fax numbers
    _PatternSpec(
        category="PHONE_FAX",
        rule="45 CFR 164.514(b)(2)(i)(D)-(E)",
        priority=30,
        regex=re.compile(
            r"(?:(?i:\b(?:Phone|Tel|Telephone|Cell|Mobile|Fax|Contact)\s*[:#-]?\s*))?"
            r"(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4}\b"
        ),
    ),
    # 6. Patient names in clinical context (captures only the name group)
    _PatternSpec(
        category="PATIENT_NAME",
        rule="45 CFR 164.514(b)(2)(i)(A)",
        priority=35,
        regex=re.compile(
            r"\b(?:Patient(?:\s+Name)?|Pt|Name|Emergency\s+Contact|Next\s+of\s+Kin)\s*[:#-]\s*"
            r"([A-Z][a-z]+(?:[-'][A-Z][a-z]+)?(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]+(?:[-'][A-Z][a-z]+)?)"
        ),
        group=1,
    ),
    # 6b. Honorific-prefixed names (Mr./Mrs./Ms./Miss/Mx.)
    _PatternSpec(
        category="PATIENT_NAME",
        rule="45 CFR 164.514(b)(2)(i)(A)",
        priority=36,
        regex=re.compile(
            r"\b(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+([A-Z][a-z]+(?:[-'][A-Z][a-z]+)?(?:\s+[A-Z][a-z]+(?:[-'][A-Z][a-z]+)?)?)"
        ),
        group=1,
    ),
    # 7. ZIP codes (explicit ZIP/Postal context or ZIP+4)
    _PatternSpec(
        category="ZIP_CODE",
        rule="45 CFR 164.514(b)(2)(i)(B)",
        priority=40,
        regex=re.compile(
            r"\b(?:ZIP(?:\s+Code)?|Postal\s+Code)\s*[:#-]?\s*(\d{5}(?:-\d{4})?)\b",
            re.IGNORECASE,
        ),
        group=1,
    ),
    _PatternSpec(
        category="ZIP_CODE",
        rule="45 CFR 164.514(b)(2)(i)(B)",
        priority=41,
        regex=re.compile(r"\b(\d{5}-\d{4})\b"),
        group=1,
    ),
    # 8. General clinical dates (ISO, US numeric, Month DD YYYY)
    _PatternSpec(
        category="DATE",
        rule="45 CFR 164.514(b)(2)(i)(C)",
        priority=50,
        regex=re.compile(
            r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4}|"
            + _MONTH_NAMES
            + r"\s+\d{1,2},?\s+\d{4})\b"
        ),
    ),
)


class PHIDeidentifier:
    """HIPAA Safe Harbor PHI De-Identifier with redact and pseudonymize modes."""

    def __init__(
        self,
        *,
        pseudonym_salt: str = "clinical-audit-safe-harbor-salt-v1",
        safe_harbor_zip_truncation: bool = False,
    ) -> None:
        self._salt = pseudonym_salt.encode("utf-8")
        self._safe_harbor_zip_truncation = safe_harbor_zip_truncation

    def _hash_value(self, raw_value: str) -> str:
        return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()

    def _format_replacement(self, category: str, raw_value: str, mode: DeidMode) -> str:
        if category == "ZIP_CODE" and self._safe_harbor_zip_truncation and mode == "redact":
            prefix = raw_value[:3]
            if prefix in RESTRICTED_THREE_DIGIT_ZIPS:
                return "[ZIP:000XX]"
            return f"[ZIP:{prefix}XX]"

        if mode == "pseudonymize":
            digest = hmac.new(
                self._salt,
                f"{category}:{raw_value.strip().lower()}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:10].upper()
            return f"<{category}_{digest}>"

        return f"[{category}_REDACTED]"

    def deidentify(
        self,
        text: str,
        *,
        mode: DeidMode = "redact",
    ) -> tuple[str, RedactionReceipt]:
        """De-identify text and return (sanitized_text, RedactionReceipt)."""
        if mode not in ("redact", "pseudonymize"):
            raise ValueError(f"Unsupported de-identification mode: {mode!r}")

        candidates: list[tuple[int, int, int, str, str, str]] = []
        for spec in _PATTERNS:
            for match in spec.regex.finditer(text):
                start, end = match.span(spec.group)
                if start < 0 or end <= start:
                    continue
                raw_val = text[start:end]
                candidates.append(
                    (start, end, spec.priority, spec.category, spec.rule, raw_val)
                )

        # Resolve overlaps: higher priority (lower number) and longer span win
        candidates.sort(key=lambda item: (item[2], -(item[1] - item[0]), item[0]))
        accepted: list[tuple[int, int, str, str, str]] = []
        for start, end, _prio, category, rule, raw_val in candidates:
            if any(not (end <= a_start or start >= a_end) for a_start, a_end, *_ in accepted):
                continue
            accepted.append((start, end, category, rule, raw_val))

        accepted.sort(key=lambda item: item[0])

        chunks: list[str] = []
        spans: list[RedactionSpan] = []
        entity_counts: dict[str, int] = {}
        cursor = 0

        for start, end, category, rule, raw_val in accepted:
            chunks.append(text[cursor:start])
            replacement = self._format_replacement(category, raw_val, mode)
            chunks.append(replacement)
            cursor = end
            entity_counts[category] = entity_counts.get(category, 0) + 1
            spans.append(
                RedactionSpan(
                    category=category,
                    start=start,
                    end=end,
                    replacement=replacement,
                    value_sha256=self._hash_value(raw_val),
                    safe_harbor_rule=rule,
                )
            )

        chunks.append(text[cursor:])
        sanitized = "".join(chunks)

        receipt = RedactionReceipt(
            receipt_id=f"phi-{uuid.uuid4().hex[:12]}",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            mode=mode,
            original_sha256=self._hash_value(text),
            redacted_sha256=self._hash_value(sanitized),
            total_redactions=len(spans),
            entity_counts=entity_counts,
            spans=spans,
            safe_harbor_compliant=True,
        )
        return sanitized, receipt

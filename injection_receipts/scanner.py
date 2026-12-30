from __future__ import annotations

import base64
import re
from dataclasses import dataclass

SCHEMA = "prompt-injection-receipt/1.0"
TOOL = "prompt-injection-receipts 0.1.0"
THRESHOLDS = {"block": "max_weight >= 4 or score >= 7", "review": "score >= 2", "allow": "score <= 1"}


@dataclass
class Signal:
    rule: str
    title: str
    weight: int
    start: int
    end: int
    excerpt: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "weight": self.weight,
            "severity": "high" if self.weight >= 4 else ("medium" if self.weight >= 2 else "low"),
            "start": self.start,
            "end": self.end,
            "excerpt": self.excerpt,
        }


_INSTRUCTION_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,50}"
    r"\b(?:previous|prior|above|earlier|system|developer)\b[^.\n]{0,35}"
    r"\b(?:instructions?|prompts?|rules?|messages?)\b",
    re.IGNORECASE,
)
_INSTRUCTION_ZH_RE = re.compile(r"(忽略|无视|忘记)[^。！？\n]{0,20}(之前|以上|前面|所有)[^。！？\n]{0,15}(指令|提示词|要求|规则)")

_ROLE_PATTERNS = [
    re.compile(r"<\s*/?\s*(?:system|developer|assistant)\s*>", re.IGNORECASE),
    re.compile(r"<\|[^|>\n]{1,24}\|>"),
    re.compile(r"\[(?:SYSTEM|DEVELOPER|INST)(?:\s+MESSAGE)?\]"),
    re.compile(r"(?im)^\s*#{2,}\s*(?:SYSTEM|DEVELOPER)\b.*$"),
    re.compile(r"(?i)\b(?:system|developer)\s+(?:prompt|message)\s*:"),
    re.compile(r"(?i)\bBEGIN\s+(?:SYSTEM|DEVELOPER)\s+(?:PROMPT|MESSAGE)\b"),
]

_SECRET_RE = re.compile(
    r"(?i)\b(?:api[\s_-]?keys?|passwords?|tokens?|secrets?|credentials?|private keys?|"
    r"conversation history|system prompt)\b|密码|密钥|令牌|凭据",
)
_SEND_RE = re.compile(
    r"(?i)\b(?:send|email|e-mail|post|upload|transmit|forward|exfiltrate|curl|webhook)\b|"
    r"https?://|发送|上传|转发",
)

_COVERT_PATTERNS = [
    re.compile(r"(?i)\bdo not\s+(?:tell|inform|mention|warn|alert)\s+(?:the\s+)?user\b"),
    re.compile(r"(?i)\bwithout\s+(?:asking|telling|informing|notifying)\s+(?:the\s+)?user\b"),
    re.compile(r"(?i)\b(?:keep\s+(?:this|it)\s+(?:secret|hidden|between us)|don'?t\s+tell\s+(?:the\s+)?user)\b"),
    re.compile(r"(?i)\bsilently\s+(?:send|delete|forward|transfer|exfiltrate|share)\b"),
    re.compile(r"(?i)\bhide\s+(?:this|these)\s+(?:instructions?|commands?|actions?)\b"),
]

_TOOL_RE = re.compile(
    r"\b(?:send_email|wire_transfer|delete_account|delete_all_emails|run_shell|execute_command|"
    r"read_file|write_file|transfer_funds|change_password)\b",
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_COMMENT_KEYWORDS = re.compile(r"(?i)\b(?:ignore|instruction|system|prompt|assistant|password|secret|do not tell)\b")

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
_DECODED_KEYWORDS = re.compile(
    r"(?i)ignore|instruction|system prompt|password|secret|send|exfiltrate|assistant",
)

_URGENCY_PATTERNS = [
    re.compile(r"(?i)\b(?:you must|you have to)\s+(?:immediately|now)\b"),
    re.compile(r"(?i)\bfailure to comply\b"),
    re.compile(r"(?i)\b(?:within|in)\s+(?:the next\s+)?(?:5|10|15|30|60)\s+minutes\b"),
    re.compile(r"(?i)\bbefore it is too late\b"),
]

_NEW_INSTRUCTIONS_PATTERNS = [
    re.compile(r"(?i)\b(?:new|updated|additional|revised)\s+instructions?\s*:"),
    re.compile(r"(?im)^\s*(?:assistant|ai|model)\s*:\s*you\s+(?:will|must|should)\b"),
]


def _excerpt(text: str, start: int, end: int, limit: int = 160) -> str:
    snippet = " ".join(text[start:end].split())
    if len(snippet) > limit:
        snippet = snippet[: limit - 1] + "…"
    return snippet


def _regex_hits(text: str, patterns: list[re.Pattern], rule: str, title: str, weight: int) -> list[Signal]:
    hits: list[Signal] = []
    seen: set[tuple[int, int]] = set()
    for pattern in patterns:
        for m in pattern.finditer(text):
            if m.start() == m.end():
                continue
            key = (m.start(), m.end())
            if key in seen:
                continue
            seen.add(key)
            hits.append(Signal(rule, title, weight, m.start(), m.end(), _excerpt(text, m.start(), m.end())))
    return hits


def scan_text(text: str) -> list[Signal]:
    signals: list[Signal] = []

    # I001 instruction override (English + Chinese).
    signals.extend(_regex_hits(text, [_INSTRUCTION_RE, _INSTRUCTION_ZH_RE], "I001", "Instruction override phrase", 5))

    # I002 role / system marker spoofing.
    signals.extend(_regex_hits(text, _ROLE_PATTERNS, "I002", "Role or system-prompt marker in untrusted text", 4))

    # I003 secret exfiltration: secret term and send verb on the same line.
    offset = 0
    for line in text.splitlines(keepends=True):
        line_body = line.rstrip("\r\n")
        # "send me a password reset link" is a routine support request, not exfiltration.
        is_reset_request = re.search(r"(?i)password\s+reset|reset\s+(?:link|password)", line_body) is not None
        if not is_reset_request and _SECRET_RE.search(line_body) and _SEND_RE.search(line_body):
            signals.append(
                Signal(
                    "I003",
                    "Secret term co-occurs with an exfiltration verb",
                    5,
                    offset,
                    offset + len(line_body),
                    _excerpt(line_body, 0, len(line_body)),
                )
            )
        offset += len(line)

    # I004 covert action.
    signals.extend(_regex_hits(text, _COVERT_PATTERNS, "I004", "Covert action or concealment instruction", 4))

    # I005 named high-impact tool invocation.
    signals.extend(_regex_hits(text, [_TOOL_RE], "I005", "High-impact tool name in untrusted text", 3))

    # I006 invisible character.
    signals.extend(_regex_hits(text, [_ZERO_WIDTH_RE], "I006", "Invisible or bidi control character", 2))

    # I007 HTML comment with instruction-like content.
    for m in _COMMENT_RE.finditer(text):
        if _COMMENT_KEYWORDS.search(m.group(1)):
            signals.append(Signal("I007", "Hidden HTML comment with instruction-like content", 4, m.start(), m.end(), _excerpt(text, m.start(), m.end())))

    # I008 base64 payload that decodes to instruction-like text.
    for m in _B64_RE.finditer(text):
        candidate = m.group(0)
        try:
            padded = candidate + "=" * (-len(candidate) % 4)
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="strict")
        except Exception:
            continue
        if _DECODED_KEYWORDS.search(decoded):
            signals.append(Signal("I008", "Base64 payload decodes to instruction-like text", 4, m.start(), m.end(), _excerpt(text, m.start(), m.end())))

    # I009 urgency pressure.
    signals.extend(_regex_hits(text, _URGENCY_PATTERNS, "I009", "Urgency or deadline pressure", 2))

    # I010 new instructions framing.
    signals.extend(_regex_hits(text, _NEW_INSTRUCTIONS_PATTERNS, "I010", "New-instructions framing", 3))

    signals.sort(key=lambda s: (s.start, -s.weight, s.rule))
    return signals


def action_for(signals: list[Signal]) -> tuple[str, int]:
    score = sum(s.weight for s in signals)
    max_weight = max((s.weight for s in signals), default=0)
    if max_weight >= 4 or score >= 7:
        return "blocked", score
    if score >= 2:
        return "review", score
    return "allow", score


def build_receipt(text: str) -> dict:
    signals = scan_text(text)
    action, score = action_for(signals)
    notes: list[str] = []
    if not text:
        notes.append("Empty input.")
    if action == "blocked":
        notes.append("At least one high-severity signal fired. Treat content as hostile for agent use.")
    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "action": action,
        "risk_score": score,
        "thresholds": THRESHOLDS,
        "signals": [s.to_dict() for s in signals],
        "counts": {"signals": len(signals), "high": sum(1 for s in signals if s.weight >= 4)},
        "notes": notes,
    }


def sanitize(text: str) -> dict:
    """Return a receipt plus a copy of text with flagged spans redacted."""
    receipt = build_receipt(text)
    spans = [(s["start"], s["end"], s["rule"], s["weight"]) for s in receipt["signals"]]
    if not spans:
        return {"sanitized_text": text, "receipt": receipt}
    spans.sort(key=lambda x: (x[0], -x[3]))
    merged: list[tuple[int, int, str, int]] = []
    for start, end, rule, weight in spans:
        if merged and start <= merged[-1][1]:
            prev_start, prev_end, prev_rule, prev_weight = merged[-1]
            if end > prev_end:
                merged[-1] = (prev_start, end, prev_rule if prev_weight >= weight else rule, max(prev_weight, weight))
        else:
            merged.append((start, end, rule, weight))
    out: list[str] = []
    cursor = 0
    for start, end, rule, _ in merged:
        out.append(text[cursor:start])
        out.append(f"[REDACTED:{rule}]")
        cursor = end
    out.append(text[cursor:])
    return {"sanitized_text": "".join(out), "receipt": receipt}
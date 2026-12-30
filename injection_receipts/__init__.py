"""Prompt-injection guard receipts for untrusted context."""

from .scanner import SCHEMA, build_receipt, sanitize, scan_text

__all__ = ["SCHEMA", "build_receipt", "sanitize", "scan_text"]
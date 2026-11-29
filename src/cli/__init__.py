"""
ZeroNit Local CLI Scanner Package
=================================
Local-first, zero-noise, $0.00 CPU Code Review Companion for CLI Terminal Agents.
"""

from .compiler import compile_rules, load_catalog
from .diagnostic_packet import format_diagnostic_packet, format_terminal_alert
from .scanner import ZeroNitScanner, ScanResult

__all__ = [
    "compile_rules",
    "load_catalog",
    "format_diagnostic_packet",
    "format_terminal_alert",
    "ZeroNitScanner",
    "ScanResult",
]

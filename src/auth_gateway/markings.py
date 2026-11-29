"""Marking-based access control (cross-pollinated from Palantir Ontology governance).

Palantir-style markings: data carries classification labels (e.g. "PII",
"confidential"). A user must hold all required markings to access marked
data, and purpose-based access restricts usage to declared purposes.
Pure Python, no external dependency.
"""

from __future__ import annotations


class AccessDenied(PermissionError):
    """Raised when markings or purpose checks fail."""


def has_markings(
    granted: set[str] | frozenset[str], required: set[str] | frozenset[str]
) -> bool:
    """User must hold every required marking."""
    return required.issubset(granted)


def purpose_allowed(
    declared_purposes: set[str] | frozenset[str], requested: str
) -> bool:
    """Requested purpose must be in the declared set (or '*' wildcard)."""
    if "*" in declared_purposes:
        return True
    return requested in declared_purposes


def check_access(
    *,
    granted_markings: set[str] | frozenset[str],
    required_markings: set[str] | frozenset[str],
    declared_purposes: set[str] | frozenset[str],
    requested_purpose: str,
) -> None:
    """Raise AccessDenied if markings or purpose checks fail."""
    if not has_markings(granted_markings, required_markings):
        missing = required_markings - set(granted_markings)
        raise AccessDenied(f"missing markings: {sorted(missing)}")
    if not purpose_allowed(declared_purposes, requested_purpose):
        raise AccessDenied(f"purpose not allowed: {requested_purpose}")

"""Dependency requirement parsing (PEP 508 via ``packaging.requirements.Requirement``).

Requirements are kept as *unresolved constraints* (specifier + marker + extras); they are never
presented as a resolved exact release (IMPLEMENTATION_PLAN §VII).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name


class RequirementParseError(ValueError):
    """Controlled error for invalid requirement strings."""


@dataclass
class ParsedRequirement:
    raw: str
    name_normalized: str | None
    specifier: str
    marker: str | None
    extras: list[str] = field(default_factory=list)
    is_optional: bool = False
    url: str | None = None
    parsed_ok: bool = True
    error: str | None = None


def parse_requirement_strict(raw: str) -> ParsedRequirement:
    if not isinstance(raw, str) or not raw.strip():
        raise RequirementParseError("empty requirement")
    if len(raw) > 2000:
        raise RequirementParseError("requirement string too long")
    try:
        req = Requirement(raw.strip())
    except InvalidRequirement as exc:
        raise RequirementParseError(f"invalid requirement {raw!r}: {exc}") from exc
    marker = str(req.marker) if req.marker is not None else None
    return ParsedRequirement(
        raw=raw,
        name_normalized=canonicalize_name(req.name),
        specifier=str(req.specifier),
        marker=marker,
        extras=sorted(req.extras),
        is_optional=bool(marker and "extra" in marker),
        url=req.url,
    )


def parse_requirement(raw: str) -> ParsedRequirement:
    """Never raises: invalid input yields ``parsed_ok=False`` with the error message."""
    try:
        return parse_requirement_strict(raw)
    except RequirementParseError as exc:
        return ParsedRequirement(raw=str(raw), name_normalized=None, specifier="", marker=None,
                                 parsed_ok=False, error=str(exc))


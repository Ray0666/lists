from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Dict, List, Sequence

from .models import (
    IP_KINDS,
    RULE_DOMAIN,
    RULE_DOMAIN_KEYWORD,
    RULE_DOMAIN_SUFFIX,
    RULE_DOMAIN_WILDCARD,
    RULE_IP_ASN,
    RULE_IP_CIDR,
    RULE_IP_CIDR6,
    RuleItem,
)

# Strict Surge line validator
_SURGE_LINE_RE = re.compile(
    r"^(?:DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN-WILDCARD),[^,\s]+$"
    r"|^(?:IP-CIDR|IP-CIDR6|IP-ASN),[^,\s]+(?:,no-resolve)?$"
)

# Egern native YAML rule_set field mapping
EGERN_FIELD_MAP = [
    (RULE_DOMAIN, "domain_set"),
    (RULE_DOMAIN_SUFFIX, "domain_suffix_set"),
    (RULE_DOMAIN_KEYWORD, "domain_keyword_set"),
    (RULE_DOMAIN_WILDCARD, "domain_wildcard_set"),
    (RULE_IP_CIDR, "ip_cidr_set"),
    (RULE_IP_CIDR6, "ip_cidr6_set"),
    (RULE_IP_ASN, "asn_set"),
]

# Egern rule-set files may carry a top-level `no_resolve` flag that applies to all IP rules in the set
# (Egern documents it inside the rule-set file, NOT on the `rule_set:` rule in the main config).
_EGERN_NO_RESOLVE_RE = re.compile(r"^no_resolve: (?:true|false)$")

_SAFE_PLAIN_YAML_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$")
_YAML_RESERVED = frozenset({"true", "false", "yes", "no", "on", "off", "null", "~"})


def _yaml_scalar(val: str, force_quote: bool = False) -> str:
    """Safely encode a YAML 1.2 scalar without needing PyYAML.

    Always quotes special chars (*, ?, :, #, quotes, leading/trailing spaces),
    reserved booleans/nulls, pure numbers, or IPv6 addresses containing ':'.
    """
    if (
        force_quote
        or not val
        or val.lower() in _YAML_RESERVED
        or val.isdigit()
        or ":" in val
        or not _SAFE_PLAIN_YAML_RE.match(val)
    ):
        return json.dumps(val, ensure_ascii=False)
    return val


def render_surge(
    name: str,
    rule_type: str,
    rules: Sequence[RuleItem],
    sources: Sequence[str],
    updated_at: str | None = None,
    no_resolve: bool = True,
) -> str:
    ts = updated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"# NAME: {name}",
        f"# TYPE: {rule_type}",
        f"# UPDATED: {ts}",
        f"# TOTAL: {len(rules)}",
        f"# SOURCES: {', '.join(sources)}",
        "",
    ]
    for item in rules:
        lines.append(item.to_surge_line(no_resolve=no_resolve))
    content = "\n".join(lines) + "\n"
    validate_surge_content(content, expected_count=len(rules))
    return content


def validate_surge_content(content: str, expected_count: int | None = None) -> None:
    rule_lines = 0
    for idx, raw in enumerate(content.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not _SURGE_LINE_RE.match(line):
            raise ValueError(f"Invalid Surge rule syntax at line {idx}: {line!r}")
        rule_lines += 1
    if expected_count is not None and rule_lines != expected_count:
        raise ValueError(f"Surge line count mismatch: expected {expected_count}, got {rule_lines}")


def render_egern(
    name: str,
    rule_type: str,
    rules: Sequence[RuleItem],
    sources: Sequence[str],
    updated_at: str | None = None,
    no_resolve: bool = True,
) -> str:
    ts = updated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    grouped: Dict[str, List[str]] = {field: [] for _, field in EGERN_FIELD_MAP}
    kind_to_field = dict(EGERN_FIELD_MAP)

    for item in rules:
        field = kind_to_field[item.kind]
        if item.kind == RULE_IP_ASN:
            grouped[field].append(f"AS{item.value}")
        else:
            grouped[field].append(item.value)

    lines = [
        f"# NAME: {name}",
        f"# TYPE: {rule_type}",
        f"# UPDATED: {ts}",
        f"# TOTAL: {len(rules)}",
        f"# SOURCES: {', '.join(sources)}",
    ]
    if no_resolve and any(item.kind in IP_KINDS for item in rules):
        lines.append("no_resolve: true")

    for kind, field in EGERN_FIELD_MAP:
        values = grouped[field]
        if not values:
            continue
        lines.append(f"{field}:")
        force_q = kind in (RULE_DOMAIN_WILDCARD, RULE_IP_CIDR6, RULE_IP_ASN)
        for v in values:
            lines.append(f"  - {_yaml_scalar(v, force_quote=force_q)}")

    content = "\n".join(lines) + "\n"
    validate_egern_yaml(content, expected_count=len(rules))
    return content


def validate_egern_yaml(content: str, expected_count: int | None = None) -> None:
    """Validate generated Egern YAML structure (uses PyYAML when available + strict stdlib parser)."""
    allowed_keys = {field for _, field in EGERN_FIELD_MAP}

    # 1. Always run strict stdlib structural verification
    current_key: str | None = None
    total_items = 0
    for idx, raw in enumerate(content.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            if _EGERN_NO_RESOLVE_RE.match(raw):
                current_key = None
                continue
            if not raw.endswith(":"):
                raise ValueError(f"Invalid Egern YAML top-level line {idx}: {raw!r}")
            key = raw[:-1].strip()
            if key not in allowed_keys:
                raise ValueError(f"Unexpected Egern YAML key at line {idx}: {key!r}")
            current_key = key
        else:
            if current_key is None or not raw.startswith("  - "):
                raise ValueError(f"Invalid Egern YAML list item at line {idx}: {raw!r}")
            scalar = raw[4:].strip()
            if not scalar:
                raise ValueError(f"Empty Egern YAML item at line {idx}")
            if scalar.startswith('"'):
                # Verify valid JSON-quoted string (strict subset of YAML 1.2)
                parsed = json.loads(scalar)
                if not isinstance(parsed, str) or not parsed:
                    raise ValueError(f"Invalid quoted scalar at line {idx}: {scalar!r}")
            elif any(ch in scalar for ch in ("*", "?", ":", "#", "'", '"', " ")):
                raise ValueError(f"Unquoted special character in Egern YAML at line {idx}: {scalar!r}")
            total_items += 1

    if expected_count is not None and total_items != expected_count:
        raise ValueError(f"Egern YAML item count mismatch: expected {expected_count}, got {total_items}")

    # 2. If PyYAML is installed (e.g. in GitHub Actions CI), also round-trip verify with yaml.safe_load
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(content)
        if expected_count and expected_count > 0:
            if not isinstance(loaded, dict):
                raise ValueError("PyYAML parsed Egern file into non-dict")
            for k, v in loaded.items():
                if k == "no_resolve":
                    if not isinstance(v, bool):
                        raise ValueError("PyYAML schema error: no_resolve must be a boolean")
                    continue
                if k not in allowed_keys or not isinstance(v, list):
                    raise ValueError(f"PyYAML schema error on key {k!r}")
                if not all(isinstance(x, str) for x in v):
                    raise ValueError(f"PyYAML non-string item under {k!r}")
    except ImportError:
        pass

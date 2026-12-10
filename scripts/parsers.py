from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .models import (
    IP_KINDS,
    NON_IP_KINDS,
    RULE_DOMAIN,
    RULE_DOMAIN_KEYWORD,
    RULE_DOMAIN_SUFFIX,
    RULE_DOMAIN_WILDCARD,
    RULE_IP_ASN,
    RULE_IP_CIDR,
    RULE_IP_CIDR6,
    RuleItem,
)

# Valid DNS label (ASCII + punycode, allow underscore for occasional SRV/CDN hostnames)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_WILDCARD_RE = re.compile(r"^[a-z0-9*?._-]+$", re.IGNORECASE)
_HTML_SNIFF_RE = re.compile(
    r"^\s*(?:<!doctype\s+html|<html\b|<head\b|<title\b|404:\s*not\s*found)",
    re.IGNORECASE,
)


def looks_like_html_or_error(text: str) -> bool:
    head = text[:512].strip()
    if not head:
        return False
    if _HTML_SNIFF_RE.search(head):
        return True
    lowered = head.lower()
    if "<html" in lowered and ("404" in lowered or "cloudflare" in lowered or "error" in lowered):
        return True
    return False


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or len(d) > 253:
        return False
    if _is_ip_literal(d):
        return False
    if any(ch in d for ch in (" ", "/", "\\", ":", "@", "*", "?", ",", '"', "'")):
        return False
    labels = d.split(".")
    if any(not lbl or len(lbl) > 63 for lbl in labels):
        return False
    return all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels)


def is_valid_wildcard(pattern: str) -> bool:
    p = pattern.strip().lower()
    if not p or len(p) > 253:
        return False
    if "*" not in p and "?" not in p:
        return False
    if p in ("*", "*.*", "**"):
        return False
    return bool(_WILDCARD_RE.match(p))


def normalize_cidr(raw: str) -> Optional[RuleItem]:
    val = raw.strip()
    if not val:
        return None
    try:
        net = ipaddress.ip_network(val, strict=False)
    except ValueError:
        return None
    kind = RULE_IP_CIDR6 if net.version == 6 else RULE_IP_CIDR
    return RuleItem(kind=kind, value=str(net))


def normalize_asn(raw: str) -> Optional[RuleItem]:
    val = raw.strip().upper()
    if val.startswith("AS"):
        val = val[2:]
    if not val.isdigit():
        return None
    num = int(val)
    if num <= 0 or num > 4294967295:
        return None
    return RuleItem(kind=RULE_IP_ASN, value=str(num))


def _allowed_kinds(rule_type: str) -> frozenset[str]:
    if rule_type == "non_ip":
        return NON_IP_KINDS
    if rule_type == "ip":
        return IP_KINDS
    raise ValueError(f"Unsupported rule_type: {rule_type!r}")


# Canary/watermark domains embedded by some upstream hosts (not real service traffic)
_WATERMARK_SUFFIXES = ("sukk4w.skk.moe",)


def _is_watermark_domain(domain: str) -> bool:
    d = domain.lower()
    return any(d == w or d.endswith("." + w) for w in _WATERMARK_SUFFIXES)


def _make_item(kind: str, raw_val: str, allowed: frozenset[str]) -> Optional[RuleItem]:
    if kind not in allowed:
        return None
    val = raw_val.strip()
    if not val:
        return None

    if kind in (RULE_DOMAIN, RULE_DOMAIN_SUFFIX):
        cleaned = val.lower().lstrip(".").rstrip(".")
        if _is_watermark_domain(cleaned):
            return None
        if is_valid_domain(cleaned):
            return RuleItem(kind=kind, value=cleaned)
        return None

    if kind == RULE_DOMAIN_KEYWORD:
        cleaned = val.lower()
        if cleaned and len(cleaned) >= 2 and " " not in cleaned and "," not in cleaned:
            return RuleItem(kind=RULE_DOMAIN_KEYWORD, value=cleaned)
        return None

    if kind == RULE_DOMAIN_WILDCARD:
        cleaned = val.lower()
        if is_valid_wildcard(cleaned):
            return RuleItem(kind=RULE_DOMAIN_WILDCARD, value=cleaned)
        return None

    if kind in (RULE_IP_CIDR, RULE_IP_CIDR6):
        item = normalize_cidr(val)
        if item and item.kind in allowed:
            return item
        return None

    if kind == RULE_IP_ASN:
        item = normalize_asn(val)
        if item and item.kind in allowed:
            return item
        return None

    return None


def parse_generic_rules(
    text: str,
    rule_type: str,
    source_format: str = "auto",
) -> Tuple[Set[RuleItem], int, int]:
    """Parse Surge/Clash/ACL4SSR/Sukka/Loyalsoldier/MetaCubeX rule files.

    Returns:
        (rules, skipped_regex_count, skipped_unsupported_count)
    """
    allowed = _allowed_kinds(rule_type)
    rules: Set[RuleItem] = set()
    skipped_regex = 0
    skipped_unsupported = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        # Strip inline comment (preceded by whitespace)
        line = re.sub(r"\s+#.*$", "", line).strip()
        if not line:
            continue

        # Handle Clash YAML `payload:` wrapper lines
        if line == "payload:" or line.startswith("payload:"):
            continue
        if line.startswith("- "):
            line = line[2:].strip()
        # Strip surrounding single or double quotes from YAML list entries
        if len(line) >= 2 and ((line[0] == "'" and line[-1] == "'") or (line[0] == '"' and line[-1] == '"')):
            line = line[1:-1].strip()
        if not line:
            continue

        # 1. Explicit comma-separated Surge/Clash classical syntax
        if "," in line:
            parts = [p.strip() for p in line.split(",")]
            rule_tag = parts[0].upper()
            val = parts[1] if len(parts) > 1 else ""
            if rule_tag in ("DOMAIN", "HOST"):
                item = _make_item(RULE_DOMAIN, val, allowed)
            elif rule_tag in ("DOMAIN-SUFFIX", "HOST-SUFFIX"):
                item = _make_item(RULE_DOMAIN_SUFFIX, val, allowed)
            elif rule_tag in ("DOMAIN-KEYWORD", "HOST-KEYWORD"):
                item = _make_item(RULE_DOMAIN_KEYWORD, val, allowed)
            elif rule_tag in ("DOMAIN-WILDCARD", "HOST-WILDCARD"):
                item = _make_item(RULE_DOMAIN_WILDCARD, val, allowed)
            elif rule_tag in ("IP-CIDR", "IP-CIDR6", "IP6-CIDR"):
                item = normalize_cidr(val)
                if item and item.kind not in allowed:
                    item = None
            elif rule_tag == "IP-ASN":
                item = _make_item(RULE_IP_ASN, val, allowed)
            elif rule_tag in ("DOMAIN-REGEX", "URL-REGEX"):
                skipped_regex += 1
                continue
            else:
                skipped_unsupported += 1
                continue

            if item:
                rules.add(item)
            else:
                skipped_unsupported += 1
            continue

        # 2. v2fly inline prefixes
        if line.startswith("regexp:"):
            skipped_regex += 1
            continue
        if line.startswith("domain:"):
            item = _make_item(RULE_DOMAIN_SUFFIX, line[len("domain:"):], allowed)
            if item:
                rules.add(item)
            continue
        if line.startswith("full:"):
            item = _make_item(RULE_DOMAIN, line[len("full:"):], allowed)
            if item:
                rules.add(item)
            continue
        if line.startswith("keyword:"):
            item = _make_item(RULE_DOMAIN_KEYWORD, line[len("keyword:"):], allowed)
            if item:
                rules.add(item)
            continue

        # 3. Bare CIDR line (e.g. MetaCubeX geoip/*.list)
        if "/" in line and not line.startswith("http"):
            cidr_item = normalize_cidr(line)
            if cidr_item:
                if cidr_item.kind in allowed:
                    rules.add(cidr_item)
                else:
                    skipped_unsupported += 1
                continue

        # 4. Surge DOMAIN-SET / MetaCubeX domain text format (`+.foo.com`, `.foo.com`, `*.foo.com`, bare `foo.com`)
        if line.startswith("+."):
            item = _make_item(RULE_DOMAIN_SUFFIX, line[2:], allowed)
            if item:
                rules.add(item)
            continue
        if line.startswith("."):
            item = _make_item(RULE_DOMAIN_SUFFIX, line[1:], allowed)
            if item:
                rules.add(item)
            continue
        if "*" in line or "?" in line:
            item = _make_item(RULE_DOMAIN_WILDCARD, line, allowed)
            if item:
                rules.add(item)
            else:
                skipped_unsupported += 1
            continue

        # Bare domain: in DOMAIN-SET / MetaCubeX domain format, bare `foo.com` means exact DOMAIN;
        # in v2fly_dlc it means DOMAIN-SUFFIX.
        default_kind = RULE_DOMAIN_SUFFIX if source_format == "v2fly_bare_suffix" else RULE_DOMAIN
        item = _make_item(default_kind, line, allowed)
        if item:
            rules.add(item)
        else:
            skipped_unsupported += 1

    return rules, skipped_regex, skipped_unsupported


def _matches_v2fly_filters(entry_attrs: Set[str], filters: Sequence[str]) -> bool:
    """Evaluate v2fly/domain-list-community attribute filters.

    In v2fly DLC syntax:
      - `@cn`   -> entry MUST have attribute `cn`
      - `@!cn`  -> entry MUST have literal attribute `!cn`
      - `@-!cn` -> entry MUST NOT have attribute `!cn`
      - `@-cn`  -> entry MUST NOT have attribute `cn`
    All filters on an include line or target spec must match (logical AND).
    """
    for f in filters:
        if f.startswith("-"):
            forbidden = f[1:]
            if forbidden in entry_attrs:
                return False
        else:
            if f not in entry_attrs:
                return False
    return True


def parse_v2fly_dlc(
    dlc_data_dir: Path,
    target_spec: str,
    rule_type: str = "non_ip",
) -> Tuple[Set[RuleItem], int, int]:
    """Parse a target from an extracted v2fly/domain-list-community `data/` directory.

    Supports:
      - `target_spec` such as `openai`, `apple`, `apple@cn`, `apple@-cn`, `steam@cn`
      - Recursive `include:<other>` and filtered `include:<other> @cn` / `include:<other> @-!cn`
      - `domain:`, `full:`, `keyword:`, bare lines (default suffix)
      - Safely skips `regexp:` lines (and reports count) so Surge never suffers wildcard over-matching.
    """
    allowed = _allowed_kinds(rule_type)
    if "@" in target_spec:
        parts = [p.strip().lower() for p in target_spec.split("@") if p.strip()]
        base_name = parts[0]
        target_filters = parts[1:]
    else:
        base_name = target_spec.strip().lower()
        target_filters = []

    # Cache parsed entries per file: list of (kind_token, value, attrs_set)
    file_cache: Dict[str, List[Tuple[str, str, Set[str]]]] = {}

    def _load_file(name: str, stack: Set[str]) -> List[Tuple[str, str, Set[str]]]:
        if name in file_cache:
            return file_cache[name]
        if name in stack:
            return []
        fpath = dlc_data_dir / name
        if not fpath.is_file():
            raise FileNotFoundError(f"v2fly DLC target not found: {name}")

        stack.add(name)
        entries: List[Tuple[str, str, Set[str]]] = []
        for raw_line in fpath.read_text(encoding="utf-8").splitlines():
            # Remove comments
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            tokens = line.split()
            if not tokens:
                continue
            head = tokens[0]
            attr_tokens = [tok[1:].lower() for tok in tokens[1:] if tok.startswith("@") and len(tok) > 1]

            if head.startswith("include:"):
                inc_name = head[len("include:"):].strip().lower()
                inc_entries = _load_file(inc_name, stack)
                if attr_tokens:
                    # Per v2fly spec, `@attr` on an include line FILTERS the included entries
                    # (e.g. `include:starbucks @cn` only imports entries tagged `@cn`;
                    #  `include:alibaba @-!cn` imports entries NOT tagged `@!cn`).
                    for k, v, inc_attrs in inc_entries:
                        if _matches_v2fly_filters(inc_attrs, attr_tokens):
                            entries.append((k, v, set(inc_attrs)))
                else:
                    for k, v, inc_attrs in inc_entries:
                        entries.append((k, v, set(inc_attrs)))
                continue

            attrs = set(attr_tokens)
            if head.startswith("regexp:"):
                entries.append(("regexp", head[len("regexp:"):], attrs))
            elif head.startswith("full:"):
                entries.append(("full", head[len("full:"):], attrs))
            elif head.startswith("keyword:"):
                entries.append(("keyword", head[len("keyword:"):], attrs))
            elif head.startswith("domain:"):
                entries.append(("domain", head[len("domain:"):], attrs))
            else:
                entries.append(("domain", head, attrs))

        stack.remove(name)
        file_cache[name] = entries
        return entries

    all_entries = _load_file(base_name, set())
    rules: Set[RuleItem] = set()
    skipped_regex = 0
    skipped_unsupported = 0

    for k, v, attrs in all_entries:
        if target_filters and not _matches_v2fly_filters(attrs, target_filters):
            continue

        if k == "regexp":
            skipped_regex += 1
            continue
        elif k == "full":
            item = _make_item(RULE_DOMAIN, v, allowed)
        elif k == "keyword":
            item = _make_item(RULE_DOMAIN_KEYWORD, v, allowed)
        else:
            item = _make_item(RULE_DOMAIN_SUFFIX, v, allowed)

        if item:
            rules.add(item)
        else:
            skipped_unsupported += 1

    return rules, skipped_regex, skipped_unsupported

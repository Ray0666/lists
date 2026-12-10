from __future__ import annotations

import ipaddress
from typing import Iterable, List, Set

from .models import (
    KIND_ORDER,
    RULE_DOMAIN,
    RULE_DOMAIN_KEYWORD,
    RULE_DOMAIN_SUFFIX,
    RULE_DOMAIN_WILDCARD,
    RULE_IP_ASN,
    RULE_IP_CIDR,
    RULE_IP_CIDR6,
    RuleItem,
)


def _is_covered_by_suffix(domain: str, suffix_set: Set[str], include_exact: bool) -> bool:
    """Return True if `domain` is covered by any parent suffix in `suffix_set`."""
    if include_exact and domain in suffix_set:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[i:])
        if parent in suffix_set:
            return True
    return False


def optimize_rules(
    rules: Iterable[RuleItem],
    excludes: Iterable[RuleItem] = (),
) -> List[RuleItem]:
    """Deduplicate, apply exclusions, eliminate redundant subdomains, and collapse CIDRs."""
    exclude_set = set(excludes)
    excluded_suffixes = {
        r.value for r in exclude_set if r.kind == RULE_DOMAIN_SUFFIX
    }

    filtered: Set[RuleItem] = set()
    for item in rules:
        if item in exclude_set:
            continue
        # If an exclusion specifies DOMAIN-SUFFIX,foo.com, also drop sub.foo.com
        if item.kind in (RULE_DOMAIN, RULE_DOMAIN_SUFFIX) and excluded_suffixes:
            if _is_covered_by_suffix(item.value, excluded_suffixes, include_exact=True):
                continue
        filtered.add(item)

    # 1. Domain suffix deduplication (drop `sub.example.com` if `example.com` is already a suffix)
    raw_suffixes = {r.value for r in filtered if r.kind == RULE_DOMAIN_SUFFIX}
    minimal_suffixes: Set[str] = set()
    for d in sorted(raw_suffixes, key=lambda x: (x.count("."), x)):
        if not _is_covered_by_suffix(d, minimal_suffixes, include_exact=False):
            minimal_suffixes.add(d)

    # 2. Exact DOMAIN deduplication (drop if already covered by a suffix)
    minimal_domains: Set[str] = set()
    for r in filtered:
        if r.kind == RULE_DOMAIN:
            if not _is_covered_by_suffix(r.value, minimal_suffixes, include_exact=True):
                minimal_domains.add(r.value)

    # 3. Keywords and wildcards (deduplicated)
    keywords = {r.value for r in filtered if r.kind == RULE_DOMAIN_KEYWORD}
    wildcards = {r.value for r in filtered if r.kind == RULE_DOMAIN_WILDCARD}

    # 4. Collapse IPv4 & IPv6 CIDRs cleanly using stdlib ipaddress
    v4_nets = [
        ipaddress.IPv4Network(r.value, strict=False)
        for r in filtered
        if r.kind == RULE_IP_CIDR
    ]
    v6_nets = [
        ipaddress.IPv6Network(r.value, strict=False)
        for r in filtered
        if r.kind == RULE_IP_CIDR6
    ]
    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
    collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []

    asns = sorted({r.value for r in filtered if r.kind == RULE_IP_ASN}, key=int)

    result: List[RuleItem] = []
    result.extend(RuleItem(RULE_DOMAIN, d) for d in sorted(minimal_domains))
    result.extend(RuleItem(RULE_DOMAIN_SUFFIX, d) for d in sorted(minimal_suffixes))
    result.extend(RuleItem(RULE_DOMAIN_KEYWORD, k) for k in sorted(keywords))
    result.extend(RuleItem(RULE_DOMAIN_WILDCARD, w) for w in sorted(wildcards))
    result.extend(RuleItem(RULE_IP_CIDR, str(n)) for n in collapsed_v4)
    result.extend(RuleItem(RULE_IP_CIDR6, str(n)) for n in collapsed_v6)
    result.extend(RuleItem(RULE_IP_ASN, a) for a in asns)

    result.sort(key=lambda r: (KIND_ORDER.get(r.kind, 99), r.value))
    return result

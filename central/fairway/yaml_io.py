"""YAML configuration seed loader, validator, and Kubernetes CRD exporter/importer."""

from collections.abc import Mapping
import ipaddress
import json
import logging
import os
import re
try:
    import re._parser as _re_parser  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    import sre_parse as _re_parser  # type: ignore[no-redef]
import secrets
import time
from typing import Any
import urllib.parse

from sqlalchemy import case, delete, or_, select, text
import yaml

logger = logging.getLogger(__name__)

from .cache import CF_AUTO_NOTE
from .config import allow_private_feeds_enabled
from .feeds import (
    VALID_FEED_FORMATS,
    VALID_FEED_KINDS,
    _is_disallowed_feed_ip,
    _url_origin,
    parse_auth_header,
    parse_geo_tokens,
)
from .models import Allowlist, Blocklist, Node, PowPolicy, Scenario, Setting, URLRule
from .node_config import (
    dump_node_config_json,
    get_fleet_engine_config,
    normalize_node_config,
    parse_node_config_json,
)

CRD_API_VERSION = "fairway.io/v1alpha1"
VALID_CRD_API_VERSIONS = {"fairway.io/v1alpha1", "fairway.io/v1"}
VALID_CRD_KINDS = {
    "FairwayURLRule",
    "FairwayScenario",
    "FairwayBlocklist",
    "FairwayPowPolicy",
    "FairwayPowConfig",
    "FairwayAllowlist",
    "FairwayEngineConfig",
    "FairwayRuleSet",
    "List",
}


def _val(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


VALID_TARGETS = {
    "path",
    "query",
    "path_and_query",
    "user_agent",
    "header",
    "http_version",
    "content_length",
    "cookie",
}
VALID_MATCH_TYPES = {"prefix", "contains_ci", "exact", "regex", "missing"}
VALID_RULE_ACTIONS = {
    "allow",
    "instant_ban",
    "block_and_count",
    "block",
    "challenge",
    "log_only",
}
VALID_BLOCKLIST_ACTIONS = {"ban", "challenge"}
VALID_SCENARIO_ACTIONS = {"ban", "challenge", "log_only"}
VALID_SCENARIO_KINDS = {
    "404_probing",
    "auth_bruteforce",
    "crawl_non_statics",
    "rate_flood",
    "5xx_abuse",
    "pow_abuse",
    "custom",
}
VALID_SCENARIO_GROUP_BYS = {"ip", "subnet", "asn", "ip_host", "subnet_host"}
VALID_SCENARIO_METRICS = {
    "count",
    "distinct_paths",
    "distinct_ips",
    "distinct_uas",
    "distinct_queries",
    "ratio",
}
VALID_HTTP_METHODS = {
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "TRACE",
    "CONNECT",
}
VALID_ALLOWLIST_KINDS = {"allow", "trusted_proxy"}
VALID_CONFIG_SYNC_MODES = {"seed", "merge", "reconcile"}
VALID_POW_MODES = {"auto", "interactive"}
DEFAULT_POW_EXEMPT_PATHS = ["/robots.txt", "/favicon.ico", "/.well-known/", "/healthz"]

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
ASN_TOKEN_RE = re.compile(r"^(?:AS)?([1-9][0-9]{0,9})$", re.IGNORECASE)
CONTENT_LENGTH_PAT_RE = re.compile(r"^(>=|<=|>|<|=)?\s*([0-9]+)$")
STATUS_CLASS_RE = re.compile(r"^[1-5]xx$", re.IGNORECASE)
STATUS_RANGE_RE = re.compile(r"^([1-5][0-9]{2})-([1-5][0-9]{2})$")


def _k8s_dns_name(raw_id: str, fallback: str = "resource") -> str:
    """Convert an arbitrary Fairway ID into a valid RFC-1123 DNS subdomain name."""
    slug = re.sub(r"[^a-z0-9.-]+", "-", str(raw_id or "").strip().lower()).strip("-.")
    if not slug:
        slug = fallback
    return slug[:253]


def _crd_metadata(
    raw_id: str,
    *,
    labels: dict[str, str] | None = None,
    annotations: dict[str, str] | None = None,
) -> dict[str, Any]:
    dns_name = _k8s_dns_name(raw_id)
    meta: dict[str, Any] = {"name": dns_name}
    clean_labels = {k: str(v) for k, v in (labels or {}).items() if v is not None and str(v) != ""}
    if clean_labels:
        meta["labels"] = clean_labels
    clean_ann = {k: str(v) for k, v in (annotations or {}).items() if v is not None and str(v) != ""}
    if str(raw_id) != dns_name and "fairway.io/id" not in clean_ann:
        clean_ann["fairway.io/id"] = str(raw_id)
    if clean_ann:
        meta["annotations"] = clean_ann
    return meta


_CAMEL_TO_SNAKE_MAP = {
    "displayName": "name",
    "matchType": "match_type",
    "headerName": "header_name",
    "includeHosts": "include_hosts",
    "excludeHosts": "exclude_hosts",
    "includePaths": "include_paths",
    "excludePaths": "exclude_paths",
    "includeCountries": "include_countries",
    "excludeCountries": "exclude_countries",
    "includeAsns": "include_asns",
    "excludeAsns": "exclude_asns",
    "includeCidrs": "include_cidrs",
    "excludeCidrs": "exclude_cidrs",
    "blockStatus": "block_status",
    "challengeDifficulty": "challenge_difficulty",
    "rateLimitRequests": "rate_limit_requests",
    "rateLimitWindowSec": "rate_limit_window_sec",
    "countThreshold": "count_threshold",
    "countWindowSec": "count_window_sec",
    "banDurationSec": "ban_duration_sec",
    "expiresAt": "expires_at",
    "dryRun": "dry_run",
    "groupBy": "group_by",
    "windowSec": "window_sec",
    "distinctPaths": "distinct_paths",
    "ignoreStaticAssets": "ignore_static_assets",
    "cooldownSec": "cooldown_sec",
    "pathRegex": "path_regex",
    "queryRegex": "query_regex",
    "uaPatterns": "ua_patterns",
    "excludeUaPatterns": "exclude_ua_patterns",
    "minLatencyMs": "min_latency_ms",
    "eventActions": "event_actions",
    "ruleIds": "rule_ids",
    "ratioThreshold": "ratio_threshold",
    "authHeader": "auth_header",
    "refreshMinutes": "refresh_minutes",
    "minScore": "min_score",
    "exemptPaths": "exempt_paths",
    "exemptUserAgents": "exempt_user_agents",
    "exemptStaticAssets": "exempt_static_assets",
    "defaultDifficulty": "default_difficulty",
    "defaultMode": "default_mode",
    "cookieTtlSec": "cookie_ttl_sec",
    "challengeTtlSec": "challenge_ttl_sec",
    "pageTitle": "page_title",
    "pageSubtitle": "page_subtitle",
    "urlRules": "url_rules",
    "powPolicies": "pow_policies",
}

_SNAKE_TO_CAMEL_MATCH_MAP = {
    "statuses": "statuses",
    "methods": "methods",
    "include_paths": "includePaths",
    "exclude_paths": "excludePaths",
    "path_regex": "pathRegex",
    "query_regex": "queryRegex",
    "ua_patterns": "uaPatterns",
    "exclude_ua_patterns": "excludeUaPatterns",
    "min_latency_ms": "minLatencyMs",
    "event_actions": "eventActions",
    "rule_ids": "ruleIds",
    "ratio_threshold": "ratioThreshold",
    "numerator": "numerator",
}


def _normalize_mapping_keys(d: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        nk = _CAMEL_TO_SNAKE_MAP.get(str(k), str(k))
        if isinstance(v, Mapping):
            out[nk] = _normalize_mapping_keys(v)
        elif isinstance(v, list):
            out[nk] = [
                _normalize_mapping_keys(item) if isinstance(item, Mapping) else item
                for item in v
            ]
        else:
            out[nk] = v
    return out


def _match_dict_to_camel(m: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in m.items():
        if v in (None, "", [], {}):
            continue
        ck = _SNAKE_TO_CAMEL_MATCH_MAP.get(str(k), str(k))
        if k == "numerator" and isinstance(v, Mapping):
            sub = _match_dict_to_camel(v)
            if sub:
                out[ck] = sub
        else:
            out[ck] = v
    return out


def normalize_country_codes(items: list[Any], *, ctx: str = "countries") -> list[str]:
    out: list[str] = []
    for raw in items:
        tok = str(raw).strip().upper()
        if not tok:
            continue
        if not COUNTRY_CODE_RE.match(tok):
            raise ValueError(f"{ctx}: invalid ISO-2 country code '{raw}' (expected e.g. AU, US)")
        if tok not in out:
            out.append(tok)
    return out


def normalize_asns(items: list[Any], *, ctx: str = "asns") -> list[str]:
    out: list[str] = []
    for raw in items:
        tok = str(raw).strip().upper()
        if not tok:
            continue
        m = ASN_TOKEN_RE.match(tok)
        if not m:
            raise ValueError(f"{ctx}: invalid ASN '{raw}' (expected e.g. AS14061 or 14061)")
        norm = f"AS{m.group(1)}"
        if norm not in out:
            out.append(norm)
    return out


def normalize_cidrs(items: list[Any], *, ctx: str = "cidrs") -> list[str]:
    out: list[str] = []
    for raw in items:
        tok = str(raw).strip()
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError as exc:
            raise ValueError(f"{ctx}: invalid IP/CIDR '{raw}'") from exc
        norm = str(net)
        if norm not in out:
            out.append(norm)
    return out


def validate_content_length_pattern(pat: str) -> str:
    m = CONTENT_LENGTH_PAT_RE.match(pat.strip())
    if not m:
        raise ValueError(
            f"Invalid content_length pattern '{pat}' (expected e.g. '>1048576', '>=0', '=0')"
        )
    op = m.group(1) or ">="
    return f"{op}{int(m.group(2))}"


def _split_seed_paths(seed_path: str) -> list[str]:
    """Split a colon-separated path string into ordered non-empty path segments."""
    if not seed_path:
        return []
    return [seg.strip() for seg in str(seed_path).split(":") if seg.strip()]


MAX_REGEX_PATTERN_LEN = 2048
MAX_YAML_ALIASES = 100
MAX_YAML_DEPTH = 32


class _BoundedSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that defends against Billion Laughs alias bombs and excessive nesting."""

    def __init__(self, stream):
        super().__init__(stream)
        self._alias_count = 0
        self._depth = 0

    def compose_node(self, parent, index):
        self._depth += 1
        if self._depth > MAX_YAML_DEPTH:
            raise ValueError(f"YAML nesting depth exceeds limit ({MAX_YAML_DEPTH})")
        try:
            if self.check_event(yaml.AliasEvent):
                self._alias_count += 1
                if self._alias_count > MAX_YAML_ALIASES:
                    raise ValueError(
                        f"YAML alias expansion limit exceeded (max {MAX_YAML_ALIASES})"
                    )
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def _safe_load_all_bounded(yaml_text: str) -> list[Any]:
    return list(yaml.load_all(yaml_text, Loader=_BoundedSafeLoader))


def _subpattern_has_unbounded_any(seq: Any) -> bool:
    for op, av in seq:
        op_name = str(op)
        if op_name == "ANY":
            return True
        if op_name in ("MAX_REPEAT", "MIN_REPEAT"):
            if _subpattern_has_unbounded_any(av[2]):
                return True
        elif op_name == "SUBPATTERN":
            if _subpattern_has_unbounded_any(av[3]):
                return True
        elif op_name == "BRANCH":
            if any(_subpattern_has_unbounded_any(b) for b in av[1]):
                return True
    return False


def _seq_has_disjoint_literal_delimiter(seq: Any) -> bool:
    """Return True if seq starts with a fixed non-empty literal separator (e.g. `,` in `(?:,\\s*\\d*-\\d*){10,}`)
    and does not contain `.` (ANY) inside an inner repeat, preventing cross-iteration ambiguity."""
    if len(seq) < 2:
        return False
    first_op, first_av = seq[0]
    if str(first_op) != "LITERAL":
        return False
    if _subpattern_has_unbounded_any(seq[1:]):
        return False
    sep_char = chr(int(first_av))
    # Verify no inner repeat can match sep_char
    for op, av in seq[1:]:
        op_name = str(op)
        if op_name in ("MAX_REPEAT", "MIN_REPEAT"):
            sub_items = list(av[2])
            if len(sub_items) != 1:
                return False
            so, sa = sub_items[0]
            so_name = str(so)
            if so_name == "IN":
                if any(str(io) == "NEGATE" for io, _ in sa):
                    return False
                for io, ia in sa:
                    io_name = str(io)
                    if io_name == "LITERAL" and chr(int(ia)) == sep_char:
                        return False
                    if io_name == "RANGE" and ia[0] <= ord(sep_char) <= ia[1]:
                        return False
                    if io_name == "CATEGORY":
                        cat = str(ia)
                        if "NOT_" in cat:
                            return False
                        if "DIGIT" in cat and sep_char.isdigit():
                            return False
                        if "SPACE" in cat and sep_char.isspace():
                            return False
                        if "WORD" in cat and (sep_char.isalnum() or sep_char == "_"):
                            return False
            elif so_name == "LITERAL":
                if chr(int(sa)) == sep_char:
                    return False
            else:
                return False
    return True


def _check_regex_redos_ast(parsed: Any, *, in_repeat: bool = False) -> None:
    """Reject nested or overlapping quantifiers that trigger catastrophic backtracking in Python's re."""
    for op, av in parsed:
        op_name = str(op)
        if op_name in ("MAX_REPEAT", "MIN_REPEAT"):
            _min_r, max_r, sub = av
            is_unbounded_or_multi = (max_r == _re_parser.MAXREPEAT) or (int(max_r) > 1)
            if in_repeat and is_unbounded_or_multi:
                raise ValueError(
                    "Regex pattern contains nested quantifiers susceptible to catastrophic backtracking (ReDoS)"
                )
            sub_list = list(sub)
            seq_to_check = (
                list(sub_list[0][1][3])
                if len(sub_list) == 1 and str(sub_list[0][0]) == "SUBPATTERN"
                else sub_list
            )
            # Allow linear delimiter-separated groups like `(?:,\s*\d*-\d*){10,}` where a leading literal
            # delimiter cannot be matched by any inner quantifier.
            if is_unbounded_or_multi and _seq_has_disjoint_literal_delimiter(seq_to_check):
                continue
            _check_regex_redos_ast(sub, in_repeat=in_repeat or is_unbounded_or_multi)
        elif op_name == "SUBPATTERN":
            _check_regex_redos_ast(av[3], in_repeat=in_repeat)
        elif op_name == "BRANCH":
            for branch in av[1]:
                _check_regex_redos_ast(branch, in_repeat=in_repeat)


def validate_re2_regex(pattern: str) -> None:
    """Validate regex syntax, reject PCRE features unsupported by Go RE2, and guard against ReDoS."""
    if len(pattern) > MAX_REGEX_PATTERN_LEN:
        raise ValueError(
            f"Regex pattern exceeds maximum length ({MAX_REGEX_PATTERN_LEN} chars)"
        )
    re.compile(pattern)
    try:
        parsed_ast = _re_parser.parse(pattern)
    except Exception:
        parsed_ast = None
    if parsed_ast is not None:
        _check_regex_redos_ast(parsed_ast)

    i = 0
    n = len(pattern)
    in_class = False
    class_start = -1
    prev_unescaped = ""

    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 < n:
                nxt = pattern[i + 1]
                if not in_class and "1" <= nxt <= "9":
                    raise ValueError(
                        f"Regex pattern is not RE2-compatible (backreference \\{nxt} unsupported): {pattern}"
                    )
                i += 2
                prev_unescaped = ""
                continue
            i += 1
            prev_unescaped = ""
            continue

        if in_class:
            if c == "]" and i > class_start:
                in_class = False
            i += 1
            prev_unescaped = ""
            continue

        if c == "[":
            in_class = True
            class_start = i + 1
            if class_start < n and pattern[class_start] == "^":
                class_start += 1
            i += 1
            prev_unescaped = ""
            continue

        if c == "(" and i + 1 < n and pattern[i + 1] == "?":
            rest = pattern[i + 2 :]
            if rest.startswith(("=", "!", "<=", "<!")):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (lookahead/lookbehind unsupported): {pattern}"
                )
            if rest.startswith("P="):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (named backreference unsupported): {pattern}"
                )
            if rest.startswith(">"):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (atomic group unsupported): {pattern}"
                )
            if rest.startswith("("):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (conditional expression unsupported): {pattern}"
                )

        if c == "+" and prev_unescaped in ("*", "+", "?", "}"):
            raise ValueError(
                f"Regex pattern is not RE2-compatible (possessive quantifier '{prev_unescaped}+' unsupported): {pattern}"
            )

        if c == "?" and prev_unescaped == "(":
            prev_unescaped = ""
        else:
            prev_unescaped = c
        i += 1


def _validate_and_normalize_match_dict(
    raw_match: Any, *, ctx: str, allow_numerator: bool = True
) -> dict[str, Any]:
    if raw_match is None or raw_match == {}:
        return {}
    if not isinstance(raw_match, Mapping):
        raise ValueError(f"{ctx}: match must be a mapping")
    m = _normalize_mapping_keys(raw_match)
    out: dict[str, Any] = {}

    if "statuses" in m and m["statuses"] is not None:
        if not isinstance(m["statuses"], list):
            raise ValueError(f"{ctx}: match.statuses must be a list")
        norm_statuses: list[int | str] = []
        for s in m["statuses"]:
            if isinstance(s, bool):
                raise ValueError(f"{ctx}: invalid status '{s}'")
            if isinstance(s, int):
                if s < 100 or s > 599:
                    raise ValueError(f"{ctx}: status {s} must be 100..599")
                norm_statuses.append(s)
            else:
                st = str(s).strip()
                if st.isdigit():
                    code = int(st)
                    if code < 100 or code > 599:
                        raise ValueError(f"{ctx}: status {code} must be 100..599")
                    norm_statuses.append(code)
                elif STATUS_CLASS_RE.match(st):
                    norm_statuses.append(st.lower())
                else:
                    rm = STATUS_RANGE_RE.match(st)
                    if not rm or int(rm.group(1)) > int(rm.group(2)):
                        raise ValueError(
                            f"{ctx}: invalid status filter '{s}' (expected 401, '4xx', or '500-599')"
                        )
                    norm_statuses.append(st)
        if norm_statuses:
            out["statuses"] = norm_statuses

    if "methods" in m and m["methods"] is not None:
        if not isinstance(m["methods"], list):
            raise ValueError(f"{ctx}: match.methods must be a list")
        methods = []
        for meth in m["methods"]:
            up = str(meth).strip().upper()
            if up not in VALID_HTTP_METHODS:
                raise ValueError(f"{ctx}: invalid HTTP method '{meth}'")
            if up not in methods:
                methods.append(up)
        if methods:
            out["methods"] = methods

    for lf in ("include_paths", "exclude_paths", "ua_patterns", "exclude_ua_patterns", "event_actions", "rule_ids"):
        if lf in m and m[lf] is not None:
            if not isinstance(m[lf], list):
                raise ValueError(f"{ctx}: match.{lf} must be a list")
            if lf == "ua_patterns":
                vals = [str(x) for x in m[lf]]
            elif lf == "event_actions":
                vals = [str(x).strip().lower() for x in m[lf] if str(x).strip()]
            else:
                vals = [str(x).strip() for x in m[lf] if str(x).strip()]
            if vals:
                out[lf] = vals

    for rf in ("path_regex", "query_regex"):
        if rf in m and m[rf]:
            pat = str(m[rf]).strip()
            validate_re2_regex(pat)
            out[rf] = pat

    if "min_latency_ms" in m and m["min_latency_ms"] is not None:
        lat = int(m["min_latency_ms"])
        if lat < 0:
            raise ValueError(f"{ctx}: match.min_latency_ms must be >= 0")
        if lat > 0:
            out["min_latency_ms"] = lat

    if allow_numerator and "ratio_threshold" in m and m["ratio_threshold"] is not None:
        rt = float(m["ratio_threshold"])
        if rt <= 0.0 or rt > 1.0:
            raise ValueError(f"{ctx}: match.ratio_threshold must be > 0 and <= 1.0")
        out["ratio_threshold"] = rt

    if allow_numerator and "numerator" in m and m["numerator"] is not None:
        num = _validate_and_normalize_match_dict(
            m["numerator"], ctx=f"{ctx}.numerator", allow_numerator=False
        )
        if num:
            out["numerator"] = num

    return out


def _extract_crd_id_and_name(
    meta: Mapping[str, Any], spec: Mapping[str, Any], *, default_name: str = ""
) -> tuple[str, str]:
    annotations = meta.get("annotations") if isinstance(meta.get("annotations"), Mapping) else {}
    raw_id = (
        str(annotations.get("fairway.io/id") or "").strip()
        or str(spec.get("id") or "").strip()
        or str(meta.get("name") or "").strip()
    )
    display_name = (
        str(spec.get("name") or "").strip()
        or str(annotations.get("fairway.io/display-name") or "").strip()
        or str(meta.get("name") or "").strip()
        or default_name
    )
    return raw_id, display_name


def _crd_item_to_internal(doc: Mapping[str, Any], acc: dict[str, Any]) -> None:
    api_ver = str(doc.get("apiVersion") or "").strip()
    kind = str(doc.get("kind") or "").strip()
    if kind not in VALID_CRD_KINDS:
        raise ValueError(f"Unsupported Kubernetes resource kind: {kind!r}")
    if kind == "List":
        items = doc.get("items") or []
        if not isinstance(items, list):
            raise ValueError("Kubernetes List 'items' must be a list")
        for item in items:
            if not isinstance(item, Mapping):
                raise ValueError("Each item in List must be a mapping")
            _crd_item_to_internal(item, acc)
        return

    if api_ver not in VALID_CRD_API_VERSIONS:
        raise ValueError(
            f"Unsupported apiVersion {api_ver!r} for {kind}; expected one of {sorted(VALID_CRD_API_VERSIONS)}"
        )

    meta = doc.get("metadata") if isinstance(doc.get("metadata"), Mapping) else {}
    labels = meta.get("labels") if isinstance(meta.get("labels"), Mapping) else {}
    annotations = meta.get("annotations") if isinstance(meta.get("annotations"), Mapping) else {}
    raw_spec = doc.get("spec")
    if not isinstance(raw_spec, Mapping):
        raise ValueError(f"{kind} requires a 'spec' mapping")
    spec = _normalize_mapping_keys(raw_spec)

    if kind == "FairwayURLRule":
        rid, display = _extract_crd_id_and_name(meta, spec)
        spec["id"] = rid
        spec["name"] = display
        if "category" not in spec and labels.get("fairway.io/category"):
            spec["category"] = str(labels["fairway.io/category"]).strip()
        acc["url_rules"].append(spec)
    elif kind == "FairwayScenario":
        sid, display = _extract_crd_id_and_name(meta, spec)
        spec["id"] = sid
        spec["name"] = display
        if "category" not in spec and labels.get("fairway.io/category"):
            spec["category"] = str(labels["fairway.io/category"]).strip()
        acc["scenarios"].append(spec)
    elif kind == "FairwayBlocklist":
        bid, display = _extract_crd_id_and_name(meta, spec)
        spec["id"] = bid
        spec["name"] = display
        if "category" not in spec and labels.get("fairway.io/category"):
            spec["category"] = str(labels["fairway.io/category"]).strip()
        if "description" not in spec and annotations.get("fairway.io/description"):
            spec["description"] = str(annotations["fairway.io/description"]).strip()
        acc["blocklists"].append(spec)
    elif kind == "FairwayPowPolicy":
        pid, display = _extract_crd_id_and_name(meta, spec)
        spec["id"] = pid
        spec["name"] = display
        acc["pow_policies"].append(spec)
    elif kind == "FairwayPowConfig":
        acc["pow"] = spec
    elif kind == "FairwayAllowlist":
        if "note" not in spec and annotations.get("fairway.io/note"):
            spec["note"] = str(annotations["fairway.io/note"]).strip()
        acc["allowlists"].append(spec)
    elif kind == "FairwayEngineConfig":
        node_name = str(spec.get("node_name") or spec.get("nodeName") or "").strip()
        meta_name = str(meta.get("name") or "").strip()
        scope_val = str(spec.get("scope") or "").strip().lower()
        cfg_obj = spec.get("config") if isinstance(spec.get("config"), Mapping) else spec
        if scope_val == "fleet" or (not node_name and meta_name in ("", "default", "fleet")):
            acc["fleet_engine_config"] = dict(cfg_obj)
        else:
            acc["node_configs"].append(
                {
                    "node_name": node_name or meta_name,
                    "description": str(spec.get("description") or annotations.get("fairway.io/description") or "").strip(),
                    "config": dict(cfg_obj),
                }
            )
    elif kind == "FairwayRuleSet":
        meta_out: dict[str, Any] = {}
        pack_name = (
            str(annotations.get("fairway.io/display-name") or "").strip()
            or str(spec.get("name") or "").strip()
            or str(meta.get("name") or "").strip()
        )
        if pack_name:
            meta_out["name"] = pack_name
        if annotations.get("fairway.io/description"):
            meta_out["description"] = str(annotations["fairway.io/description"]).strip()
        elif spec.get("description"):
            meta_out["description"] = str(spec["description"]).strip()
        if labels.get("fairway.io/category"):
            meta_out["category"] = str(labels["fairway.io/category"]).strip()
        elif spec.get("category"):
            meta_out["category"] = str(spec["category"]).strip()
        if meta_out:
            acc["meta"] = meta_out

        def _unwrap_embedded(item: Any, default_kind: str) -> dict[str, Any]:
            if not isinstance(item, Mapping):
                raise ValueError(f"Embedded item in FairwayRuleSet must be a mapping")
            if "spec" in item and ("kind" in item or "metadata" in item):
                sub_acc = _empty_internal_doc()
                embedded = dict(item)
                embedded.setdefault("apiVersion", api_ver or CRD_API_VERSION)
                embedded.setdefault("kind", default_kind)
                _crd_item_to_internal(embedded, sub_acc)
                sec_key = {
                    "FairwayURLRule": "url_rules",
                    "FairwayScenario": "scenarios",
                    "FairwayBlocklist": "blocklists",
                    "FairwayPowPolicy": "pow_policies",
                    "FairwayAllowlist": "allowlists",
                }[default_kind]
                return sub_acc[sec_key][0]
            return _normalize_mapping_keys(item)

        for r in spec.get("url_rules") or []:
            acc["url_rules"].append(_unwrap_embedded(r, "FairwayURLRule"))
        for s in spec.get("scenarios") or []:
            acc["scenarios"].append(_unwrap_embedded(s, "FairwayScenario"))
        for b in spec.get("blocklists") or []:
            acc["blocklists"].append(_unwrap_embedded(b, "FairwayBlocklist"))
        for p in spec.get("pow_policies") or []:
            acc["pow_policies"].append(_unwrap_embedded(p, "FairwayPowPolicy"))
        for a in spec.get("allowlists") or []:
            acc["allowlists"].append(_unwrap_embedded(a, "FairwayAllowlist"))
        if isinstance(spec.get("pow"), Mapping):
            acc["pow"] = dict(spec["pow"])


def _empty_internal_doc() -> dict[str, Any]:
    return {
        "version": 1,
        "blocklists": [],
        "url_rules": [],
        "scenarios": [],
        "pow_policies": [],
        "allowlists": [],
        "node_configs": [],
    }


def _is_crd_doc(doc: Any) -> bool:
    if not isinstance(doc, Mapping):
        return False
    return ("apiVersion" in doc) or (str(doc.get("kind") or "").strip() in VALID_CRD_KINDS)


def _merge_docs_to_internal(docs: list[Any]) -> dict[str, Any]:
    """Normalize single/multi-document Kubernetes CRD YAML or legacy version: 1 YAML."""
    acc = _empty_internal_doc()
    non_empty = [d for d in docs if d is not None]
    if not non_empty:
        raise ValueError("YAML document is empty")

    for doc in non_empty:
        if not isinstance(doc, Mapping):
            raise ValueError("Each YAML document must be a mapping")
        if _is_crd_doc(doc):
            _crd_item_to_internal(doc, acc)
        else:
            version = doc.get("version", 1)
            if version != 1:
                raise ValueError(f"Unsupported YAML config version: {version}")
            norm = _normalize_mapping_keys(doc)
            if isinstance(norm.get("meta"), Mapping):
                acc["meta"] = dict(norm["meta"])
            for sec in ("blocklists", "url_rules", "scenarios", "pow_policies", "allowlists"):
                vals = norm.get(sec)
                if vals is None:
                    continue
                if not isinstance(vals, list):
                    raise ValueError(f"{sec} must be a list")
                acc[sec].extend(vals)
            if "pow" in norm and norm["pow"] is not None:
                acc["pow"] = norm["pow"]

    return acc


def load_and_validate_yaml(yaml_text: str) -> dict[str, Any]:
    """Parse single- or multi-document YAML (CRD or legacy v1) and validate all fields."""
    docs = _safe_load_all_bounded(yaml_text)
    merged = _merge_docs_to_internal(docs)
    return _validate_data(merged)


def _validate_data(data: Any) -> dict:
    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping")
    if _is_crd_doc(data):
        data = _merge_docs_to_internal([data])
    else:
        version = data.get("version", 1)
        if version != 1:
            raise ValueError(f"Unsupported YAML config version: {version}")
        data = _normalize_mapping_keys(data)

    for bl in data.get("blocklists", []):
        if not isinstance(bl, dict) or not bl.get("id") or not bl.get("name") or not bl.get("url"):
            raise ValueError("Each blocklist must include id, name, and url")
        kind = str(bl.get("kind", "http")).strip().lower()
        if kind not in VALID_FEED_KINDS:
            raise ValueError(f"Invalid blocklist kind: {kind}")
        fmt = str(bl.get("format", "lines")).strip().lower()
        if fmt not in VALID_FEED_FORMATS:
            raise ValueError(f"Invalid blocklist format: {fmt}")
        url_val = str(bl["url"]).strip()
        if kind == "http":
            parsed_url = urllib.parse.urlparse(url_val)
            if (parsed_url.scheme or "").lower() not in ("http", "https") or not parsed_url.hostname:
                raise ValueError(f"Blocklist {bl.get('id')} URL must start with http:// or https:// and include a hostname")
            if not allow_private_feeds_enabled():
                try:
                    lit_ip = ipaddress.ip_address(parsed_url.hostname.split("%", 1)[0])
                except ValueError:
                    lit_ip = None
                if lit_ip is not None and _is_disallowed_feed_ip(lit_ip):
                    raise ValueError(
                        f"Blocklist {bl.get('id')} URL targets disallowed non-public IP ({lit_ip})"
                    )
        else:
            parse_geo_tokens(kind, url_val)
        auth_hdr = str(bl.get("auth_header", "")).strip()
        if auth_hdr:
            parse_auth_header(auth_hdr)
        bl_action = str(bl.get("action", "ban")).strip().lower()
        if bl_action not in VALID_BLOCKLIST_ACTIONS:
            raise ValueError(f"Invalid blocklist action for {bl.get('id')}: {bl_action}")
        if int(bl.get("refresh_minutes", 60)) < 1:
            raise ValueError(f"Blocklist {bl.get('id')} refresh_minutes must be >= 1")
        if int(bl.get("min_score", 0)) < 0:
            raise ValueError(f"Blocklist {bl.get('id')} min_score must be >= 0")

    for rule in data.get("url_rules", []):
        if not isinstance(rule, dict) or not rule.get("id") or not rule.get("name"):
            raise ValueError("Each url_rule must include id and name")
        rid = rule.get("id")
        target = rule.get("target")
        if target not in VALID_TARGETS:
            raise ValueError(f"Invalid url_rule target: {target}")
        header_name = str(rule.get("header_name", "")).strip()
        if target == "header":
            if not header_name or not HEADER_NAME_RE.match(header_name):
                raise ValueError(
                    f"url_rule {rid} with target='header' requires a valid header_name"
                )
        elif target == "cookie" and header_name and not HEADER_NAME_RE.match(header_name):
            raise ValueError(
                f"url_rule {rid} with target='cookie' has invalid cookie name '{header_name}'"
            )
        mtype = rule.get("match_type")
        if mtype not in VALID_MATCH_TYPES:
            raise ValueError(f"Invalid url_rule match_type: {mtype}")
        if rule.get("action", "instant_ban") not in VALID_RULE_ACTIONS:
            raise ValueError(f"Invalid url_rule action: {rule.get('action')}")
        chal_diff = int(rule.get("challenge_difficulty", 0) or 0)
        if chal_diff < 0 or chal_diff > 8:
            raise ValueError(f"url_rule {rid} challenge_difficulty must be 0..8")
        b_status = int(rule.get("block_status", 0) or 0)
        if b_status != 0 and (b_status < 400 or b_status > 599):
            raise ValueError(f"url_rule {rid} block_status must be 0 or 400..599")
        rl_req = int(rule.get("rate_limit_requests", 0) or 0)
        rl_win = int(rule.get("rate_limit_window_sec", 0) or 0)
        if rl_req < 0 or rl_win < 0 or (rl_req > 0 and rl_win < 1) or (rl_win > 0 and rl_req < 1):
            raise ValueError(
                f"url_rule {rid} rate_limit_requests and rate_limit_window_sec must both be >= 1 when enabled"
            )
        exp_at = int(rule.get("expires_at", 0) or 0)
        if exp_at < 0:
            raise ValueError(f"url_rule {rid} expires_at must be >= 0")
        methods = rule.get("methods", [])
        if not isinstance(methods, list):
            raise ValueError(f"url_rule {rid} methods must be a list")
        for m in methods:
            if str(m).strip().upper() not in VALID_HTTP_METHODS:
                raise ValueError(f"Invalid HTTP method in url_rule {rid}: {m}")
        for lf in (
            "include_hosts",
            "exclude_hosts",
            "include_paths",
            "exclude_paths",
            "include_countries",
            "exclude_countries",
            "include_asns",
            "exclude_asns",
            "include_cidrs",
            "exclude_cidrs",
        ):
            val = rule.get(lf, [])
            if val is not None and not isinstance(val, list):
                raise ValueError(f"url_rule {rid} {lf} must be a list")
        normalize_country_codes(rule.get("include_countries") or [], ctx=f"url_rule {rid}")
        normalize_country_codes(rule.get("exclude_countries") or [], ctx=f"url_rule {rid}")
        normalize_asns(rule.get("include_asns") or [], ctx=f"url_rule {rid}")
        normalize_asns(rule.get("exclude_asns") or [], ctx=f"url_rule {rid}")
        normalize_cidrs(rule.get("include_cidrs") or [], ctx=f"url_rule {rid}")
        normalize_cidrs(rule.get("exclude_cidrs") or [], ctx=f"url_rule {rid}")

        patterns = rule.get("patterns", [])
        if not isinstance(patterns, list):
            raise ValueError(f"url_rule {rid} patterns must be a list")
        if mtype != "missing" and not patterns:
            raise ValueError(f"url_rule {rid} must have a non-empty patterns list")
        if mtype == "regex":
            for p in patterns:
                validate_re2_regex(str(p))
        if target == "content_length" and mtype != "missing":
            for p in patterns:
                validate_content_length_pattern(str(p))

    for sc in data.get("scenarios", []):
        if not isinstance(sc, dict) or not sc.get("id") or not sc.get("name"):
            raise ValueError("Each scenario must include id and name")
        sid = sc.get("id")
        if sc.get("kind") not in VALID_SCENARIO_KINDS:
            raise ValueError(f"Invalid scenario kind: {sc.get('kind')}")
        group_by = str(sc.get("group_by", "ip") or "ip").strip().lower()
        if group_by not in VALID_SCENARIO_GROUP_BYS:
            raise ValueError(f"Invalid scenario group_by for {sid}: {group_by}")
        metric = str(
            sc.get("metric")
            or ("distinct_paths" if sc.get("distinct_paths") else "count")
        ).strip().lower()
        if metric not in VALID_SCENARIO_METRICS:
            raise ValueError(f"Invalid scenario metric for {sid}: {metric}")
        sc_action = str(sc.get("action", "ban")).strip().lower()
        if sc_action not in VALID_SCENARIO_ACTIONS:
            raise ValueError(f"Invalid scenario action for {sid}: {sc_action}")
        sc_diff = int(sc.get("challenge_difficulty", 0) or 0)
        if sc_diff < 0 or sc_diff > 8:
            raise ValueError(f"scenario {sid} challenge_difficulty must be 0..8")
        if int(sc.get("threshold", 10)) < 1:
            raise ValueError(f"scenario {sid} threshold must be >= 1")
        if int(sc.get("window_sec", 60)) < 1:
            raise ValueError(f"scenario {sid} window_sec must be >= 1")
        if int(sc.get("cooldown_sec", 0) or 0) < 0:
            raise ValueError(f"scenario {sid} cooldown_sec must be >= 0")
        if int(sc.get("expires_at", 0) or 0) < 0:
            raise ValueError(f"scenario {sid} expires_at must be >= 0")

        sc_methods = sc.get("methods", [])
        if sc_methods is not None:
            if not isinstance(sc_methods, list):
                raise ValueError(f"scenario {sid} methods must be a list")
            for m in sc_methods:
                if str(m).strip().upper() not in VALID_HTTP_METHODS:
                    raise ValueError(f"Invalid HTTP method in scenario {sid}: {m}")
        for lf in (
            "include_hosts",
            "exclude_hosts",
            "include_paths",
            "exclude_paths",
            "include_countries",
            "exclude_countries",
            "include_asns",
            "exclude_asns",
            "include_cidrs",
            "exclude_cidrs",
        ):
            val = sc.get(lf, [])
            if val is not None and not isinstance(val, list):
                raise ValueError(f"scenario {sid} {lf} must be a list")
        normalize_country_codes(sc.get("include_countries") or [], ctx=f"scenario {sid}")
        normalize_country_codes(sc.get("exclude_countries") or [], ctx=f"scenario {sid}")
        normalize_asns(sc.get("include_asns") or [], ctx=f"scenario {sid}")
        normalize_asns(sc.get("exclude_asns") or [], ctx=f"scenario {sid}")
        normalize_cidrs(sc.get("include_cidrs") or [], ctx=f"scenario {sid}")
        normalize_cidrs(sc.get("exclude_cidrs") or [], ctx=f"scenario {sid}")

        norm_match = _validate_and_normalize_match_dict(
            sc.get("match"), ctx=f"scenario {sid}"
        )
        if metric == "ratio" and not norm_match.get("numerator"):
            raise ValueError(
                f"scenario {sid} with metric='ratio' requires match.numerator"
            )
        sc["match"] = norm_match

    for pol in data.get("pow_policies", []):
        if not isinstance(pol, dict) or not pol.get("id") or not pol.get("name"):
            raise ValueError("Each pow_policy must include id and name")
        p_diff = int(pol.get("difficulty", 4))
        if p_diff < 1 or p_diff > 8:
            raise ValueError(f"pow_policy {pol.get('id')} difficulty must be 1..8")
        p_mode = str(pol.get("mode", "auto") or "auto").strip().lower()
        if p_mode not in VALID_POW_MODES:
            raise ValueError(
                f"pow_policy {pol.get('id')} mode must be one of {sorted(VALID_POW_MODES)}"
            )
        for list_field in ("include_hosts", "exclude_hosts", "exempt_paths", "exempt_user_agents"):
            val = pol.get(list_field, [])
            if val is not None and not isinstance(val, list):
                raise ValueError(f"pow_policy {pol.get('id')} {list_field} must be a list")

    pow_cfg = data.get("pow")
    if pow_cfg is not None:
        if not isinstance(pow_cfg, dict):
            raise ValueError("pow settings must be a mapping")
        if "default_difficulty" in pow_cfg:
            dd = int(pow_cfg["default_difficulty"])
            if dd < 1 or dd > 8:
                raise ValueError("pow.default_difficulty must be 1..8")
        if "default_mode" in pow_cfg:
            dm = str(pow_cfg["default_mode"] or "auto").strip().lower()
            if dm not in VALID_POW_MODES:
                raise ValueError(f"pow.default_mode must be one of {sorted(VALID_POW_MODES)}")
        if "cookie_ttl_sec" in pow_cfg:
            ct = int(pow_cfg["cookie_ttl_sec"])
            if ct < 60 or ct > 30 * 86400:
                raise ValueError("pow.cookie_ttl_sec must be between 60 and 2592000")
        if "challenge_ttl_sec" in pow_cfg:
            cht = int(pow_cfg["challenge_ttl_sec"])
            if cht < 30 or cht > 3600:
                raise ValueError("pow.challenge_ttl_sec must be between 30 and 3600")

    for al in data.get("allowlists", []):
        if not isinstance(al, dict) or not al.get("cidr"):
            raise ValueError("Each allowlist entry must include cidr")
        ipaddress.ip_network(str(al["cidr"]).strip(), strict=False)
        if al.get("kind", "allow") not in VALID_ALLOWLIST_KINDS:
            raise ValueError(f"Invalid allowlist kind: {al.get('kind')}")

    if "fleet_engine_config" in data and data["fleet_engine_config"] is not None:
        data["fleet_engine_config"] = normalize_node_config(
            data["fleet_engine_config"], is_fleet=True
        )

    validated_node_cfgs: list[dict[str, Any]] = []
    for nc in data.get("node_configs", []) or []:
        if not isinstance(nc, dict) or not str(nc.get("node_name") or "").strip():
            raise ValueError("Each node_configs entry must include node_name")
        validated_node_cfgs.append(
            {
                "node_name": str(nc["node_name"]).strip(),
                "description": str(nc.get("description") or "").strip()[:255],
                "config": normalize_node_config(nc.get("config") or {}, is_fleet=False),
            }
        )
    data["node_configs"] = validated_node_cfgs

    return data


def _apply_validated_data(
    db,
    session,
    data: dict,
    active: set[str],
    now: int,
    counts: dict[str, int],
    *,
    existing_bl_auth: dict[str, tuple[str, str]] | None = None,
) -> None:
    """Apply a single validated YAML config mapping inside an open SQLAlchemy transaction."""
    if "blocklists" in active and existing_bl_auth is None:
        existing_bl_auth = {
            r["id"]: (r["url"] or "", r["auth_header"] or "")
            for r in session.execute(
                select(Blocklist.id, Blocklist.url, Blocklist.auth_header)
            ).mappings().all()
        }

    for bl in (data.get("blocklists", []) if "blocklists" in active else []):
        bl_id = str(bl["id"])
        kind = str(bl.get("kind", "http")).strip().lower()
        fmt = str(bl.get("format", "lines")).strip().lower() if kind == "http" else "lines"
        bl_action = str(bl.get("action", "ban")).strip().lower()
        url_val = str(bl["url"]).strip()
        if kind in ("geo_country", "geo_asn"):
            url_val = ",".join(parse_geo_tokens(kind, url_val))
        if kind == "http":
            if "auth_header" in bl:
                auth_hdr = str(bl.get("auth_header") or "").strip()
            else:
                prev_url, prev_auth = (existing_bl_auth or {}).get(bl_id, ("", ""))
                if prev_auth and _url_origin(url_val) == _url_origin(prev_url):
                    auth_hdr = prev_auth
                else:
                    auth_hdr = ""
        else:
            auth_hdr = ""
        stmt = db.upsert(Blocklist).values(
            id=bl_id,
            name=str(bl["name"]).strip(),
            kind=kind,
            url=url_val,
            format=fmt,
            auth_header=auth_hdr,
            action=bl_action,
            enabled=1 if bl.get("enabled", True) else 0,
            refresh_minutes=max(1, int(bl.get("refresh_minutes", 60))),
            min_score=max(0, int(bl.get("min_score", 0))),
        )
        changed = or_(
            Blocklist.url != stmt.excluded.url,
            Blocklist.format != stmt.excluded.format,
            Blocklist.kind != stmt.excluded.kind,
            Blocklist.min_score != stmt.excluded.min_score,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Blocklist.id],
                set_={
                    "name": stmt.excluded.name,
                    "kind": stmt.excluded.kind,
                    "url": stmt.excluded.url,
                    "format": stmt.excluded.format,
                    "auth_header": stmt.excluded.auth_header,
                    "action": stmt.excluded.action,
                    "enabled": stmt.excluded.enabled,
                    "refresh_minutes": stmt.excluded.refresh_minutes,
                    "min_score": stmt.excluded.min_score,
                    "etag": case((changed, ""), else_=Blocklist.etag),
                    "last_modified": case((changed, ""), else_=Blocklist.last_modified),
                },
            )
        )
        counts["blocklists"] += 1

    for rule in (data.get("url_rules", []) if "url_rules" in active else []):
        header_name = (
            str(rule.get("header_name", "")).strip()
            if rule.get("target") in ("header", "cookie")
            else ""
        )
        methods = [
            str(m).strip().upper()
            for m in (rule.get("methods") or [])
            if str(m).strip()
        ]
        include_hosts = [
            str(h).strip().lower()
            for h in (rule.get("include_hosts") or [])
            if str(h).strip()
        ]
        exclude_hosts = [
            str(h).strip().lower()
            for h in (rule.get("exclude_hosts") or [])
            if str(h).strip()
        ]
        include_paths = [
            str(p).strip()
            for p in (rule.get("include_paths") or [])
            if str(p).strip()
        ]
        exclude_paths = [
            str(p).strip()
            for p in (rule.get("exclude_paths") or [])
            if str(p).strip()
        ]
        include_countries = normalize_country_codes(rule.get("include_countries") or [])
        exclude_countries = normalize_country_codes(rule.get("exclude_countries") or [])
        include_asns = normalize_asns(rule.get("include_asns") or [])
        exclude_asns = normalize_asns(rule.get("exclude_asns") or [])
        include_cidrs = normalize_cidrs(rule.get("include_cidrs") or [])
        exclude_cidrs = normalize_cidrs(rule.get("exclude_cidrs") or [])
        patterns = [str(p) for p in (rule.get("patterns") or [])]
        if rule.get("target") == "content_length" and rule.get("match_type") != "missing":
            patterns = [validate_content_length_pattern(p) for p in patterns]
        stmt = db.upsert(URLRule).values(
            id=str(rule["id"]),
            name=str(rule["name"]),
            category=str(rule.get("category", "custom")),
            target=str(rule["target"]),
            header_name=header_name,
            match_type=str(rule["match_type"]),
            negate=1 if rule.get("negate", False) else 0,
            patterns_json=json.dumps(patterns),
            methods_json=json.dumps(methods),
            include_hosts_json=json.dumps(include_hosts),
            exclude_hosts_json=json.dumps(exclude_hosts),
            include_paths_json=json.dumps(include_paths),
            exclude_paths_json=json.dumps(exclude_paths),
            include_countries_json=json.dumps(include_countries),
            exclude_countries_json=json.dumps(exclude_countries),
            include_asns_json=json.dumps(include_asns),
            exclude_asns_json=json.dumps(exclude_asns),
            include_cidrs_json=json.dumps(include_cidrs),
            exclude_cidrs_json=json.dumps(exclude_cidrs),
            action=str(rule.get("action", "instant_ban")),
            block_status=int(rule.get("block_status", 0) or 0),
            challenge_difficulty=max(0, min(8, int(rule.get("challenge_difficulty", 0) or 0))),
            rate_limit_requests=max(0, int(rule.get("rate_limit_requests", 0) or 0)),
            rate_limit_window_sec=max(0, int(rule.get("rate_limit_window_sec", 0) or 0)),
            count_threshold=int(rule.get("count_threshold", 3)),
            count_window_sec=int(rule.get("count_window_sec", 300)),
            ban_duration_sec=int(rule.get("ban_duration_sec", 86400)),
            expires_at=max(0, int(rule.get("expires_at", 0) or 0)),
            enabled=1 if rule.get("enabled", True) else 0,
            dry_run=1 if rule.get("dry_run", False) else 0,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[URLRule.id],
                set_={
                    "name": stmt.excluded.name,
                    "category": stmt.excluded.category,
                    "target": stmt.excluded.target,
                    "header_name": stmt.excluded.header_name,
                    "match_type": stmt.excluded.match_type,
                    "negate": stmt.excluded.negate,
                    "patterns_json": stmt.excluded.patterns_json,
                    "methods_json": stmt.excluded.methods_json,
                    "include_hosts_json": stmt.excluded.include_hosts_json,
                    "exclude_hosts_json": stmt.excluded.exclude_hosts_json,
                    "include_paths_json": stmt.excluded.include_paths_json,
                    "exclude_paths_json": stmt.excluded.exclude_paths_json,
                    "include_countries_json": stmt.excluded.include_countries_json,
                    "exclude_countries_json": stmt.excluded.exclude_countries_json,
                    "include_asns_json": stmt.excluded.include_asns_json,
                    "exclude_asns_json": stmt.excluded.exclude_asns_json,
                    "include_cidrs_json": stmt.excluded.include_cidrs_json,
                    "exclude_cidrs_json": stmt.excluded.exclude_cidrs_json,
                    "action": stmt.excluded.action,
                    "block_status": stmt.excluded.block_status,
                    "challenge_difficulty": stmt.excluded.challenge_difficulty,
                    "rate_limit_requests": stmt.excluded.rate_limit_requests,
                    "rate_limit_window_sec": stmt.excluded.rate_limit_window_sec,
                    "count_threshold": stmt.excluded.count_threshold,
                    "count_window_sec": stmt.excluded.count_window_sec,
                    "ban_duration_sec": stmt.excluded.ban_duration_sec,
                    "expires_at": stmt.excluded.expires_at,
                    "enabled": stmt.excluded.enabled,
                    "dry_run": stmt.excluded.dry_run,
                },
            )
        )
        counts["url_rules"] += 1

    for sc in (data.get("scenarios", []) if "scenarios" in active else []):
        methods = [
            str(m).strip().upper()
            for m in (sc.get("methods") or [])
            if str(m).strip()
        ]
        inc_hosts = [
            str(h).strip().lower()
            for h in (sc.get("include_hosts") or [])
            if str(h).strip()
        ]
        exc_hosts = [
            str(h).strip().lower()
            for h in (sc.get("exclude_hosts") or [])
            if str(h).strip()
        ]
        inc_paths = [
            str(p).strip()
            for p in (sc.get("include_paths") or [])
            if str(p).strip()
        ]
        exc_paths = [
            str(p).strip()
            for p in (sc.get("exclude_paths") or [])
            if str(p).strip()
        ]
        inc_countries = normalize_country_codes(sc.get("include_countries") or [])
        exc_countries = normalize_country_codes(sc.get("exclude_countries") or [])
        inc_asns = normalize_asns(sc.get("include_asns") or [])
        exc_asns = normalize_asns(sc.get("exclude_asns") or [])
        inc_cidrs = normalize_cidrs(sc.get("include_cidrs") or [])
        exc_cidrs = normalize_cidrs(sc.get("exclude_cidrs") or [])

        group_by = str(sc.get("group_by", "ip") or "ip").strip().lower()
        raw_metric = sc.get("metric")
        dist_paths = bool(sc.get("distinct_paths", False))
        if raw_metric:
            metric = str(raw_metric).strip().lower()
            if metric == "distinct_paths":
                dist_paths = True
        else:
            metric = "distinct_paths" if dist_paths else "count"

        match_dict = sc.get("match") if isinstance(sc.get("match"), dict) else {}
        sc_action = str(sc.get("action", "ban")).strip().lower()

        stmt = db.upsert(Scenario).values(
            id=str(sc["id"]),
            name=str(sc["name"]),
            category=str(sc.get("category", "behavioral") or "behavioral"),
            kind=str(sc["kind"]),
            group_by=group_by,
            metric=metric,
            match_json=json.dumps(match_dict),
            threshold=int(sc.get("threshold", 10)),
            window_sec=int(sc.get("window_sec", 60)),
            distinct_paths=1 if dist_paths else 0,
            ignore_static_assets=1 if sc.get("ignore_static_assets", True) else 0,
            methods_json=json.dumps(methods),
            include_hosts_json=json.dumps(inc_hosts),
            exclude_hosts_json=json.dumps(exc_hosts),
            include_paths_json=json.dumps(inc_paths),
            exclude_paths_json=json.dumps(exc_paths),
            include_countries_json=json.dumps(inc_countries),
            exclude_countries_json=json.dumps(exc_countries),
            include_asns_json=json.dumps(inc_asns),
            exclude_asns_json=json.dumps(exc_asns),
            include_cidrs_json=json.dumps(inc_cidrs),
            exclude_cidrs_json=json.dumps(exc_cidrs),
            action=sc_action,
            challenge_difficulty=max(0, min(8, int(sc.get("challenge_difficulty", 0) or 0))),
            ban_duration_sec=int(sc.get("ban_duration_sec", 14400)),
            cooldown_sec=max(0, int(sc.get("cooldown_sec", 0) or 0)),
            expires_at=max(0, int(sc.get("expires_at", 0) or 0)),
            enabled=1 if sc.get("enabled", True) else 0,
            dry_run=1 if sc.get("dry_run", False) else 0,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Scenario.id],
                set_={
                    "name": stmt.excluded.name,
                    "category": stmt.excluded.category,
                    "kind": stmt.excluded.kind,
                    "group_by": stmt.excluded.group_by,
                    "metric": stmt.excluded.metric,
                    "match_json": stmt.excluded.match_json,
                    "threshold": stmt.excluded.threshold,
                    "window_sec": stmt.excluded.window_sec,
                    "distinct_paths": stmt.excluded.distinct_paths,
                    "ignore_static_assets": stmt.excluded.ignore_static_assets,
                    "methods_json": stmt.excluded.methods_json,
                    "include_hosts_json": stmt.excluded.include_hosts_json,
                    "exclude_hosts_json": stmt.excluded.exclude_hosts_json,
                    "include_paths_json": stmt.excluded.include_paths_json,
                    "exclude_paths_json": stmt.excluded.exclude_paths_json,
                    "include_countries_json": stmt.excluded.include_countries_json,
                    "exclude_countries_json": stmt.excluded.exclude_countries_json,
                    "include_asns_json": stmt.excluded.include_asns_json,
                    "exclude_asns_json": stmt.excluded.exclude_asns_json,
                    "include_cidrs_json": stmt.excluded.include_cidrs_json,
                    "exclude_cidrs_json": stmt.excluded.exclude_cidrs_json,
                    "action": stmt.excluded.action,
                    "challenge_difficulty": stmt.excluded.challenge_difficulty,
                    "ban_duration_sec": stmt.excluded.ban_duration_sec,
                    "cooldown_sec": stmt.excluded.cooldown_sec,
                    "expires_at": stmt.excluded.expires_at,
                    "enabled": stmt.excluded.enabled,
                    "dry_run": stmt.excluded.dry_run,
                },
            )
        )
        counts["scenarios"] += 1

    for pol in (data.get("pow_policies", []) if "pow_policies" in active else []):
        inc_hosts = [
            str(h).strip().lower()
            for h in (pol.get("include_hosts") or [])
            if str(h).strip()
        ]
        exc_hosts = [
            str(h).strip().lower()
            for h in (pol.get("exclude_hosts") or [])
            if str(h).strip()
        ]
        raw_exempt_paths = pol.get("exempt_paths")
        if raw_exempt_paths is None:
            exempt_paths = list(DEFAULT_POW_EXEMPT_PATHS)
        else:
            exempt_paths = [str(p).strip() for p in raw_exempt_paths if str(p).strip()]
        exempt_uas = [
            str(u).strip()
            for u in (pol.get("exempt_user_agents") or [])
            if str(u).strip()
        ]
        p_mode = str(pol.get("mode", "auto") or "auto").strip().lower()
        if p_mode not in VALID_POW_MODES:
            p_mode = "auto"
        stmt = db.upsert(PowPolicy).values(
            id=str(pol["id"]),
            name=str(pol["name"]).strip(),
            difficulty=max(1, min(8, int(pol.get("difficulty", 4)))),
            mode=p_mode,
            include_hosts_json=json.dumps(inc_hosts),
            exclude_hosts_json=json.dumps(exc_hosts),
            exempt_paths_json=json.dumps(exempt_paths),
            exempt_user_agents_json=json.dumps(exempt_uas),
            exempt_static_assets=1 if pol.get("exempt_static_assets", True) else 0,
            enabled=1 if pol.get("enabled", True) else 0,
            dry_run=1 if pol.get("dry_run", False) else 0,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[PowPolicy.id],
                set_={
                    "name": stmt.excluded.name,
                    "difficulty": stmt.excluded.difficulty,
                    "mode": stmt.excluded.mode,
                    "include_hosts_json": stmt.excluded.include_hosts_json,
                    "exclude_hosts_json": stmt.excluded.exclude_hosts_json,
                    "exempt_paths_json": stmt.excluded.exempt_paths_json,
                    "exempt_user_agents_json": stmt.excluded.exempt_user_agents_json,
                    "exempt_static_assets": stmt.excluded.exempt_static_assets,
                    "enabled": stmt.excluded.enabled,
                    "dry_run": stmt.excluded.dry_run,
                },
            )
        )
        counts["pow_policies"] += 1

    if "pow" in active and isinstance(data.get("pow"), dict):
        pow_cfg = data["pow"]
        setting_map = {
            "default_difficulty": "pow_default_difficulty",
            "default_mode": "pow_default_mode",
            "cookie_ttl_sec": "pow_cookie_ttl_sec",
            "challenge_ttl_sec": "pow_challenge_ttl_sec",
            "page_title": "pow_page_title",
            "page_subtitle": "pow_page_subtitle",
        }
        setting_rows = [
            {"key": db_key, "value": str(pow_cfg[yaml_key]).strip()}
            for yaml_key, db_key in setting_map.items()
            if yaml_key in pow_cfg and pow_cfg[yaml_key] is not None
        ]
        if setting_rows:
            s_stmt = db.upsert(Setting).values(setting_rows)
            session.execute(
                s_stmt.on_conflict_do_update(
                    index_elements=[Setting.key],
                    set_={"value": s_stmt.excluded.value},
                )
            )

    for al in (data.get("allowlists", []) if "allowlists" in active else []):
        norm_cidr = str(ipaddress.ip_network(str(al["cidr"]).strip(), strict=False))
        stmt = db.upsert(Allowlist).values(
            cidr=norm_cidr,
            kind=str(al.get("kind", "allow")),
            note=str(al.get("note", "")),
            created_at=now,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Allowlist.cidr],
                set_={"kind": stmt.excluded.kind, "note": stmt.excluded.note},
            )
        )
        counts["allowlists"] += 1

    if "engine_configs" in active:
        if "fleet_engine_config" in data and data["fleet_engine_config"] is not None:
            f_stmt = db.upsert(Setting).values(
                key="fleet_engine_config",
                value=dump_node_config_json(data["fleet_engine_config"]),
            )
            session.execute(
                f_stmt.on_conflict_do_update(
                    index_elements=[Setting.key],
                    set_={"value": f_stmt.excluded.value},
                )
            )
            counts["engine_configs"] = counts.get("engine_configs", 0) + 1
        for nc in data.get("node_configs", []):
            existing_node = session.scalar(
                select(Node).where(Node.name == nc["node_name"])
            )
            if existing_node is not None:
                existing_node.config_json = dump_node_config_json(nc["config"])
                if nc.get("description"):
                    existing_node.description = nc["description"]
                counts["engine_configs"] = counts.get("engine_configs", 0) + 1


def import_yaml(
    db,
    yaml_text: str,
    cache=None,
    replace: bool = False,
    *,
    sections: set[str] | None = None,
) -> dict[str, int]:
    """Parse, validate, and apply a YAML configuration into Postgres (CRD or legacy v1)."""
    data = load_and_validate_yaml(yaml_text)
    now = int(time.time())
    counts = {
        "blocklists": 0,
        "url_rules": 0,
        "scenarios": 0,
        "allowlists": 0,
        "pow_policies": 0,
        "engine_configs": 0,
    }
    active = (
        sections
        if sections is not None
        else {
            "blocklists",
            "url_rules",
            "scenarios",
            "allowlists",
            "pow_policies",
            "pow",
            "engine_configs",
        }
    )

    with db.fairway_tx() as session:
        existing_bl_auth: dict[str, tuple[str, str]] | None = None
        if "blocklists" in active:
            existing_bl_auth = {
                r["id"]: (r["url"] or "", r["auth_header"] or "")
                for r in session.execute(
                    select(Blocklist.id, Blocklist.url, Blocklist.auth_header)
                ).mappings().all()
            }
        if replace:
            if "blocklists" in active:
                keep_bl_ids = [str(bl["id"]) for bl in data.get("blocklists", [])]
                if keep_bl_ids:
                    session.execute(delete(Blocklist).where(Blocklist.id.notin_(keep_bl_ids)))
                else:
                    session.execute(delete(Blocklist))
            if "url_rules" in active:
                session.execute(delete(URLRule))
            if "scenarios" in active:
                session.execute(delete(Scenario))
            if "allowlists" in active:
                session.execute(delete(Allowlist))
            if "pow_policies" in active:
                session.execute(delete(PowPolicy))

        _apply_validated_data(
            db, session, data, active, now, counts, existing_bl_auth=existing_bl_auth
        )

    if cache is not None:
        if active == {"url_rules", "scenarios"} or active == {"url_rules"} or active == {"scenarios"}:
            cache.mark_rules_dirty()
        elif active == {"blocklists"}:
            cache.mark_blocklists_dirty()
        elif active <= {"pow_policies", "pow"}:
            cache.mark_pow_dirty()
        else:
            cache.mark_dirty()
    return counts


def blocklist_row_to_yaml_dict(r, *, include_secrets: bool = False) -> dict[str, Any]:
    kind = (_val(r, "kind") or "http").strip().lower()
    d: dict[str, Any] = {
        "id": _val(r, "id"),
        "name": _val(r, "name"),
        "kind": kind,
        "url": _val(r, "url"),
        "action": (_val(r, "action") or "ban").strip().lower(),
    }
    if kind == "http":
        d["format"] = (_val(r, "format") or "lines").strip().lower()
        if include_secrets and _val(r, "auth_header"):
            d["auth_header"] = _val(r, "auth_header")
    d["enabled"] = bool(_val(r, "enabled"))
    d["refresh_minutes"] = int(_val(r, "refresh_minutes"))
    if kind == "http" or int(_val(r, "min_score") or 0) > 0:
        d["min_score"] = int(_val(r, "min_score") or 0)
    return d


def dump_blocklist_yaml(r, *, include_secrets: bool = False) -> str:
    return yaml.safe_dump(
        blocklist_row_to_yaml_dict(r, include_secrets=include_secrets),
        sort_keys=False,
        allow_unicode=False,
    )


def export_blocklists_yaml(db, *, include_secrets: bool = False) -> str:
    """Export blocklists only (for the Blocklists YAML editor). Never emits auth_header unless opted in."""
    with db.fairway_session() as session:
        rows = session.scalars(select(Blocklist).order_by(Blocklist.id)).all()
    blocklists = [blocklist_row_to_yaml_dict(r, include_secrets=include_secrets) for r in rows]
    doc = {
        "version": 1,
        "blocklists": blocklists,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def rule_row_to_yaml_dict(r) -> dict[str, Any]:
    """Serialize a URLRule row as a Kubernetes FairwayURLRule CRD dict."""
    rid = str(_val(r, "id"))
    category = str(_val(r, "category") or "custom")
    spec: dict[str, Any] = {
        "displayName": str(_val(r, "name")),
        "target": _val(r, "target"),
    }
    header_name = _val(r, "header_name") or ""
    if header_name:
        spec["headerName"] = header_name
    spec["matchType"] = _val(r, "match_type")
    if bool(_val(r, "negate", 0)):
        spec["negate"] = True
    spec["patterns"] = json.loads(_val(r, "patterns_json") or "[]")
    spec["methods"] = json.loads(_val(r, "methods_json") or "[]")
    spec["includeHosts"] = json.loads(_val(r, "include_hosts_json") or "[]")
    spec["excludeHosts"] = json.loads(_val(r, "exclude_hosts_json") or "[]")
    for field, col in (
        ("includePaths", "include_paths_json"),
        ("excludePaths", "exclude_paths_json"),
        ("includeCountries", "include_countries_json"),
        ("excludeCountries", "exclude_countries_json"),
        ("includeAsns", "include_asns_json"),
        ("excludeAsns", "exclude_asns_json"),
        ("includeCidrs", "include_cidrs_json"),
        ("excludeCidrs", "exclude_cidrs_json"),
    ):
        vals = json.loads(_val(r, col, "[]") or "[]")
        if vals:
            spec[field] = vals
    spec["action"] = _val(r, "action")
    b_status = int(_val(r, "block_status", 0) or 0)
    if b_status:
        spec["blockStatus"] = b_status
    spec["challengeDifficulty"] = int(_val(r, "challenge_difficulty") or 0)
    rl_req = int(_val(r, "rate_limit_requests", 0) or 0)
    rl_win = int(_val(r, "rate_limit_window_sec", 0) or 0)
    if rl_req and rl_win:
        spec["rateLimitRequests"] = rl_req
        spec["rateLimitWindowSec"] = rl_win
    spec["countThreshold"] = int(_val(r, "count_threshold"))
    spec["countWindowSec"] = int(_val(r, "count_window_sec"))
    spec["banDurationSec"] = int(_val(r, "ban_duration_sec"))
    exp_at = int(_val(r, "expires_at", 0) or 0)
    if exp_at:
        spec["expiresAt"] = exp_at
    spec["enabled"] = bool(_val(r, "enabled"))
    spec["dryRun"] = bool(_val(r, "dry_run"))
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayURLRule",
        "metadata": _crd_metadata(rid, labels={"fairway.io/category": category}),
        "spec": spec,
    }


def scenario_row_to_yaml_dict(r) -> dict[str, Any]:
    """Serialize a Scenario row as a Kubernetes FairwayScenario CRD dict."""
    sid = str(_val(r, "id"))
    category = str(_val(r, "category", "behavioral") or "behavioral")
    dist_paths = bool(_val(r, "distinct_paths"))
    metric = str(_val(r, "metric", "count") or "count").strip().lower()
    if dist_paths and metric == "count":
        metric = "distinct_paths"
    elif metric == "distinct_paths":
        dist_paths = True

    spec: dict[str, Any] = {
        "displayName": str(_val(r, "name")),
        "kind": _val(r, "kind"),
        "groupBy": str(_val(r, "group_by", "ip") or "ip"),
        "metric": metric,
        "threshold": int(_val(r, "threshold")),
        "windowSec": int(_val(r, "window_sec")),
        "distinctPaths": dist_paths,
        "ignoreStaticAssets": bool(_val(r, "ignore_static_assets")),
    }
    raw_match = json.loads(_val(r, "match_json", "{}") or "{}")
    if isinstance(raw_match, dict) and raw_match:
        camel_match = _match_dict_to_camel(raw_match)
        if camel_match:
            spec["match"] = camel_match

    methods = json.loads(_val(r, "methods_json", "[]") or "[]")
    if methods:
        spec["methods"] = methods
    spec["includeHosts"] = json.loads(_val(r, "include_hosts_json") or "[]")
    spec["excludeHosts"] = json.loads(_val(r, "exclude_hosts_json") or "[]")
    inc_paths = json.loads(_val(r, "include_paths_json", "[]") or "[]")
    if inc_paths:
        spec["includePaths"] = inc_paths
    spec["excludePaths"] = json.loads(_val(r, "exclude_paths_json") or "[]")
    for field, col in (
        ("includeCountries", "include_countries_json"),
        ("excludeCountries", "exclude_countries_json"),
        ("includeAsns", "include_asns_json"),
        ("excludeAsns", "exclude_asns_json"),
        ("includeCidrs", "include_cidrs_json"),
        ("excludeCidrs", "exclude_cidrs_json"),
    ):
        vals = json.loads(_val(r, col, "[]") or "[]")
        if vals:
            spec[field] = vals
    spec["action"] = _val(r, "action") or "ban"
    spec["challengeDifficulty"] = int(_val(r, "challenge_difficulty") or 0)
    spec["banDurationSec"] = int(_val(r, "ban_duration_sec"))
    cd_sec = int(_val(r, "cooldown_sec", 0) or 0)
    if cd_sec:
        spec["cooldownSec"] = cd_sec
    exp_at = int(_val(r, "expires_at", 0) or 0)
    if exp_at:
        spec["expiresAt"] = exp_at
    spec["enabled"] = bool(_val(r, "enabled"))
    spec["dryRun"] = bool(_val(r, "dry_run"))
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayScenario",
        "metadata": _crd_metadata(sid, labels={"fairway.io/category": category}),
        "spec": spec,
    }


def blocklist_row_to_crd_dict(r, *, include_secrets: bool = False) -> dict[str, Any]:
    bid = str(_val(r, "id"))
    kind = (_val(r, "kind") or "http").strip().lower()
    spec: dict[str, Any] = {
        "displayName": str(_val(r, "name")),
        "kind": kind,
        "url": _val(r, "url"),
        "action": (_val(r, "action") or "ban").strip().lower(),
    }
    if kind == "http":
        spec["format"] = (_val(r, "format") or "lines").strip().lower()
        if include_secrets and _val(r, "auth_header"):
            spec["authHeader"] = _val(r, "auth_header")
    spec["enabled"] = bool(_val(r, "enabled"))
    spec["refreshMinutes"] = int(_val(r, "refresh_minutes"))
    if kind == "http" or int(_val(r, "min_score") or 0) > 0:
        spec["minScore"] = int(_val(r, "min_score") or 0)
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayBlocklist",
        "metadata": _crd_metadata(bid),
        "spec": spec,
    }


def pow_policy_row_to_crd_dict(r) -> dict[str, Any]:
    pid = str(_val(r, "id"))
    pol_mode = str(_val(r, "mode", "auto") or "auto").strip().lower()
    if pol_mode not in VALID_POW_MODES:
        pol_mode = "auto"
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayPowPolicy",
        "metadata": _crd_metadata(pid),
        "spec": {
            "displayName": str(_val(r, "name")),
            "difficulty": int(_val(r, "difficulty") or 4),
            "mode": pol_mode,
            "includeHosts": json.loads(_val(r, "include_hosts_json") or "[]"),
            "excludeHosts": json.loads(_val(r, "exclude_hosts_json") or "[]"),
            "exemptPaths": json.loads(_val(r, "exempt_paths_json") or "[]"),
            "exemptUserAgents": json.loads(_val(r, "exempt_user_agents_json") or "[]"),
            "exemptStaticAssets": bool(_val(r, "exempt_static_assets")),
            "enabled": bool(_val(r, "enabled")),
            "dryRun": bool(_val(r, "dry_run")),
        },
    }


def pow_policy_row_to_yaml_dict(r) -> dict[str, Any]:
    pol_mode = str(_val(r, "mode", "auto") or "auto").strip().lower()
    if pol_mode not in VALID_POW_MODES:
        pol_mode = "auto"
    return {
        "id": _val(r, "id"),
        "name": _val(r, "name"),
        "difficulty": int(_val(r, "difficulty") or 4),
        "mode": pol_mode,
        "include_hosts": json.loads(_val(r, "include_hosts_json") or "[]"),
        "exclude_hosts": json.loads(_val(r, "exclude_hosts_json") or "[]"),
        "exempt_paths": json.loads(_val(r, "exempt_paths_json") or "[]"),
        "exempt_user_agents": json.loads(_val(r, "exempt_user_agents_json") or "[]"),
        "exempt_static_assets": bool(_val(r, "exempt_static_assets")),
        "enabled": bool(_val(r, "enabled")),
        "dry_run": bool(_val(r, "dry_run")),
    }


def dump_pow_policy_yaml(r) -> str:
    return yaml.safe_dump(pow_policy_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def export_pow_yaml(db) -> str:
    """Export non-secret PoW settings and pow_policies (never exports pow_secret)."""
    s = db.get_all_settings()
    with db.fairway_session() as session:
        pol_rows = session.scalars(select(PowPolicy).order_by(PowPolicy.id)).all()
    policies = [pow_policy_row_to_yaml_dict(r) for r in pol_rows]
    default_mode = str(s.get("pow_default_mode", "auto") or "auto").strip().lower()
    if default_mode not in VALID_POW_MODES:
        default_mode = "auto"
    doc = {
        "version": 1,
        "pow": {
            "default_difficulty": int(s.get("pow_default_difficulty", "4") or 4),
            "default_mode": default_mode,
            "cookie_ttl_sec": int(s.get("pow_cookie_ttl_sec", "86400") or 86400),
            "challenge_ttl_sec": int(s.get("pow_challenge_ttl_sec", "300") or 300),
            "page_title": s.get("pow_page_title", "Verifying your browser"),
            "page_subtitle": s.get(
                "pow_page_subtitle",
                "Please wait while we verify your browser.",
            ),
        },
        "pow_policies": policies,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def dump_url_rule_yaml(r) -> str:
    return yaml.safe_dump(rule_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def dump_scenario_yaml(r) -> str:
    return yaml.safe_dump(scenario_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def export_rules_yaml(db) -> str:
    """Export url_rules and scenarios as multi-document Kubernetes CRD YAML."""
    with db.fairway_session() as session:
        rule_rows = session.scalars(select(URLRule).order_by(URLRule.id)).all()
        sc_rows = session.scalars(select(Scenario).order_by(Scenario.id)).all()
    docs = [rule_row_to_yaml_dict(r) for r in rule_rows] + [
        scenario_row_to_yaml_dict(r) for r in sc_rows
    ]
    if not docs:
        return yaml.safe_dump(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayRuleSet",
                "metadata": {"name": "fairway-rules"},
                "spec": {"urlRules": [], "scenarios": []},
            },
            sort_keys=False,
            allow_unicode=False,
        )
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=False)


def export_engine_configs_yaml(db) -> str:
    """Export fleet engine defaults and per-node overrides as FairwayEngineConfig CRDs."""
    fleet_cfg = get_fleet_engine_config(db)
    docs: list[dict[str, Any]] = []
    if fleet_cfg:
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": "default"},
                "spec": {"scope": "fleet", "config": fleet_cfg},
            }
        )
    with db.fairway_session() as session:
        nodes = session.scalars(select(Node).order_by(Node.name)).all()
    for n in nodes:
        ncfg = parse_node_config_json(n.config_json)
        desc = (n.description or "").strip()
        if not ncfg and not desc:
            continue
        spec: dict[str, Any] = {"nodeName": n.name, "config": ncfg}
        if desc:
            spec["description"] = desc
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": _k8s_dns_name(f"node-{n.name}")},
                "spec": spec,
            }
        )
    if not docs:
        return ""
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=False)


def export_yaml(db, *, include_secrets: bool = False) -> str:
    """Export all config as multi-document Kubernetes CRD YAML (FairwayURLRule, FairwayScenario, etc.)."""
    s = db.get_all_settings()
    with db.fairway_session() as session:
        bl_rows = session.scalars(select(Blocklist).order_by(Blocklist.id)).all()
        rule_rows = session.scalars(select(URLRule).order_by(URLRule.id)).all()
        sc_rows = session.scalars(select(Scenario).order_by(Scenario.id)).all()
        pol_rows = session.scalars(select(PowPolicy).order_by(PowPolicy.id)).all()
        al_rows = session.execute(
            select(Allowlist.cidr, Allowlist.kind, Allowlist.note).order_by(Allowlist.id)
        ).mappings().all()

    default_mode = str(s.get("pow_default_mode", "auto") or "auto").strip().lower()
    if default_mode not in VALID_POW_MODES:
        default_mode = "auto"

    docs: list[dict[str, Any]] = []
    docs.extend(blocklist_row_to_crd_dict(r, include_secrets=include_secrets) for r in bl_rows)
    docs.extend(rule_row_to_yaml_dict(r) for r in rule_rows)
    docs.extend(scenario_row_to_yaml_dict(r) for r in sc_rows)
    docs.append(
        {
            "apiVersion": CRD_API_VERSION,
            "kind": "FairwayPowConfig",
            "metadata": {"name": "default"},
            "spec": {
                "defaultDifficulty": int(s.get("pow_default_difficulty", "4") or 4),
                "defaultMode": default_mode,
                "cookieTtlSec": int(s.get("pow_cookie_ttl_sec", "86400") or 86400),
                "challengeTtlSec": int(s.get("pow_challenge_ttl_sec", "300") or 300),
                "pageTitle": s.get("pow_page_title", "Verifying your browser"),
                "pageSubtitle": s.get(
                    "pow_page_subtitle",
                    "Please wait while we verify your browser.",
                ),
            },
        }
    )
    docs.extend(pow_policy_row_to_crd_dict(r) for r in pol_rows)
    for idx, al in enumerate(al_rows, start=1):
        cidr = str(al["cidr"])
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayAllowlist",
                "metadata": {"name": _k8s_dns_name(f"allow-{idx}-{cidr.replace('/', '-')}")},
                "spec": {
                    "cidr": cidr,
                    "kind": al["kind"],
                    "note": al["note"],
                },
            }
        )
    fleet_cfg = get_fleet_engine_config(db)
    if fleet_cfg:
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": "default"},
                "spec": {"scope": "fleet", "config": fleet_cfg},
            }
        )
    with db.fairway_session() as session:
        node_rows = session.scalars(select(Node).order_by(Node.name)).all()
    for n in node_rows:
        ncfg = parse_node_config_json(n.config_json)
        desc = (n.description or "").strip()
        if not ncfg and not desc:
            continue
        spec: dict[str, Any] = {"nodeName": n.name, "config": ncfg}
        if desc:
            spec["description"] = desc
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": _k8s_dns_name(f"node-{n.name}")},
                "spec": spec,
            }
        )
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=False)


def validate_yaml_diff(
    db,
    yaml_text: str,
    *,
    replace: bool = True,
    sections: set[str] | None = None,
) -> dict[str, Any]:
    """Validate YAML and compute added/updated/removed summary without modifying the DB."""
    data = load_and_validate_yaml(yaml_text)
    active = (
        sections
        if sections is not None
        else {
            "blocklists",
            "url_rules",
            "scenarios",
            "allowlists",
            "pow_policies",
            "engine_configs",
        }
    )

    summary: dict[str, Any] = {}
    with db.fairway_session() as session:
        if "url_rules" in active:
            existing = set(session.scalars(select(URLRule.id)).all())
            incoming = {str(r["id"]) for r in data.get("url_rules", [])}
            summary["url_rules"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "scenarios" in active:
            existing = set(session.scalars(select(Scenario.id)).all())
            incoming = {str(s["id"]) for s in data.get("scenarios", [])}
            summary["scenarios"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "blocklists" in active:
            existing = set(session.scalars(select(Blocklist.id)).all())
            incoming = {str(b["id"]) for b in data.get("blocklists", [])}
            summary["blocklists"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "pow_policies" in active:
            existing = set(session.scalars(select(PowPolicy.id)).all())
            incoming = {str(p["id"]) for p in data.get("pow_policies", [])}
            summary["pow_policies"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "allowlists" in active:
            existing = set(session.scalars(select(Allowlist.cidr)).all())
            incoming = {
                str(ipaddress.ip_network(str(a["cidr"]).strip(), strict=False))
                for a in data.get("allowlists", [])
            }
            summary["allowlists"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "engine_configs" in active:
            existing_nodes = set(session.scalars(select(Node.name)).all())
            incoming_nodes = {str(nc["node_name"]) for nc in data.get("node_configs", [])}
            has_fleet = int("fleet_engine_config" in data and data["fleet_engine_config"] is not None)
            summary["engine_configs"] = {
                "total": len(incoming_nodes) + has_fleet,
                "fleet_updated": bool(has_fleet),
                "matched_nodes": len(incoming_nodes & existing_nodes),
                "unknown_nodes": sorted(incoming_nodes - existing_nodes),
            }
    return summary


def upsert_url_rule_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more URL rules from CRD or flat YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a FairwayURLRule CRD, URL rule mapping, or list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        merged = _merge_docs_to_internal(docs)
        rules_list = merged.get("url_rules", [])
        if not rules_list:
            raise ValueError("No FairwayURLRule resources found in YAML")
    else:
        parsed = docs[0]
        if isinstance(parsed, dict) and ("url_rules" in parsed or "urlRules" in parsed):
            rules_list = parsed.get("url_rules") or parsed.get("urlRules")
            if not isinstance(rules_list, list) or not rules_list:
                raise ValueError("url_rules must be a non-empty list")
        elif isinstance(parsed, dict):
            rules_list = [parsed]
        elif isinstance(parsed, list) and parsed:
            rules_list = parsed
        else:
            raise ValueError("YAML must be a URL rule mapping or a url_rules list")
        rules_list = [_normalize_mapping_keys(r) if isinstance(r, Mapping) else r for r in rules_list]

    if expected_id is not None:
        if len(rules_list) != 1 or not isinstance(rules_list[0], dict):
            raise ValueError("Editing a single rule requires exactly one YAML rule mapping")
        rules_list[0] = dict(rules_list[0])
        rules_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in rules_list:
            if not isinstance(item, dict):
                raise ValueError("Each URL rule must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "rule")).lower()).strip("_") or "rule"
                copy_item["id"] = f"rule_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        rules_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "url_rules": rules_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"url_rules"})
    return [str(r["name"]) for r in rules_list]


def upsert_scenario_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more behavioral scenarios from CRD or flat YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a FairwayScenario CRD, scenario mapping, or list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        merged = _merge_docs_to_internal(docs)
        sc_list = merged.get("scenarios", [])
        if not sc_list:
            raise ValueError("No FairwayScenario resources found in YAML")
    else:
        parsed = docs[0]
        if isinstance(parsed, dict) and "scenarios" in parsed:
            sc_list = parsed.get("scenarios")
            if not isinstance(sc_list, list) or not sc_list:
                raise ValueError("scenarios must be a non-empty list")
        elif isinstance(parsed, dict):
            sc_list = [parsed]
        elif isinstance(parsed, list) and parsed:
            sc_list = parsed
        else:
            raise ValueError("YAML must be a scenario mapping or a scenarios list")
        sc_list = [_normalize_mapping_keys(s) if isinstance(s, Mapping) else s for s in sc_list]

    if expected_id is not None:
        if len(sc_list) != 1 or not isinstance(sc_list[0], dict):
            raise ValueError("Editing a single scenario requires exactly one YAML scenario mapping")
        sc_list[0] = dict(sc_list[0])
        sc_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in sc_list:
            if not isinstance(item, dict):
                raise ValueError("Each scenario must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "scenario")).lower()).strip("_") or "scenario"
                copy_item["id"] = f"sc_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        sc_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "scenarios": sc_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"scenarios"})
    return [str(s["name"]) for s in sc_list]


def upsert_blocklist_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[tuple[str, str]]:
    """Parse, validate, and upsert one or more blocklists from YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a blocklist mapping or a blocklists list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        bl_list = _merge_docs_to_internal(docs).get("blocklists", [])
        if not bl_list:
            raise ValueError("No FairwayBlocklist resources found in YAML")
    else:
        parsed = docs[0]
        if isinstance(parsed, dict) and "blocklists" in parsed:
            bl_list = parsed.get("blocklists")
            if not isinstance(bl_list, list) or not bl_list:
                raise ValueError("blocklists must be a non-empty list")
        elif isinstance(parsed, dict):
            bl_list = [parsed]
        elif isinstance(parsed, list) and parsed:
            bl_list = parsed
        else:
            raise ValueError("YAML must be a blocklist mapping or a blocklists list")
        bl_list = [_normalize_mapping_keys(b) if isinstance(b, Mapping) else b for b in bl_list]

    if expected_id is not None:
        if len(bl_list) != 1 or not isinstance(bl_list[0], dict):
            raise ValueError("Editing a single blocklist requires exactly one YAML mapping")
        bl_list[0] = dict(bl_list[0])
        bl_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in bl_list:
            if not isinstance(item, dict):
                raise ValueError("Each blocklist must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "feed")).lower()).strip("_") or "feed"
                copy_item["id"] = f"custom_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        bl_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "blocklists": bl_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"blocklists"})
    return [(str(b["id"]), str(b["name"])) for b in bl_list]


def upsert_pow_policy_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more Compute Challenge policies from YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a PoW policy mapping or a pow_policies list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        pol_list = _merge_docs_to_internal(docs).get("pow_policies", [])
        if not pol_list:
            raise ValueError("No FairwayPowPolicy resources found in YAML")
    else:
        parsed = docs[0]
        if isinstance(parsed, dict) and ("pow_policies" in parsed or "powPolicies" in parsed):
            pol_list = parsed.get("pow_policies") or parsed.get("powPolicies")
            if not isinstance(pol_list, list) or not pol_list:
                raise ValueError("pow_policies must be a non-empty list")
        elif isinstance(parsed, dict):
            pol_list = [parsed]
        elif isinstance(parsed, list) and parsed:
            pol_list = parsed
        else:
            raise ValueError("YAML must be a PoW policy mapping or a pow_policies list")
        pol_list = [_normalize_mapping_keys(p) if isinstance(p, Mapping) else p for p in pol_list]

    if expected_id is not None:
        if len(pol_list) != 1 or not isinstance(pol_list[0], dict):
            raise ValueError("Editing a single PoW policy requires exactly one YAML mapping")
        pol_list[0] = dict(pol_list[0])
        pol_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in pol_list:
            if not isinstance(item, dict):
                raise ValueError("Each PoW policy must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "policy")).lower()).strip("_") or "policy"
                copy_item["id"] = f"pow_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        pol_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "pow_policies": pol_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"pow_policies"})
    return [str(p["name"]) for p in pol_list]


def default_catalog_path(seed_path: str = "") -> str:
    for seg in _split_seed_paths(seed_path):
        abs_seed = os.path.abspath(seg)
        base_dir = abs_seed if os.path.isdir(abs_seed) else os.path.dirname(abs_seed)
        cand = os.path.join(base_dir, "blocklist_catalog.yaml")
        if os.path.isfile(cand):
            return cand
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "seed", "blocklist_catalog.yaml")
    )


def list_blocklist_catalog(catalog_path: str, db=None) -> list[dict[str, Any]]:
    """Load curated opt-in blocklist catalog entries with install status."""
    if not catalog_path or not os.path.isfile(catalog_path):
        return []
    try:
        with open(catalog_path, "r", encoding="utf-8") as fh:
            data = load_and_validate_yaml(fh.read())
    except Exception as exc:
        logger.warning("Failed to load blocklist catalog %s: %s", catalog_path, exc)
        return []

    existing_ids: set[str] = set()
    existing_urls: set[str] = set()
    if db is not None:
        with db.fairway_session() as session:
            rows = session.execute(select(Blocklist.id, Blocklist.url)).mappings().all()
        existing_ids = {r["id"] for r in rows}
        existing_urls = {r["url"] for r in rows}

    items: list[dict[str, Any]] = []
    for bl in data.get("blocklists", []):
        fid = str(bl["id"])
        url_val = str(bl["url"]).strip()
        items.append(
            {
                "id": fid,
                "name": str(bl["name"]),
                "description": str(bl.get("description") or ""),
                "category": str(bl.get("category") or "reputation"),
                "kind": str(bl.get("kind", "http")).strip().lower(),
                "format": str(bl.get("format", "lines")).strip().lower(),
                "url": url_val,
                "refresh_minutes": int(bl.get("refresh_minutes", 60)),
                "min_score": int(bl.get("min_score", 0)),
                "installed": fid in existing_ids or url_val in existing_urls,
            }
        )
    return items


def install_catalog_feed(db, catalog_path: str, feed_id: str, cache=None) -> tuple[str, str]:
    """Install a single curated blocklist feed from blocklist_catalog.yaml (enabled by default)."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", feed_id):
        raise ValueError("Invalid catalog feed ID")
    if not catalog_path or not os.path.isfile(catalog_path):
        raise FileNotFoundError("Blocklist catalog not found")
    with open(catalog_path, "r", encoding="utf-8") as fh:
        data = load_and_validate_yaml(fh.read())
    for bl in data.get("blocklists", []):
        if str(bl["id"]) == feed_id:
            entry = dict(bl)
            entry["enabled"] = True
            doc = yaml.safe_dump({"version": 1, "blocklists": [entry]}, sort_keys=False)
            import_yaml(db, doc, cache=cache, replace=False, sections={"blocklists"})
            return str(entry["id"]), str(entry["name"])
    raise FileNotFoundError(f"Catalog feed '{feed_id}' not found")


def discover_seed_files(seed_path: str) -> list[str]:
    """Return ordered list of YAML files from one or more colon-separated files/directories."""
    segments = _split_seed_paths(seed_path)
    if not segments:
        return []

    def _on_walk_error(err: OSError) -> None:
        raise err

    found: list[str] = []
    seen_real: set[str] = set()

    def _append_unique(fpath: str) -> None:
        real = os.path.realpath(fpath)
        if real not in seen_real:
            seen_real.add(real)
            found.append(fpath)

    for seg in segments:
        if not os.path.exists(seg):
            continue
        if os.path.isfile(seg):
            _append_unique(seg)
            continue
        if not os.path.isdir(seg):
            continue
        for root, dirnames, filenames in os.walk(seg, onerror=_on_walk_error):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for fname in sorted(filenames):
                if fname.startswith("."):
                    continue
                if fname.lower().endswith((".yaml", ".yml")):
                    _append_unique(os.path.join(root, fname))

    return found


def sync_config_dirs(
    db,
    seed_paths: str,
    *,
    mode: str = "seed",
    cache=None,
) -> dict[str, Any]:
    """Synchronize YAML config from colon-separated files/directories into PostgreSQL."""
    sync_mode = (mode or "seed").strip().lower()
    if sync_mode not in VALID_CONFIG_SYNC_MODES:
        raise ValueError(
            f"Invalid config sync mode {sync_mode!r}; expected one of: {', '.join(sorted(VALID_CONFIG_SYNC_MODES))}"
        )

    counts = {
        "blocklists": 0,
        "url_rules": 0,
        "scenarios": 0,
        "allowlists": 0,
        "pow_policies": 0,
    }
    if not seed_paths:
        return {"applied": False, "mode": sync_mode, "files": 0, "counts": counts}

    if sync_mode == "seed" and not db.is_empty_config():
        return {"applied": False, "mode": sync_mode, "files": 0, "counts": counts}

    files = discover_seed_files(seed_paths)
    if not files:
        return {"applied": False, "mode": sync_mode, "files": 0, "counts": counts}

    validated_docs: list[tuple[str, dict]] = []
    for fpath in files:
        try:
            with open(fpath, "r", encoding="utf-8") as fh:
                data = load_and_validate_yaml(fh.read())
        except Exception as exc:
            raise ValueError(f"Invalid seed YAML '{fpath}': {exc}") from exc
        validated_docs.append((fpath, data))

    active = {"blocklists", "url_rules", "scenarios", "allowlists", "pow_policies", "pow"}
    now = int(time.time())

    with db.fairway_tx() as session:
        session.execute(text("SELECT pg_advisory_xact_lock(hashtext('fairway_schema_init'))"))
        if sync_mode == "seed" and not db.is_empty_config(session=session):
            return {"applied": False, "mode": sync_mode, "files": len(files), "counts": counts}

        if sync_mode == "reconcile":
            keep_blocklists = {
                str(bl["id"])
                for _, d in validated_docs
                for bl in d.get("blocklists", [])
            }
            keep_url_rules = {
                str(r["id"])
                for _, d in validated_docs
                for r in d.get("url_rules", [])
            }
            keep_scenarios = {
                str(s["id"])
                for _, d in validated_docs
                for s in d.get("scenarios", [])
            }
            keep_pow_policies = {
                str(p["id"])
                for _, d in validated_docs
                for p in d.get("pow_policies", [])
            }
            keep_allowlists = {
                str(ipaddress.ip_network(str(a["cidr"]).strip(), strict=False))
                for _, d in validated_docs
                for a in d.get("allowlists", [])
            }

            if keep_blocklists:
                session.execute(delete(Blocklist).where(Blocklist.id.notin_(keep_blocklists)))
            else:
                session.execute(delete(Blocklist))
            if keep_url_rules:
                session.execute(delete(URLRule).where(URLRule.id.notin_(keep_url_rules)))
            else:
                session.execute(delete(URLRule))
            if keep_scenarios:
                session.execute(delete(Scenario).where(Scenario.id.notin_(keep_scenarios)))
            else:
                session.execute(delete(Scenario))
            if keep_pow_policies:
                session.execute(delete(PowPolicy).where(PowPolicy.id.notin_(keep_pow_policies)))
            else:
                session.execute(delete(PowPolicy))
            if keep_allowlists:
                session.execute(
                    delete(Allowlist).where(
                        Allowlist.note != CF_AUTO_NOTE,
                        Allowlist.cidr.notin_(keep_allowlists),
                    )
                )
            else:
                session.execute(delete(Allowlist).where(Allowlist.note != CF_AUTO_NOTE))

        for _fpath, data in validated_docs:
            _apply_validated_data(db, session, data, active, now, counts)

    if cache is not None:
        cache.mark_dirty()

    logger.info(
        "Synced (%s) %d file(s) from %s (url_rules=%d, scenarios=%d, blocklists=%d, pow_policies=%d, allowlists=%d)",
        sync_mode,
        len(validated_docs),
        seed_paths,
        counts["url_rules"],
        counts["scenarios"],
        counts["blocklists"],
        counts["pow_policies"],
        counts["allowlists"],
    )
    return {
        "applied": True,
        "mode": sync_mode,
        "files": len(validated_docs),
        "counts": counts,
    }


def seed_if_empty(db, seed_path: str, cache=None) -> bool:
    """Seed configuration on first boot from colon-separated YAML files/directories."""
    res = sync_config_dirs(db, seed_path, mode="seed", cache=cache)
    return bool(res["applied"])


def default_presets_dir(seed_path: str = "") -> str:
    for seg in _split_seed_paths(seed_path):
        abs_seed = os.path.abspath(seg)
        base_dir = abs_seed if os.path.isdir(abs_seed) else os.path.dirname(abs_seed)
        cand = os.path.join(base_dir, "presets")
        if os.path.isdir(cand):
            return cand
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "seed", "presets")
    )


def list_preset_packs(presets_dir: str, db=None) -> list[dict[str, Any]]:
    """Discover curated YAML preset packs in presets_dir with install status."""
    if not presets_dir or not os.path.isdir(presets_dir):
        return []

    existing_rules: set[str] = set()
    existing_scenarios: set[str] = set()
    if db is not None:
        with db.fairway_session() as session:
            existing_rules = set(session.scalars(select(URLRule.id)).all())
            existing_scenarios = set(session.scalars(select(Scenario.id)).all())

    packs: list[dict[str, Any]] = []
    for fname in sorted(os.listdir(presets_dir)):
        if not fname.endswith((".yaml", ".yml")):
            continue
        pack_id = os.path.splitext(fname)[0]
        full_path = os.path.join(presets_dir, fname)
        try:
            with open(full_path, "r", encoding="utf-8") as fh:
                data = load_and_validate_yaml(fh.read())
        except Exception as exc:
            logger.warning("Skipping invalid preset pack %s: %s", full_path, exc)
            continue

        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        url_rules = data.get("url_rules", [])
        scenarios = data.get("scenarios", [])
        rule_ids = [str(r["id"]) for r in url_rules]
        sc_ids = [str(s["id"]) for s in scenarios]
        total_items = len(rule_ids) + len(sc_ids)
        installed_items = sum(1 for rid in rule_ids if rid in existing_rules) + sum(
            1 for sid in sc_ids if sid in existing_scenarios
        )

        packs.append(
            {
                "id": pack_id,
                "name": str(meta.get("name") or pack_id.replace("_", " ").title()),
                "description": str(meta.get("description") or ""),
                "category": str(meta.get("category") or "general"),
                "url_rules_count": len(url_rules),
                "scenarios_count": len(scenarios),
                "installed": total_items > 0 and installed_items == total_items,
                "partial": 0 < installed_items < total_items,
                "path": full_path,
            }
        )
    return packs


def install_preset_pack(
    db, presets_dir: str, pack_id: str, cache=None
) -> tuple[str, dict[str, int]]:
    """Install a curated preset pack by ID (non-destructive upsert)."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", pack_id):
        raise ValueError("Invalid preset pack ID")
    for ext in (".yaml", ".yml"):
        full_path = os.path.join(presets_dir, pack_id + ext)
        if os.path.isfile(full_path):
            with open(full_path, "r", encoding="utf-8") as fh:
                text = fh.read()
            data = load_and_validate_yaml(text)
            meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
            pack_name = str(meta.get("name") or pack_id)
            counts = import_yaml(db, text, cache=cache, replace=False)
            return pack_name, counts
    raise FileNotFoundError(f"Preset pack '{pack_id}' not found")

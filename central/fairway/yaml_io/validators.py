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

from ..cache import (
    CF_AUTO_NOTE,
    normalize_source_engines,
    normalize_target_engines,
    normalize_target_selectors,
)
from ..config import allow_private_feeds_enabled
from ..engines import SERVICE_NAME_RE, normalize_service_name
from ..feeds import (
    VALID_FEED_FORMATS,
    VALID_FEED_KINDS,
    _is_disallowed_feed_ip,
    _url_origin,
    parse_auth_header,
    parse_geo_tokens,
)
from ..models import Allowlist, Blocklist, Node, PowPolicy, Scenario, Setting, URLRule
from ..node_config import (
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
VALID_SOURCE_ENGINES = {"http", "ssh", "*"}
VALID_TARGET_ENGINES = {"http", "host"}
VALID_SCENARIO_KINDS = {
    "404_probing",
    "auth_bruteforce",
    "crawl_non_statics",
    "rate_flood",
    "5xx_abuse",
    "pow_abuse",
    "ssh_bruteforce",
    "ssh_user_enum",
    "ssh_preauth_scan",
    "custom",
}
VALID_SCENARIO_GROUP_BYS = {"ip", "subnet", "asn", "ip_host", "subnet_host"}
VALID_SCENARIO_METRICS = {
    "count",
    "distinct_paths",
    "distinct_ips",
    "distinct_uas",
    "distinct_queries",
    "distinct_users",
    "ratio",
}
DISTINCT_ATTR_RE = re.compile(r"^distinct_attr:[a-z0-9_.-]{1,48}$")


def is_valid_scenario_metric(metric: str) -> bool:
    m = (metric or "").strip().lower()
    return m in VALID_SCENARIO_METRICS or bool(DISTINCT_ATTR_RE.match(m))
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
    "sourceEngines": "source_engines",
    "targetEngines": "target_engines",
    "targetTags": "target_engines",
    "target_tags": "target_engines",
    "eventTypes": "event_types",
    "excludeUsernames": "exclude_usernames",
    "enforceBlocklists": "enforce_blocklists",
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
    "event_types": "eventTypes",
    "services": "services",
    "usernames": "usernames",
    "exclude_usernames": "excludeUsernames",
    "attributes": "attributes",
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

    for lf in (
        "include_paths",
        "exclude_paths",
        "ua_patterns",
        "exclude_ua_patterns",
        "event_actions",
        "rule_ids",
        "event_types",
        "services",
        "usernames",
        "exclude_usernames",
    ):
        if lf in m and m[lf] is not None:
            if not isinstance(m[lf], list):
                raise ValueError(f"{ctx}: match.{lf} must be a list")
            if lf == "ua_patterns":
                vals = [str(x) for x in m[lf]]
            elif lf in ("event_actions", "event_types", "services", "usernames", "exclude_usernames"):
                vals = [str(x).strip().lower() for x in m[lf] if str(x).strip()]
            else:
                vals = [str(x).strip() for x in m[lf] if str(x).strip()]
            if vals:
                out[lf] = vals

    if "attributes" in m and m["attributes"] is not None:
        if not isinstance(m["attributes"], Mapping):
            raise ValueError(f"{ctx}: match.attributes must be a mapping")
        norm_attrs: dict[str, list[str]] = {}
        for ak, av in m["attributes"].items():
            key_s = str(ak or "").strip()
            if not key_s:
                continue
            if isinstance(av, list):
                vals = [str(x).strip().lower() for x in av if str(x).strip()]
            elif av is not None and str(av).strip():
                vals = [str(av).strip().lower()]
            else:
                vals = []
            if vals:
                norm_attrs[key_s] = vals
        if norm_attrs:
            out["attributes"] = norm_attrs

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
        raw_bl_targets = bl.get("target_engines")
        if raw_bl_targets is None and "target_tags" in bl:
            raw_bl_targets = bl.get("target_tags")
        if raw_bl_targets is not None and not isinstance(raw_bl_targets, (list, str)):
            raise ValueError(f"Blocklist {bl.get('id')} target_tags/target_engines must be a list")
        norm_bl_targets = normalize_target_selectors(raw_bl_targets, strict=True)
        if bl_action == "challenge":
            if norm_bl_targets == ("host",):
                raise ValueError(
                    f"Blocklist {bl.get('id')}: challenge action is not supported on host-only targets"
                )
            bl["target_engines"] = list(norm_bl_targets)
        else:
            bl["target_engines"] = list(norm_bl_targets)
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
        if not is_valid_scenario_metric(metric):
            raise ValueError(f"Invalid scenario metric for {sid}: {metric}")
        sc_action = str(sc.get("action", "ban")).strip().lower()
        if sc_action not in VALID_SCENARIO_ACTIONS:
            raise ValueError(f"Invalid scenario action for {sid}: {sc_action}")
        raw_src_engines = sc.get("source_engines")
        if raw_src_engines is not None:
            if not isinstance(raw_src_engines, list):
                raise ValueError(f"scenario {sid} source_engines must be a list")
            for se in raw_src_engines:
                sel = str(se).strip().lower()
                if sel in ("*", "all"):
                    continue
                norm_se = normalize_service_name(sel)
                if not norm_se or not SERVICE_NAME_RE.match(norm_se):
                    raise ValueError(
                        f"Invalid source_engine '{se}' for scenario {sid} (use a lowercase service name like http, ssh, mail, or *)"
                    )
        default_src = ("ssh",) if str(sc.get("kind") or "").startswith("ssh_") else ("http",)
        norm_src = normalize_source_engines(raw_src_engines, default=default_src)
        sc["source_engines"] = list(norm_src)

        raw_sc_targets = sc.get("target_engines")
        if raw_sc_targets is None and "target_tags" in sc:
            raw_sc_targets = sc.get("target_tags")
        if raw_sc_targets is not None and not isinstance(raw_sc_targets, (list, str)):
            raise ValueError(f"scenario {sid} target_tags/target_engines must be a list")
        norm_sc_targets = normalize_target_selectors(raw_sc_targets, strict=True)
        if sc_action == "challenge":
            if norm_src and "http" not in norm_src and "*" not in norm_src:
                raise ValueError(
                    f"Scenario {sid}: challenge (PoW) action requires an HTTP source engine (got {list(norm_src)})"
                )
            if norm_sc_targets == ("host",):
                raise ValueError(
                    f"scenario {sid}: challenge action is not supported on host-only targets"
                )
            sc["target_engines"] = list(norm_sc_targets)
        else:
            sc["target_engines"] = list(norm_sc_targets)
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

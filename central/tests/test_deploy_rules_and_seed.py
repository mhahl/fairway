"""Tests for recursive FAIRWAY_SEED_DIR seeding and deploy/k8s/base/rules/ library validation."""

import os
import re

import pytest
from sqlalchemy import func, select, update
import yaml

from fairway.app import create_app
from fairway.config import Config
from fairway.db import DatabaseManager
from fairway.models import Allowlist, Blocklist, PowPolicy, Scenario, URLRule
from fairway.yaml_io import (
    _validate_data,
    discover_seed_files,
    load_and_validate_yaml,
    seed_if_empty,
    validate_re2_regex,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEPLOY_RULES_DIR = os.path.join(REPO_ROOT, "deploy", "k8s", "base", "rules")


def _get_csrf(client, path="/rules") -> str:
    resp = client.get(path)
    assert resp.status_code == 200
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', resp.get_data(as_text=True))
    assert m, f"missing csrf token on {path}"
    return m.group(1)


def test_empty_boot_without_seed_env(clean_backend, monkeypatch):
    """Without FAIRWAY_SEED_DIR / FAIRWAY_SEED_FILE, Fairway boots with no hardcoded defaults."""
    monkeypatch.delenv("FAIRWAY_SEED_DIR", raising=False)
    monkeypatch.delenv("FAIRWAY_SEED_FILE", raising=False)
    cfg = Config.from_env(
        {
            "database_url": clean_backend["database_url"],
            "logs_database_url": clean_backend["logs_database_url"],
            "redis_url": clean_backend["redis_url"],
            "redis_prefix": clean_backend["redis_prefix"],
            "dev_no_auth": True,
            "disable_background": True,
        }
    )
    assert cfg.seed_dir == ""
    flask_app = create_app(cfg, start_background=False)
    try:
        db = flask_app.extensions["fairway"]["db"]
        with db.fairway_session() as session:
            for model in (URLRule, Scenario, Blocklist, Allowlist, PowPolicy):
                assert int(session.scalar(select(func.count()).select_from(model)) or 0) == 0
        assert db.is_empty_config() is True
    finally:
        ctx = flask_app.extensions["fairway"]
        ctx["redis"].close()
        ctx["db"].close_all()


def test_recursive_seed_dir_skips_dotfiles_and_seeds_once(tmp_path, clean_backend):
    """Recursive directory seeding loads nested YAML in sorted order, skips dotfiles, and runs once."""
    seed_root = tmp_path / "seed_tree"
    (seed_root / "a_allow").mkdir(parents=True)
    (seed_root / "b_rules" / "nested").mkdir(parents=True)
    (seed_root / ".hidden_dir").mkdir(parents=True)

    (seed_root / "a_allow" / "01.yaml").write_text(
        "version: 1\nallowlists:\n  - cidr: 10.0.0.0/8\n    kind: allow\n    note: LAN\n",
        encoding="utf-8",
    )
    (seed_root / "b_rules" / "nested" / "02.yml").write_text(
        (
            "version: 1\n"
            "url_rules:\n"
            "  - id: r_nested\n"
            "    name: Nested Rule\n"
            "    target: path\n"
            "    match_type: prefix\n"
            "    patterns: ['/.secret']\n"
            "    action: instant_ban\n"
        ),
        encoding="utf-8",
    )
    # Hidden file & hidden dir with invalid YAML MUST be ignored
    (seed_root / ".ignored.yaml").write_text("::: not valid yaml [[[", encoding="utf-8")
    (seed_root / ".hidden_dir" / "bad.yaml").write_text("version: 999\n", encoding="utf-8")
    # Non-YAML file (e.g. README.md) MUST be ignored
    (seed_root / "README.md").write_text("# Docs\n", encoding="utf-8")

    discovered = discover_seed_files(str(seed_root))
    assert len(discovered) == 2
    assert discovered[0].endswith("01.yaml")
    assert discovered[1].endswith("02.yml")

    db = DatabaseManager(
        clean_backend["database_url"],
        logs_database_url=clean_backend["logs_database_url"],
    )
    try:
        assert seed_if_empty(db, str(seed_root)) is True
        with db.fairway_session() as session:
            assert int(session.scalar(select(func.count()).select_from(Allowlist)) or 0) == 1
            assert session.scalar(select(URLRule.id)) == "r_nested"

        # Mutate DB, then call seed_if_empty again: must be a no-op (preserve UI edits)
        with db.fairway_tx() as session:
            session.execute(
                update(URLRule).where(URLRule.id == "r_nested").values(name="Edited In UI")
            )
        assert seed_if_empty(db, str(seed_root)) is False
        with db.fairway_session() as session:
            assert (
                session.scalar(select(URLRule.name).where(URLRule.id == "r_nested"))
                == "Edited In UI"
            )
    finally:
        db.close_all()


def test_recursive_seed_dir_atomic_fail_fast(tmp_path, clean_backend):
    """If any YAML file in FAIRWAY_SEED_DIR is invalid (e.g. PCRE lookahead), nothing is committed."""
    seed_root = tmp_path / "bad_seed"
    (seed_root / "01_good").mkdir(parents=True)
    (seed_root / "02_bad").mkdir(parents=True)

    (seed_root / "01_good" / "valid.yaml").write_text(
        "version: 1\nallowlists:\n  - cidr: 127.0.0.1/32\n    kind: allow\n",
        encoding="utf-8",
    )
    (seed_root / "02_bad" / "invalid_re2.yaml").write_text(
        (
            "version: 1\n"
            "url_rules:\n"
            "  - id: bad_lookahead\n"
            "    name: Invalid PCRE\n"
            "    target: query\n"
            "    match_type: regex\n"
            "    patterns: ['(?=admin)']\n"
        ),
        encoding="utf-8",
    )

    db = DatabaseManager(
        clean_backend["database_url"],
        logs_database_url=clean_backend["logs_database_url"],
    )
    try:
        with pytest.raises(ValueError, match="invalid_re2.yaml"):
            seed_if_empty(db, str(seed_root))
        # Atomic rollback / pre-validation: allowlists must remain completely empty!
        assert db.is_empty_config() is True
        with db.fairway_session() as session:
            assert int(session.scalar(select(func.count()).select_from(Allowlist)) or 0) == 0
    finally:
        db.close_all()


def test_single_file_seed_backward_compatibility(tmp_path, clean_backend):
    """FAIRWAY_SEED_FILE pointing at a single YAML file continues to work."""
    single = tmp_path / "custom.yaml"
    single.write_text(
        (
            "version: 1\n"
            "pow_policies:\n"
            "  - id: pol_only\n"
            "    name: Only Policy\n"
            "    difficulty: 4\n"
        ),
        encoding="utf-8",
    )
    cfg = Config.from_env(
        {
            "database_url": clean_backend["database_url"],
            "logs_database_url": clean_backend["logs_database_url"],
            "redis_url": clean_backend["redis_url"],
            "redis_prefix": clean_backend["redis_prefix"],
            "seed_file": str(single),
            "dev_no_auth": True,
            "disable_background": True,
        }
    )
    flask_app = create_app(cfg, start_background=False)
    try:
        db = flask_app.extensions["fairway"]["db"]
        assert db.is_empty_config() is False
        with db.fairway_session() as session:
            assert session.scalar(select(PowPolicy.id)) == "pol_only"
    finally:
        ctx = flask_app.extensions["fairway"]
        ctx["redis"].close()
        ctx["db"].close_all()


def test_deploy_rules_schema_re2_and_unique_ids():
    """Every YAML file under deploy/k8s/base/rules/ is schema-valid, RE2-compatible, and has unique IDs."""
    files = discover_seed_files(DEPLOY_RULES_DIR)
    assert len(files) >= 10

    seen_ids: dict[str, set[str]] = {
        "url_rules": set(),
        "scenarios": set(),
        "blocklists": set(),
        "pow_policies": set(),
        "allowlists": set(),
    }

    for fpath in files:
        with open(fpath, "r", encoding="utf-8") as fh:
            raw_text = fh.read()
        data = load_and_validate_yaml(raw_text)
        if os.sep + "url_rules" + os.sep in fpath or os.sep + "scenarios" + os.sep in fpath:
            docs = [d for d in yaml.safe_load_all(raw_text) if d is not None]
            assert docs and all(d.get("apiVersion") == "fairway.io/v1alpha1" for d in docs), (
                f"Expected Kubernetes CRD manifests in {fpath}"
            )

        for section in ("url_rules", "scenarios", "blocklists", "pow_policies"):
            for item in data.get(section, []):
                item_id = str(item["id"])
                assert item_id not in seen_ids[section], (
                    f"Duplicate {section} id '{item_id}' in {fpath}"
                )
                seen_ids[section].add(item_id)

        for rule in data.get("url_rules", []):
            if rule.get("match_type") == "regex":
                for pat in rule.get("patterns", []):
                    validate_re2_regex(str(pat))

        for al in data.get("allowlists", []):
            cidr = str(al["cidr"])
            assert cidr not in seen_ids["allowlists"], f"Duplicate allowlist '{cidr}' in {fpath}"
            seen_ids["allowlists"].add(cidr)

    assert len(seen_ids["url_rules"]) >= 25
    assert len(seen_ids["scenarios"]) >= 10
    assert len(seen_ids["blocklists"]) >= 10
    assert len(seen_ids["pow_policies"]) >= 3
    assert len(seen_ids["allowlists"]) >= 5


def test_deploy_rules_attack_detection_and_no_benign_false_positives(client):
    """Modern attack payloads hit expected deploy/k8s/base/rules/ rules while benign traffic stays clean."""
    csrf = _get_csrf(client, "/rules")
    headers = {"X-CSRF-Token": csrf, "HX-Request": "true"}

    def _run_test(
        url="/",
        *,
        method="GET",
        host="app.example.com",
        ua="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36",
        header_name="",
        header_value="",
    ) -> str:
        resp = client.post(
            "/partials/rules/test",
            data={
                "method": method,
                "host": host,
                "url": url,
                "ua": ua,
                "header_name": header_name,
                "header_value": header_value,
            },
            headers=headers,
        )
        assert resp.status_code == 200
        return resp.get_data(as_text=True)

    # Positive modern attack checks
    positive_cases = [
        ({"url": "/.env"}, "rule_env_probe"),
        ({"url": "/backup-2026.sql.gz"}, "rule_sensitive_backups"),
        ({"url": "/debug/pprof/heap"}, "rule_debug_profilers"),
        ({"url": "/fetch?url=http://169.254.169.254/latest/meta-data/"}, "rule_cloud_metadata_ssrf"),
        ({"url": "/img?f=..%252f..%252fetc/passwd"}, "rule_path_traversal"),
        ({"url": "/items?id=1%20UNION%20ALL%20SELECT%201,2,3"}, "rule_sqli_xss_query"),
        ({"url": "/search?q=<svg onload=alert(1)>"}, "rule_xss_dom_injection"),
        ({"url": "/ping?host=1.1.1.1;cat+/etc/passwd"}, "rule_cmd_injection_query"),
        ({"url": "/render?tpl={{7*7}}"}, "rule_ssti_el_jndi"),
        ({"url": "/api/users?role[$ne]=guest"}, "rule_nosql_injection"),
        (
            {
                "url": "/admin",
                "header_name": "X-Middleware-Subrequest",
                "header_value": "middleware:middleware:middleware",
            },
            "rule_cve_nextjs_middleware_bypass",
        ),
        ({"url": "/@fs/etc/passwd?raw"}, "rule_cve_vite_fs_read"),
        ({"url": "/api?__proto__[admin]=true"}, "rule_proto_pollution_query"),
        ({"url": "/ssl-vpn/hipreport.esp"}, "rule_cve_vpn_firewall_sprays"),
        ({"url": "/", "ua": "Nuclei - Open-source project"}, "rule_bad_scanners"),
        ({"url": "/", "ua": "Mozilla/5.0 (compatible; GPTBot/1.2)"}, "rule_ai_training_bots_pow"),
        ({"url": "/", "method": "TRACE"}, "rule_dangerous_http_methods"),
        (
            {"url": "/", "header_name": "X-Original-URL", "header_value": "/admin/settings"},
            "rule_x_original_url_bypass",
        ),
        (
            {
                "url": "/video.mp4",
                "header_name": "Range",
                "header_value": "bytes=0-1,0-2,0-3,0-4,0-5,0-6,0-7,0-8,0-9,0-10,0-11",
            },
            "rule_range_header_dos",
        ),
    ]
    for kwargs, expected_rule_id in positive_cases:
        body = _run_test(**kwargs)
        assert expected_rule_id in body, f"Expected {expected_rule_id} to match {kwargs}, got:\n{body}"

    # Negative (benign traffic) checks — must NOT match any enabled rule
    benign_cases = [
        {"url": "/"},
        {"url": "/blog/2026/how-to-select-a-union-representative"},
        {"url": "/search?q=how+to+select+a+union+representative"},
        {"url": "/search?q=javascript+and+script+writing+guide"},
        {"url": "/api/v1/users?page=2&id=42&cat=books&sort=name"},
        {"url": "/downloads/fairway-v1.2.0-linux-amd64.tar.gz"},
        {"url": "/docs/shell-scripting-basics"},
        {"url": "/video.mp4", "header_name": "Range", "header_value": "bytes=0-1048575"},
        {
            "url": "/login",
            "header_name": "X-Forwarded-Host",
            "header_value": "app.example.com:443",
        },
    ]
    for kwargs in benign_cases:
        body = _run_test(**kwargs)
        assert "No rule matched (allow)" in body, (
            f"Unexpected false positive for benign request {kwargs}:\n{body}"
        )

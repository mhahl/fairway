from __future__ import annotations

import hashlib
from . import _helpers as _h
from ._helpers import *  # noqa: F401, F403
from ._helpers import (
    _REF_ID_RE,
    _build_pagination,
    _ctx,
    _list_active_services,
    _list_fleet_tags,
    _model_dict,
    _normalize_host,
    _paginate_list,
    _parse_engine_config_form,
    _parse_int,
    _parse_pagination,
    _parse_token_list,
    _render_with_toast,
    _render_yaml_error,
    _replace_url_headers,
    _resolve_node_link,
    _resolve_scenario_links,
    _toast_headers,
    _yaml_error_location,
)
from ..api import NODE_NAME_RE
from ..changelog import record_decision_delete, record_decision_upsert
from ..engines import (
    ENGINE_TYPE_RE,
    SERVICE_NAME_RE,
    VALID_NODE_ROLES,
    capability_chips,
    format_service_label,
    normalize_node_role,
    normalize_service_name,
    resolve_node_capabilities,
    sanitize_capabilities_input,
)
from ..yaml_io import is_valid_scenario_metric


STARTER_POW_POLICY_YAML = """name: Public Web Compute Challenge
difficulty: 4
mode: auto
include_hosts:
  - app.example.com
exclude_hosts: []
exempt_paths:
  - /robots.txt
  - /favicon.ico
  - /.well-known/
  - /healthz
exempt_user_agents: []
exempt_static_assets: true
enabled: true
dry_run: true
"""


def _validate_pow_policy_form(form) -> tuple[dict[str, Any] | None, str | None]:
    name = form.get("name", "").strip()
    if not name:
        return None, "Policy name is required"
    try:
        difficulty = int(form.get("difficulty", "4") or "4")
    except ValueError:
        return None, "Difficulty must be an integer between 1 and 8"
    if difficulty < 1 or difficulty > 8:
        return None, "Difficulty must be between 1 and 8"

    mode = (form.get("mode", "auto") or "auto").strip().lower()
    if mode not in ("auto", "interactive"):
        return None, "Mode must be 'auto' or 'interactive'"

    include_hosts = _parse_token_list(form.get("include_hosts", ""), lower=True)
    exclude_hosts = _parse_token_list(form.get("exclude_hosts", ""), lower=True)
    raw_exempt_paths = form.get("exempt_paths", "")
    exempt_paths = [
        p.strip()
        for p in re.split(r"[\r\n,]+", raw_exempt_paths)
        if p.strip()
    ]
    exempt_user_agents = _parse_token_list(form.get("exempt_user_agents", ""))
    exempt_static_assets = (
        1 if form.get("exempt_static_assets", "") in ("1", "true", "on") else 0
    )
    dry_run = 1 if form.get("dry_run", "") in ("1", "true", "on") else 0

    return {
        "name": name,
        "difficulty": difficulty,
        "mode": mode,
        "include_hosts": include_hosts,
        "exclude_hosts": exclude_hosts,
        "exempt_paths": exempt_paths,
        "exempt_user_agents": exempt_user_agents,
        "exempt_static_assets": exempt_static_assets,
        "dry_run": dry_run,
    }, None


def _query_pow(*, tab_override: str | None = None):
    ctx = _ctx()
    db = ctx["db"]
    now = int(time.time())
    since_24h = now - 86400

    tab = tab_override or request.args.get("tab") or request.form.get("tab") or "policies"
    if tab == "visual":
        tab = "policies"
    if tab not in ("policies", "settings", "yaml"):
        tab = "policies"
    from_tab = request.args.get("from", "policies")
    if from_tab not in ("policies", "settings"):
        from_tab = "policies"

    policies: list[dict[str, Any]] = []
    with db.fairway_session() as s_session:
        for r in s_session.scalars(select(PowPolicy).order_by(PowPolicy.id.asc())):
            inc = json.loads(r.include_hosts_json or "[]")
            exc = json.loads(r.exclude_hosts_json or "[]")
            if not inc:
                specificity = "catch_all"
            elif any(h.startswith("*.") for h in inc) and not any(
                not h.startswith("*.") for h in inc
            ):
                specificity = "wildcard"
            else:
                specificity = "exact"
            pol_mode = str(r.mode or "auto").strip().lower()
            if pol_mode not in ("auto", "interactive"):
                pol_mode = "auto"
            policies.append(
                {
                    "id": r.id,
                    "name": r.name,
                    "difficulty": int(r.difficulty or 4),
                    "mode": pol_mode,
                    "include_hosts": inc,
                    "exclude_hosts": exc,
                    "exempt_paths": json.loads(r.exempt_paths_json or "[]"),
                    "exempt_user_agents": json.loads(r.exempt_user_agents_json or "[]"),
                    "exempt_static_assets": bool(r.exempt_static_assets),
                    "enabled": bool(r.enabled),
                    "dry_run": bool(r.dry_run),
                    "specificity": specificity,
                }
            )

        challenge_rules_count = int(
            s_session.scalar(
                select(func.count())
                .select_from(URLRule)
                .where(URLRule.enabled == 1, URLRule.action == "challenge")
            )
            or 0
        )
        challenge_feeds_count = int(
            s_session.scalar(
                select(func.count())
                .select_from(Blocklist)
                .where(Blocklist.enabled == 1, Blocklist.action == "challenge")
            )
            or 0
        )
        challenge_decisions_count = int(
            s_session.scalar(
                select(func.count())
                .select_from(Decision)
                .where(
                    Decision.action == "challenge",
                    or_(Decision.expires_at == 0, Decision.expires_at > now),
                )
            )
            or 0
        )

    with db.logs_session() as l_session:
        pow_stats = l_session.execute(
            select(
                func.sum(case((AccessLog.action == "challenge_issued", 1), else_=0)).label("issued"),
                func.sum(case((AccessLog.action == "challenge_passed", 1), else_=0)).label("passed"),
                func.sum(case((AccessLog.action == "challenge_failed", 1), else_=0)).label("failed"),
            ).where(
                AccessLog.ts >= since_24h,
                AccessLog.action.in_(
                    ("challenge_issued", "challenge_passed", "challenge_failed")
                ),
            )
        ).one()
    issued_24h = int(pow_stats.issued or 0)
    passed_24h = int(pow_stats.passed or 0)
    failed_24h = int(pow_stats.failed or 0)
    pass_rate = round((passed_24h / issued_24h) * 100.0, 1) if issued_24h > 0 else 0.0

    settings_all = db.get_all_settings()
    yaml_doc = export_pow_yaml(db) if tab == "yaml" else ""
    total_policies = len(policies)
    enabled_policies = sum(1 for p in policies if p["enabled"])
    pg: dict[str, Any] | None = None
    if tab == "policies":
        policies, pg = _paginate_list(policies, request.values, default_per_page=25)

    return {
        "tab": tab,
        "from_tab": from_tab,
        "policies": policies,
        "total_policies": total_policies,
        "enabled_policies": enabled_policies,
        "pg": pg,
        "per_page": pg["per_page"] if pg else 25,
        "issued_24h": issued_24h,
        "passed_24h": passed_24h,
        "failed_24h": failed_24h,
        "pass_rate": pass_rate,
        "challenge_rules_count": challenge_rules_count,
        "challenge_feeds_count": challenge_feeds_count,
        "challenge_decisions_count": challenge_decisions_count,
        "s": settings_all,
        "yaml_doc": yaml_doc,
        "default_exempt_paths": DEFAULT_POW_EXEMPT_PATHS,
    }


def _pow_replace_url(data: dict[str, Any]) -> dict[str, str]:
    params: dict[str, Any] = {"tab": data["tab"]}
    if data["tab"] == "yaml":
        params["from"] = data["from_tab"]
    pg_stub = data["pg"] or {"page": 1, "per_page": 25, "default_per_page": 25}
    return _replace_url_headers(
        "ui.compute_challenge",
        params,
        pg_stub,
        defaults={"tab": "policies", "from": "policies"},
    )


@ui_bp.get("/pow")
def compute_challenge():
    data = _query_pow()
    return render_template(
        "pow.html",
        page="pow",
        page_title="Compute challenge",
        page_subtitle="Proof-of-Work browser challenges that stop automated scrapers without CAPTCHAs.",
        **data,
    )


@ui_bp.get("/partials/pow/content")
def partial_pow_content():
    data = _query_pow()
    resp = make_response(render_template("partials/pow_policies_content.html", **data))
    resp.headers.update(_pow_replace_url(data))
    return resp


@ui_bp.get("/partials/pow/policies/new")
def partial_new_pow_policy_modal():
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/pow_policy_modal.html",
        policy=None,
        policy_yaml=STARTER_POW_POLICY_YAML,
        initial_mode=mode,
        default_exempt_paths=DEFAULT_POW_EXEMPT_PATHS,
    )


@ui_bp.get("/partials/pow/policies/<policy_id>/edit")
def partial_edit_pow_policy_modal(policy_id: str):
    with _ctx()["db"].fairway_session() as session:
        row_obj = session.get(PowPolicy, policy_id)
        row = _model_dict(row_obj) if row_obj is not None else None
    if row is None:
        return Response("Challenge policy not found", status=404)
    pol_mode = str(row.get("mode") or "auto").strip().lower()
    if pol_mode not in ("auto", "interactive"):
        pol_mode = "auto"
    policy = {
        "id": row["id"],
        "name": row["name"],
        "difficulty": int(row["difficulty"] or 4),
        "mode": pol_mode,
        "include_hosts": json.loads(row["include_hosts_json"] or "[]"),
        "exclude_hosts": json.loads(row["exclude_hosts_json"] or "[]"),
        "exempt_paths": json.loads(row["exempt_paths_json"] or "[]"),
        "exempt_user_agents": json.loads(row["exempt_user_agents_json"] or "[]"),
        "exempt_static_assets": bool(row["exempt_static_assets"]),
        "enabled": bool(row["enabled"]),
        "dry_run": bool(row["dry_run"]),
    }
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/pow_policy_modal.html",
        policy=policy,
        policy_yaml=dump_pow_policy_yaml(row),
        initial_mode=mode,
        default_exempt_paths=DEFAULT_POW_EXEMPT_PATHS,
    )


@ui_bp.post("/pow/policies")
def create_pow_policy():
    ctx = _ctx()
    parsed, err = _validate_pow_policy_form(request.form)
    if err or parsed is None:
        return _render_with_toast(
            "partials/pow_policies_content.html",
            err or "Invalid challenge policy",
            "error",
            **_query_pow(tab_override="visual"),
        ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", parsed["name"].lower()).strip("_") or "policy"
    pol_id = f"pow_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].fairway_tx() as session:
        session.add(
            PowPolicy(
                id=pol_id,
                name=parsed["name"],
                difficulty=parsed["difficulty"],
                mode=parsed["mode"],
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                exempt_paths_json=json.dumps(parsed["exempt_paths"]),
                exempt_user_agents_json=json.dumps(parsed["exempt_user_agents"]),
                exempt_static_assets=parsed["exempt_static_assets"],
                enabled=1,
                dry_run=parsed["dry_run"],
            )
        )
    ctx["cache"].mark_pow_dirty()
    return _render_with_toast(
        "partials/pow_policies_content.html",
        f"Created challenge policy '{parsed['name']}'",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/<policy_id>/edit")
def edit_pow_policy(policy_id: str):
    ctx = _ctx()
    parsed, err = _validate_pow_policy_form(request.form)
    if err or parsed is None:
        return _render_with_toast(
            "partials/pow_policies_content.html",
            err or "Invalid challenge policy",
            "error",
            **_query_pow(tab_override="visual"),
        ), 400

    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(PowPolicy)
            .where(PowPolicy.id == policy_id)
            .values(
                name=parsed["name"],
                difficulty=parsed["difficulty"],
                mode=parsed["mode"],
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                exempt_paths_json=json.dumps(parsed["exempt_paths"]),
                exempt_user_agents_json=json.dumps(parsed["exempt_user_agents"]),
                exempt_static_assets=parsed["exempt_static_assets"],
                dry_run=parsed["dry_run"],
            )
        )
        if res.rowcount == 0:
            return _render_with_toast(
                "partials/pow_policies_content.html",
                "Challenge policy not found",
                "error",
                **_query_pow(tab_override="visual"),
            ), 404
    ctx["cache"].mark_pow_dirty()
    return _render_with_toast(
        "partials/pow_policies_content.html",
        f"Saved challenge policy '{parsed['name']}'",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/yaml")
def create_pow_policy_yaml():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    try:
        names = upsert_pow_policy_from_yaml(ctx["db"], yaml_text, cache=ctx["cache"])
    except Exception as exc:
        return _render_yaml_error(
            exc, toast_prefix="Invalid YAML: ", retarget="#pow-policy-yaml-error"
        )
    msg = (
        f"Created challenge policy '{names[0]}'"
        if len(names) == 1
        else f"Imported {len(names)} challenge policies"
    )
    return _render_with_toast(
        "partials/pow_policies_content.html",
        msg,
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/<policy_id>/edit-yaml")
def edit_pow_policy_yaml(policy_id: str):
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    try:
        names = upsert_pow_policy_from_yaml(
            ctx["db"], yaml_text, expected_id=policy_id, cache=ctx["cache"]
        )
    except Exception as exc:
        return _render_yaml_error(
            exc, toast_prefix="Invalid YAML: ", retarget="#pow-policy-yaml-error"
        )
    return _render_with_toast(
        "partials/pow_policies_content.html",
        f"Saved challenge policy '{names[0]}'",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/<policy_id>/update")
def update_pow_policy(policy_id: str):
    ctx = _ctx()
    toggle = request.form.get("toggle")
    with ctx["db"].fairway_tx() as session:
        if toggle == "enabled":
            session.execute(
                update(PowPolicy)
                .where(PowPolicy.id == policy_id)
                .values(enabled=case((PowPolicy.enabled == 1, 0), else_=1))
            )
        elif toggle == "dry_run":
            session.execute(
                update(PowPolicy)
                .where(PowPolicy.id == policy_id)
                .values(dry_run=case((PowPolicy.dry_run == 1, 0), else_=1))
            )
        elif toggle == "mode":
            session.execute(
                update(PowPolicy)
                .where(PowPolicy.id == policy_id)
                .values(
                    mode=case(
                        (PowPolicy.mode == "interactive", "auto"),
                        else_="interactive",
                    )
                )
            )
    ctx["cache"].mark_pow_dirty()
    return _render_with_toast(
        "partials/pow_policies_content.html",
        "Challenge policy updated",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.delete("/pow/policies/<policy_id>")
def delete_pow_policy(policy_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(PowPolicy).where(PowPolicy.id == policy_id))
    ctx["cache"].mark_pow_dirty()
    data = _query_pow(tab_override="visual")
    resp = _render_with_toast(
        "partials/pow_policies_content.html",
        "Challenge policy deleted",
        "success",
        **data,
    )
    resp.headers.update(_pow_replace_url(data))
    return resp


@ui_bp.get("/pow/export")
def export_pow_yaml_route():
    yaml_text = export_pow_yaml(_ctx()["db"])
    return Response(
        yaml_text,
        mimetype="application/x-yaml",
        headers={"Content-Disposition": "attachment; filename=fairway-pow.yaml"},
    )


@ui_bp.post("/pow/yaml/validate")
def validate_pow_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    try:
        summary = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections={"pow_policies"}
        )
    except Exception as exc:
        return _render_yaml_error(exc)
    return render_template(
        "partials/yaml_validate_result.html", ok=True, diff=summary, applied=False
    )


@ui_bp.post("/pow/yaml/apply")
def apply_pow_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    try:
        summary = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections={"pow_policies"}
        )
        import_yaml(
            ctx["db"],
            yaml_text,
            cache=ctx["cache"],
            replace=replace,
            sections={"pow_policies", "pow"},
        )
    except Exception as exc:
        return _render_yaml_error(exc, toast_prefix="YAML error: ")
    return _render_with_toast(
        "partials/yaml_validate_result.html",
        f"Applied {summary['pow_policies']['total']} challenge policies",
        "success",
        ok=True,
        diff=summary,
        applied=True,
    )


@ui_bp.post("/pow/settings")
def update_pow_settings():
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    default_difficulty = _parse_int(request.form.get("pow_default_difficulty"), 4, min_val=1, max_val=8)
    default_mode = (request.form.get("pow_default_mode", "auto") or "auto").strip().lower()
    if default_mode not in ("auto", "interactive"):
        default_mode = "auto"
    cookie_ttl_sec = _parse_int(request.form.get("pow_cookie_ttl_sec"), 86400, min_val=60, max_val=30 * 86400)
    challenge_ttl_sec = _parse_int(request.form.get("pow_challenge_ttl_sec"), 300, min_val=30, max_val=3600)
    page_title = (request.form.get("pow_page_title", "").strip() or "Verifying your browser")[:120]
    page_subtitle = (
        request.form.get("pow_page_subtitle", "").strip()
        or "Please wait while we verify your browser."
    )[:240]

    updates = {
        "pow_default_difficulty": str(default_difficulty),
        "pow_default_mode": default_mode,
        "pow_cookie_ttl_sec": str(cookie_ttl_sec),
        "pow_challenge_ttl_sec": str(challenge_ttl_sec),
        "pow_page_title": page_title,
        "pow_page_subtitle": page_subtitle,
    }
    updates = {k: v for k, v in updates.items() if k not in managed}
    db.set_settings_bulk(updates)
    ctx["cache"].mark_pow_dirty()

    if request.headers.get("HX-Request"):
        resp = Response("", status=200)
        resp.headers.update(_toast_headers("Challenge settings saved & queued for fleet sync", "success"))
        return resp
    return redirect(url_for("ui.compute_challenge"))


@ui_bp.post("/pow/rotate-secret")
def rotate_pow_secret():
    ctx = _ctx()
    db = ctx["db"]
    if "pow_secret" not in db.managed_setting_keys():
        db.set_setting("pow_secret", secrets.token_hex(32))
        ctx["cache"].mark_pow_dirty()
    return redirect(url_for("ui.compute_challenge", tab="settings"))


@ui_bp.get("/pow/preview")
def pow_challenge_preview():
    """Live interactive PoW interstitial preview using current branding & difficulty."""
    db = _ctx()["db"]
    s = db.get_all_settings()
    difficulty = _parse_int(
        request.args.get("difficulty") or s.get("pow_default_difficulty"),
        4,
        min_val=1,
        max_val=8,
    )
    mode = (request.args.get("mode") or s.get("pow_default_mode", "auto") or "auto").strip().lower()
    if mode not in ("auto", "interactive"):
        mode = "auto"
    title = request.args.get("title") or s.get("pow_page_title", "Verifying your browser")
    subtitle = request.args.get("subtitle") or s.get(
        "pow_page_subtitle", "Please wait while we verify your browser."
    )
    preview_challenge = "preview." + secrets.token_hex(16)
    preview_ref = "fw-" + secrets.token_hex(4)
    return render_template(
        "pow_preview.html",
        page_title=title,
        page_subtitle=subtitle,
        difficulty=difficulty,
        mode=mode,
        interactive=(mode == "interactive"),
        challenge=preview_challenge,
        ref_id=preview_ref,
    )

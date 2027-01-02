"""API routes.

Authentication uses the same login session cookie as the web pages, so POST
requests must also send the CSRF token (header "X-CSRFToken"). A user can see
only their own analyses; another user's analysis answers 404, not 403, so its
existence is not revealed. Admins can see everything.
"""

from flask import abort, jsonify, request, url_for
from flask_login import current_user, login_required

from polyshield.api import api_bp
from polyshield.auth.decorators import verified_required
from polyshield.extensions import db, limiter
from polyshield.intake.quotas import static_quota
from polyshield.intake.service import QuotaExceededError, submit_file
from polyshield.intake.storage import IntakeError
from polyshield.models import Analysis
from polyshield.version import APP_VERSION, ENGINE_VERSION

MAX_PER_PAGE = 100


@api_bp.get("/health")
def health():
    """Overall status for everyone; the details of each service only for admins."""
    from polyshield.health import run_checks

    checks = run_checks()
    healthy = all(check["ok"] for check in checks.values())
    body = {
        "status": "ok" if healthy else "degraded",
        "app_version": APP_VERSION,
        "engine_version": ENGINE_VERSION,
    }
    if current_user.is_authenticated and current_user.is_admin:
        body["checks"] = checks
    return jsonify(body), 200 if healthy else 503


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _iso(value):
    return value.isoformat() if value else None


def analysis_summary(analysis: Analysis) -> dict:
    return {
        "id": analysis.public_id,
        "filename": analysis.original_filename,
        "sha256": analysis.sample.sha256,
        "size": analysis.sample.size,
        "status": analysis.status.value,
        "current_stage": analysis.current_stage,
        "verdict": analysis.verdict.value if analysis.verdict else None,
        "created_at": _iso(analysis.created_at),
        "finished_at": _iso(analysis.finished_at),
        "url": url_for("api.get_analysis", public_id=analysis.public_id),
    }


def analysis_detail(analysis: Analysis) -> dict:
    data = analysis_summary(analysis)
    data.update(
        declared_ext=analysis.declared_ext,
        declared_mime=analysis.declared_mime,
        engine_version=analysis.engine_version,
        error=analysis.error,
        started_at=_iso(analysis.started_at),
        reused_from=f"PS-{analysis.reused_from_id:06d}" if analysis.reused_from_id else None,
        stages=[
            {
                "stage": stage.stage,
                "status": stage.status.value,
                "engine_version": stage.engine_version,
                "result": stage.result,
                "error": stage.error,
                "started_at": _iso(stage.started_at),
                "finished_at": _iso(stage.finished_at),
            }
            for stage in analysis.stages
        ],
    )
    return data


def get_visible_analysis(public_id: str) -> Analysis:
    """The analysis if the current user may see it, otherwise 404."""
    analysis_id = Analysis.id_from_public_id(public_id)
    analysis = db.session.get(Analysis, analysis_id) if analysis_id else None
    if analysis is None or (analysis.user_id != current_user.id and not current_user.is_admin):
        abort(404)
    return analysis


def quota_json(status) -> dict:
    return {
        "limit": status.limit,
        "used": status.used,
        "remaining": status.remaining,
        "resets_at": status.resets_at.isoformat(),
    }


# --------------------------------------------------------------------------
# Analyses
# --------------------------------------------------------------------------


@api_bp.post("/analyses")
@verified_required
@limiter.limit("30 per minute")
def create_analysis():
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return jsonify(error="Send the file in a form field named 'file'."), 400
    try:
        analysis = submit_file(current_user, upload)
    except QuotaExceededError as exc:
        return jsonify(error=str(exc), quota=quota_json(exc.status)), 429
    except IntakeError as exc:
        return jsonify(error=str(exc)), 400

    body = analysis_summary(analysis)
    body["quota"] = quota_json(static_quota(current_user))
    return jsonify(body), 202, {"Location": body["url"]}


@api_bp.get("/analyses")
@login_required
def list_analyses():
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), MAX_PER_PAGE)
    query = db.select(Analysis)
    if not (current_user.is_admin and request.args.get("all") == "1"):
        query = query.where(Analysis.user_id == current_user.id)
    pagination = db.paginate(
        query.order_by(Analysis.id.desc()), page=page, per_page=max(per_page, 1), error_out=False
    )
    return jsonify(
        items=[analysis_summary(a) for a in pagination.items],
        page=pagination.page,
        pages=pagination.pages,
        total=pagination.total,
        quota=quota_json(static_quota(current_user)),
    )


@api_bp.get("/analyses/<public_id>")
@login_required
def get_analysis(public_id: str):
    return jsonify(analysis_detail(get_visible_analysis(public_id)))


def _stage_result(analysis: Analysis, name: str) -> dict | None:
    for stage in analysis.stages:
        if stage.stage == name:
            return {"status": stage.status.value, "result": stage.result, "error": stage.error}
    return None


@api_bp.get("/analyses/<public_id>/static")
@login_required
def get_static(public_id: str):
    """Identities, signatures, structure map, entropy and findings (Phase I design)."""
    analysis = get_visible_analysis(public_id)
    return jsonify(
        id=analysis.public_id,
        status=analysis.status.value,
        identify=_stage_result(analysis, "identify"),
        static=_stage_result(analysis, "static"),
    )


@api_bp.get("/analyses/<public_id>/polyglot")
@login_required
def get_polyglot(public_id: str):
    """The polyglot label with its reasons, and the parser checks it is based on."""
    analysis = get_visible_analysis(public_id)
    return jsonify(
        id=analysis.public_id,
        status=analysis.status.value,
        polyglot=_stage_result(analysis, "polyglot"),
        validate=_stage_result(analysis, "validate"),
    )

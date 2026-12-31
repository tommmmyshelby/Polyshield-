"""HTML pages. Basic for now; the full interface (with live progress) comes later."""

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired

from polyshield.auth.decorators import verified_required
from polyshield.extensions import db, limiter
from polyshield.intake.quotas import static_quota
from polyshield.intake.service import QuotaExceededError, submit_file
from polyshield.intake.storage import IntakeError
from polyshield.models import Analysis
from polyshield.web import web_bp


class UploadForm(FlaskForm):
    file = FileField("File to analyse", validators=[FileRequired("Choose a file.")])


@web_bp.get("/")
def index():
    return render_template("index.html")


@web_bp.route("/upload", methods=["GET", "POST"])
@verified_required
@limiter.limit("30 per minute", methods=["POST"])
def upload():
    form = UploadForm()
    if form.validate_on_submit():
        try:
            analysis = submit_file(current_user, form.file.data)
        except QuotaExceededError:
            flash("You have reached today's analysis limit. It resets at midnight IST.", "error")
        except IntakeError as exc:
            flash(str(exc), "error")
        else:
            flash(f"{analysis.original_filename} was received as {analysis.public_id}.", "success")
            return redirect(url_for("web.analysis_page", public_id=analysis.public_id))
    return render_template("upload.html", form=form, quota=static_quota(current_user))


@web_bp.get("/analyses")
@login_required
def analyses_page():
    page = request.args.get("page", 1, type=int)
    query = (
        db.select(Analysis).where(Analysis.user_id == current_user.id).order_by(Analysis.id.desc())
    )
    pagination = db.paginate(query, page=page, per_page=20, error_out=False)
    return render_template("analyses.html", pagination=pagination)


@web_bp.get("/analyses/<public_id>")
@login_required
def analysis_page(public_id: str):
    analysis_id = Analysis.id_from_public_id(public_id)
    analysis = db.session.get(Analysis, analysis_id) if analysis_id else None
    if analysis is None or (analysis.user_id != current_user.id and not current_user.is_admin):
        abort(404)
    return render_template("analysis.html", analysis=analysis)

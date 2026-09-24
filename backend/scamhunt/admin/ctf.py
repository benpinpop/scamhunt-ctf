"""CTF lifecycle: name/window (minute-precision dropdowns), archive & start new."""
from __future__ import annotations

from datetime import UTC, datetime

from flask import current_app, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, select

from ..extensions import db
from ..models import CTF, Submission
from ..services.ctfs import CTFError, archive_and_start_new, get_active_ctf, update_ctf
from ..timeutil import MONTHS, local_parts, parse_local_parts, year_choices
from . import bp, done


@bp.route("/ctf")
def ctf_settings():
    ctf = get_active_ctf()
    tz = current_app.config["DISPLAY_TIMEZONE"]
    counts = dict(db.session.execute(
        select(Submission.ctf_id, func.count(Submission.id)).group_by(Submission.ctf_id)).all())
    opens, closes = (local_parts(ctf.opens_at, tz), local_parts(ctf.closes_at, tz)) if ctf else (None, None)
    return render_template(
        "admin/ctf.html",
        ctf=ctf,
        opens=opens,
        closes=closes,
        past=db.session.scalars(select(CTF).where(CTF.status == CTF.STATUS_ARCHIVED).order_by(CTF.id.desc())).all(),
        counts=counts,
        months=MONTHS,
        years=year_choices(datetime.now(UTC), max((p or {}).get("year", 0) for p in (opens, closes)) or None),
        tz=tz,
    )


@bp.route("/ctf", methods=["POST"])
def ctf_update():
    ctf = get_active_ctf()
    fallback = url_for(".ctf_settings")
    if ctf is None:
        return done("There is no active CTF.", category="error", fallback=fallback)
    tz = current_app.config["DISPLAY_TIMEZONE"]
    try:
        if request.form.get("unscheduled") == "1":
            if any(request.form.get(f"{p}_{f}") for p in ("opens", "closes") for f in ("year", "month", "day")):
                raise CTFError("Uncheck “Not scheduled” to set a submission window (or clear the dates).")
            opens_at = closes_at = None
        else:
            opens_at = parse_local_parts(request.form, "opens", tz, "Opens")
            closes_at = parse_local_parts(request.form, "closes", tz, "Closes")
        update_ctf(ctf, name=request.form.get("name", ""), description=request.form.get("description"),
                   opens_at=opens_at, closes_at=closes_at, actor=current_user._get_current_object())
    except (ValueError, CTFError) as exc:
        db.session.rollback()
        return done(str(exc), category="error", fallback=fallback)
    db.session.commit()
    return done("CTF updated.", fallback=fallback)


@bp.route("/ctf/archive", methods=["POST"])
def ctf_archive():
    fallback = url_for(".ctf_settings")
    if (request.form.get("confirm") or "").strip().upper() != "ARCHIVE":
        return done('Type ARCHIVE to confirm.', category="error", fallback=fallback)
    try:
        new = archive_and_start_new(request.form.get("new_name", ""), actor=current_user._get_current_object())
    except CTFError as exc:
        db.session.rollback()
        return done(str(exc), category="error", fallback=fallback)
    db.session.commit()
    return done(f"Archived the previous CTF and started “{new.name}”. Everyone's score starts from 0; "
                "set the new submission window below.", fallback=fallback)

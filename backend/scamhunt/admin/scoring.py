"""Scoring configuration (versioned) and "rescore all"."""
from __future__ import annotations

from itertools import zip_longest

from flask import render_template, request, url_for
from flask_login import current_user

from ..extensions import db
from ..services.ctfs import CTFError, create_scoring_version, get_active_ctf, scoring_history
from ..services.scoring import rescore_ctf
from . import bp, done


def _tiers_from_form() -> list[dict]:
    tiers = []
    for days, bonus in zip_longest(request.form.getlist("tier_days"), request.form.getlist("tier_bonus"),
                                   fillvalue=""):
        days, bonus = days.strip(), bonus.strip()
        if not days and not bonus:
            continue
        if not days or not bonus:
            raise CTFError("Each bonus tier needs both an age limit and a bonus.")
        try:
            tiers.append({"max_age_days": int(days), "bonus": int(bonus)})
        except ValueError as exc:
            raise CTFError("Tier values must be whole numbers.") from exc
    return tiers


@bp.route("/scoring")
def scoring():
    ctf = get_active_ctf()
    history = scoring_history(ctf.id) if ctf else []
    return render_template("admin/scoring.html", ctf=ctf, current=history[0] if history else None, history=history)


@bp.route("/scoring", methods=["POST"])
def scoring_update():
    ctf = get_active_ctf()
    fallback = url_for(".scoring")
    if ctf is None:
        return done("There is no active CTF.", category="error", fallback=fallback)
    try:
        values = {k: request.form.get(k, "") for k in ("website_points", "wallet_points", "not_on_urlscan_bonus")}
        values["new_domain_tiers"] = _tiers_from_form()
        create_scoring_version(ctf, values, note=request.form.get("note"), actor=current_user._get_current_object())
    except CTFError as exc:
        db.session.rollback()
        return done(str(exc), category="error", fallback=fallback)
    db.session.commit()
    return done("Saved as a new version. It applies to submissions scored from now on — use "
                "“Rescore all” to apply it to existing submissions.", fallback=fallback)


@bp.route("/scoring/rescore", methods=["POST"])
def scoring_rescore():
    ctf = get_active_ctf()
    fallback = url_for(".scoring")
    if ctf is None:
        return done("There is no active CTF.", category="error", fallback=fallback)
    total, changed = rescore_ctf(ctf, actor=current_user._get_current_object())
    db.session.commit()
    return done(f"Rescored {total} submissions with the current rules; {changed} changed.", fallback=fallback)

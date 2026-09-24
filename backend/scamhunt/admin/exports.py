"""Exports: .xlsx (raw / deduped-combined) and JSON / JSONL site lists."""
from __future__ import annotations

import io

from flask import Response, abort, current_app, render_template, request, send_file

from ..audit import record_audit
from ..exports import deduped_workbook, raw_workbook, site_objects, to_json, to_jsonl
from ..extensions import db
from ..services.exports import export_meta, gather, safe_filename
from ..services.leaderboard import all_ctfs, ctf_for_view
from . import bp

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


@bp.route("/exports")
def exports():
    return render_template("admin/exports.html", ctf=ctf_for_view(request.args.get("ctf", type=int)),
                           ctfs=all_ctfs())


def _ctf():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    if ctf is None:
        abort(404)
    return ctf


def _log(ctf, kind: str, **details) -> None:
    record_audit("export.download", target_type="ctf", target_id=ctf.id, target_label=ctf.name, ctf_id=ctf.id,
                 new_value={"kind": kind, **details})
    db.session.commit()


@bp.route("/exports/submissions.xlsx")
def export_submissions():
    ctf = _ctf()
    mode = "deduped" if request.args.get("mode") == "deduped" else "raw"
    submissions, wallets = gather(ctf)
    tz = current_app.config["DISPLAY_TIMEZONE"]
    if mode == "deduped":
        data = deduped_workbook(submissions, wallets, export_meta(
            ctf, "deduped / combined (one row per unique domain and per unique wallet; "
                 "active submissions and valid, active wallets only)"), tz)
    else:
        data = raw_workbook(submissions, wallets, export_meta(ctf, "raw (every submission and wallet)"), tz)
    _log(ctf, f"xlsx-{mode}")
    return send_file(io.BytesIO(data), as_attachment=True, mimetype=XLSX,
                     download_name=f"scamhunt-{safe_filename(ctf.name)}-{mode}.xlsx")


@bp.route("/exports/sites.<fmt>")
def export_sites(fmt: str):
    if fmt not in ("json", "jsonl"):
        abort(404)
    ctf = _ctf()
    live_only = request.args.get("live") == "1"
    submissions, wallets = gather(ctf)
    objects = site_objects(submissions, wallets, live_only=live_only)
    _log(ctf, fmt, live_only=live_only, sites=len(objects))
    body = to_json(objects) if fmt == "json" else to_jsonl(objects)
    mimetype = "application/json" if fmt == "json" else "application/x-ndjson"
    filename = f"scamhunt-{safe_filename(ctf.name)}-sites{'-live' if live_only else ''}.{fmt}"
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

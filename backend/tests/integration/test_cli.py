from sqlalchemy import func, select


def test_seed_is_idempotent(app):
    from scamhunt.extensions import db
    from scamhunt.models import CTF, ScoringConfig, User

    runner = app.test_cli_runner()
    first = runner.invoke(args=["seed"])
    second = runner.invoke(args=["seed"])
    assert first.exit_code == 0 and second.exit_code == 0, first.output + second.output
    assert "skipping" in second.output

    with app.app_context():
        admins = db.session.scalars(select(User).where(User.is_admin)).all()
        assert len(admins) == 1
        assert admins[0].username == "admin" and admins[0].must_change_password
        ctfs = db.session.scalars(select(CTF)).all()
        assert len(ctfs) == 1 and ctfs[0].status == "active" and ctfs[0].phase() == "unscheduled"
        cfg = db.session.scalars(select(ScoringConfig)).one()
        assert cfg.values() == {
            "website_points": 10, "wallet_points": 5, "not_on_urlscan_bonus": 10,
            "new_domain_tiers": [{"max_age_days": 7, "bonus": 20}, {"max_age_days": 30, "bonus": 10}],
        }


def test_reset_password_generates_temp_password_and_revokes_sessions(app, make_user, get_user):
    uid = make_user("alice")
    result = app.test_cli_runner().invoke(args=["reset-password", "alice", "--generate"])
    assert result.exit_code == 0, result.output
    assert "Temporary password:" in result.output
    user = get_user(uid)
    assert user.must_change_password and user.session_version == 2

    from scamhunt.extensions import db
    from scamhunt.models import AuditLog

    with app.app_context():
        assert db.session.scalar(
            select(func.count(AuditLog.id)).where(AuditLog.action == "user.password_reset")
        ) == 1


def test_reset_password_unknown_user(app):
    result = app.test_cli_runner().invoke(args=["reset-password", "ghost", "--generate"])
    assert result.exit_code != 0 and "No user named" in result.output

-- =============================================================================
-- Database-level constraint tests for the ScamHunt schema.
--
-- Runs entirely inside one DO block and always rolls itself back, so it is
-- safe against any database with the schema applied. Any failed expectation
-- raises and aborts. Run with:
--     psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f tests/sql/schema_constraints.sql
-- (also executed by tests/integration/test_schema_constraints.py)
-- =============================================================================
DO $tests$
DECLARE
    u_alice  BIGINT;
    u_bob    BIGINT;
    u_admin  BIGINT;
    c1       BIGINT;
    c2       BIGINT;
    cfg      BIGINT;
    s1       BIGINT;
    s2       BIGINT;
    s_bob    BIGINT;
    w1       BIGINT;
    a1       BIGINT;
    n        BIGINT;
    ts       TIMESTAMPTZ;
BEGIN
  BEGIN  -- everything below is rolled back by the sentinel at the end

    ---------------------------------------------------------------- users
    INSERT INTO users (username, password_hash) VALUES ('alice', 'h') RETURNING id INTO u_alice;
    INSERT INTO users (username, password_hash) VALUES ('bob', 'h') RETURNING id INTO u_bob;
    INSERT INTO users (username, password_hash, is_admin) VALUES ('root.admin', 'h', true) RETURNING id INTO u_admin;

    BEGIN
        INSERT INTO users (username, password_hash) VALUES ('ALICE', 'h');
        RAISE EXCEPTION 'FAIL: usernames must be unique case-insensitively';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    BEGIN
        INSERT INTO users (username, password_hash) VALUES ('ab', 'h');
        RAISE EXCEPTION 'FAIL: 2-char username accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO users (username, password_hash) VALUES ('-dash', 'h');
        RAISE EXCEPTION 'FAIL: username starting with punctuation accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO users (username, password_hash) VALUES ('has space', 'h');
        RAISE EXCEPTION 'FAIL: username with space accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE users SET session_version = 0 WHERE id = u_alice;
        RAISE EXCEPTION 'FAIL: session_version 0 accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE users SET disabled_at = now() WHERE id = u_alice;  -- is_disabled still false
        RAISE EXCEPTION 'FAIL: disabled_at without is_disabled accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE users SET deleted_at = now() WHERE id = u_alice;  -- still enabled
        RAISE EXCEPTION 'FAIL: deleted account that is not disabled accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE users SET deleted_at = now(), is_disabled = true WHERE id = u_admin;  -- still admin
        RAISE EXCEPTION 'FAIL: deleted account that is still an admin accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    ----------------------------------------------------------------- ctfs
    INSERT INTO ctfs (name, created_by_id) VALUES ('CTF 1', u_admin) RETURNING id INTO c1;

    BEGIN
        INSERT INTO ctfs (name) VALUES ('second active');
        RAISE EXCEPTION 'FAIL: two active CTFs allowed';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    BEGIN
        UPDATE ctfs SET opens_at = now(), closes_at = now() - interval '1 minute' WHERE id = c1;
        RAISE EXCEPTION 'FAIL: closes_at before opens_at accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE ctfs SET status = 'archived' WHERE id = c1;  -- archived_at missing
        RAISE EXCEPTION 'FAIL: archived without archived_at accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE ctfs SET status = 'paused' WHERE id = c1;
        RAISE EXCEPTION 'FAIL: unknown CTF status accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    UPDATE ctfs SET opens_at = now(), closes_at = now() + interval '2 days' WHERE id = c1;

    ------------------------------------------------------ scoring_configs
    INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
    VALUES (c1, 10, 5, 10, '[{"max_age_days": 7, "bonus": 20}, {"max_age_days": 30, "bonus": 10}]')
    RETURNING id INTO cfg;
    -- An empty tier list (no new-domain bonus) is valid.
    INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
    VALUES (c1, 10, 5, 10, '[]');

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus)
        VALUES (c1, -1, 5, 10);
        RAISE EXCEPTION 'FAIL: negative points accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
        VALUES (c1, 10, 5, 10, '{"max_age_days": 7, "bonus": 20}');
        RAISE EXCEPTION 'FAIL: tiers that are not an array accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
        VALUES (c1, 10, 5, 10, '[{"max_age_days": 0, "bonus": 20}]');
        RAISE EXCEPTION 'FAIL: zero-day tier accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
        VALUES (c1, 10, 5, 10, '[{"max_age_days": 7, "bonus": -5}]');
        RAISE EXCEPTION 'FAIL: negative tier bonus accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
        VALUES (c1, 10, 5, 10, '[{"max_age_days": 7.5, "bonus": 5}]');
        RAISE EXCEPTION 'FAIL: fractional tier days accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
        VALUES (c1, 10, 5, 10, '[{"max_age_days": "7", "bonus": 5}]');
        RAISE EXCEPTION 'FAIL: string tier value accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO scoring_configs (ctf_id, website_points, wallet_points, not_on_urlscan_bonus, new_domain_tiers)
        VALUES (c1, 10, 5, 10, '[{"bonus": 5}]');
        RAISE EXCEPTION 'FAIL: tier without max_age_days accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    --------------------------------------------------------- domain_intel
    INSERT INTO domain_intel (domain) VALUES ('scam-one.example'), ('scam-two.example');

    BEGIN
        UPDATE domain_intel SET urlscan_status = 'bogus' WHERE domain = 'scam-one.example';
        RAISE EXCEPTION 'FAIL: unknown urlscan_status accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE domain_intel SET platform_scan_visibility = 'secret' WHERE domain = 'scam-one.example';
        RAISE EXCEPTION 'FAIL: unknown scan visibility accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    ---------------------------------------------------------- submissions
    BEGIN
        INSERT INTO submissions (ctf_id, user_id, site_url, domain)
        VALUES (c1, u_alice, 'https://uncached.example', 'uncached.example');
        RAISE EXCEPTION 'FAIL: submission without a domain_intel row accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;

    INSERT INTO submissions (ctf_id, user_id, site_url, domain)
    VALUES (c1, u_alice, 'https://www.scam-one.example/login', 'scam-one.example') RETURNING id INTO s1;

    -- Same user, same domain, same CTF, credit-bearing -> blocked.
    BEGIN
        INSERT INTO submissions (ctf_id, user_id, site_url, domain)
        VALUES (c1, u_alice, 'http://scam-one.example', 'scam-one.example');
        RAISE EXCEPTION 'FAIL: user credited twice for the same domain';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    -- ... but allowed as a zero-credit self-duplicate (e.g. to add new wallets).
    INSERT INTO submissions (ctf_id, user_id, site_url, domain, domain_self_duplicate)
    VALUES (c1, u_alice, 'http://scam-one.example', 'scam-one.example', true) RETURNING id INTO s2;

    -- A different user finding the same domain earns their own credit.
    INSERT INTO submissions (ctf_id, user_id, site_url, domain)
    VALUES (c1, u_bob, 'scam-one.example', 'scam-one.example') RETURNING id INTO s_bob;

    BEGIN
        UPDATE submissions SET status = 'invalidated' WHERE id = s1;  -- invalidated_at missing
        RAISE EXCEPTION 'FAIL: invalidated without invalidated_at accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        UPDATE submissions SET enrichment_status = 'lost' WHERE id = s1;
        RAISE EXCEPTION 'FAIL: unknown enrichment_status accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO submissions (ctf_id, user_id, site_url, domain)
        VALUES (c1, u_bob, '', 'scam-two.example');
        RAISE EXCEPTION 'FAIL: empty site_url accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    -- updated_at is maintained by trigger on every UPDATE.
    UPDATE submissions SET updated_at = '2000-01-01T00:00:00Z' WHERE id = s1;  -- trigger overrides this too
    SELECT updated_at INTO ts FROM submissions WHERE id = s1;
    IF ts <> now() THEN
        RAISE EXCEPTION 'FAIL: updated_at trigger did not fire (got %)', ts;
    END IF;

    --------------------------------------------------- submission_wallets
    INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid)
    VALUES (s1, c1, u_alice, 'eth', '0xabc', '0xAbC', 'eth:0xabc', true) RETURNING id INTO w1;

    -- Denormalized ctf_id/user_id must match the parent submission.
    BEGIN
        INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid)
        VALUES (s1, c1, u_bob, 'btc', 'x', 'x', 'btc:x', true);
        RAISE EXCEPTION 'FAIL: wallet user_id mismatching its submission accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;

    -- Same user, same wallet on the same chain, credit-bearing -> blocked.
    BEGIN
        INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid)
        VALUES (s2, c1, u_alice, 'eth', '0xABC', '0xAbC', 'eth:0xabc', true);
        RAISE EXCEPTION 'FAIL: user credited twice for the same wallet';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    -- ... allowed as a zero-credit self-duplicate.
    INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid, self_duplicate)
    VALUES (s2, c1, u_alice, 'eth', '0xABC', '0xAbC', 'eth:0xabc', true, true);

    -- The same 0x address on a DIFFERENT chain is a separate creditable wallet.
    INSERT INTO submission_wallets (submission_id, ctf_id, user_id, position, chain, address_raw, address, address_key, is_valid)
    VALUES (s2, c1, u_alice, 1, 'bsc', '0xabc', '0xAbC', 'bsc:0xabc', true);

    -- The same wallet cannot appear twice within ONE submission, flagged or not.
    BEGIN
        INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid, self_duplicate)
        VALUES (s1, c1, u_alice, 'eth', '0xabc', '0xAbC', 'eth:0xabc', true, true);
        RAISE EXCEPTION 'FAIL: duplicate wallet inside one submission accepted';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    -- Another user may hold credit for the same wallet.
    INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid)
    VALUES (s_bob, c1, u_bob, 'eth', '0xabc', '0xAbC', 'eth:0xabc', true);

    BEGIN
        INSERT INTO submission_wallets (submission_id, ctf_id, user_id, chain, address_raw, address, address_key, is_valid)
        VALUES (s1, c1, u_alice, 'xmr', 'x', 'x', 'xmr:x', true);
        RAISE EXCEPTION 'FAIL: unsupported chain accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    ---------------------------------------------------------- score_events
    INSERT INTO score_events (ctf_id, user_id, submission_id, component, cause, delta, scoring_config_id)
    VALUES (c1, u_alice, s1, 'website', 'scored', 10, cfg);
    INSERT INTO score_events (ctf_id, user_id, submission_id, wallet_id, component, cause, delta, scoring_config_id)
    VALUES (c1, u_alice, s1, w1, 'wallet', 'scored', 5, cfg);
    INSERT INTO score_events (ctf_id, user_id, component, cause, delta, created_by_id, note)
    VALUES (c1, u_alice, 'adjustment', 'admin_adjustment', -3, u_admin, 'manual correction');

    BEGIN
        INSERT INTO score_events (ctf_id, user_id, submission_id, component, cause, delta)
        VALUES (c1, u_alice, s1, 'website', 'scored', 0);
        RAISE EXCEPTION 'FAIL: zero-delta score event accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO score_events (ctf_id, user_id, submission_id, component, cause, delta)
        VALUES (c1, u_alice, s1, 'wallet', 'scored', 5);
        RAISE EXCEPTION 'FAIL: wallet component without wallet_id accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO score_events (ctf_id, user_id, component, cause, delta)
        VALUES (c1, u_alice, 'website', 'scored', 10);
        RAISE EXCEPTION 'FAIL: website component without submission accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    BEGIN
        INSERT INTO score_events (ctf_id, user_id, submission_id, component, cause, delta)
        VALUES (c1, u_alice, s1, 'website', 'because', 10);
        RAISE EXCEPTION 'FAIL: unknown cause accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    SELECT COALESCE(SUM(delta), 0) INTO n FROM score_events WHERE ctf_id = c1 AND user_id = u_alice;
    IF n <> 12 THEN RAISE EXCEPTION 'FAIL: ledger total expected 12, got %', n; END IF;

    ------------------------------------------------------------ audit_log
    INSERT INTO audit_log (actor_id, actor_username, action, target_type, target_id, ctf_id, old_value, new_value, reason)
    VALUES (u_admin, 'root.admin', 'score.adjust', 'user', u_alice, c1, '{"total": 15}', '{"total": 12}', 'test')
    RETURNING id INTO a1;

    BEGIN
        UPDATE audit_log SET reason = 'tampered' WHERE id = a1;
        RAISE EXCEPTION 'FAIL: audit_log row was editable';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;

    BEGIN
        DELETE FROM audit_log WHERE id = a1;
        RAISE EXCEPTION 'FAIL: audit_log row was deletable';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;

    BEGIN
        UPDATE audit_log SET actor_id = NULL, reason = 'sneaky' WHERE id = a1;
        RAISE EXCEPTION 'FAIL: audit_log allowed nulling actor_id together with other edits';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;

    ------------------------------------------------ deletion semantics
    -- CTFs with history cannot be deleted (archive instead).
    BEGIN
        DELETE FROM ctfs WHERE id = c1;
        RAISE EXCEPTION 'FAIL: CTF with submissions was deletable';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;

    -- Deleting an admin keeps the audit row (actor nulled, username snapshot kept)
    -- and keeps the CTF (created_by nulled).
    DELETE FROM users WHERE id = u_admin;
    SELECT count(*) INTO n FROM audit_log WHERE id = a1 AND actor_id IS NULL AND actor_username = 'root.admin';
    IF n <> 1 THEN RAISE EXCEPTION 'FAIL: audit row not preserved on actor deletion'; END IF;
    SELECT count(*) INTO n FROM ctfs WHERE id = c1 AND created_by_id IS NULL;
    IF n <> 1 THEN RAISE EXCEPTION 'FAIL: ctfs.created_by_id not nulled on user deletion'; END IF;
    SELECT count(*) INTO n FROM score_events WHERE component = 'adjustment' AND created_by_id IS NULL;
    IF n <> 1 THEN RAISE EXCEPTION 'FAIL: adjustment event lost when its admin was deleted'; END IF;

    -- A participant with submissions can never be hard-deleted (the intel
    -- would go with them); the app anonymizes the account instead.
    BEGIN
        DELETE FROM users WHERE id = u_alice;
        RAISE EXCEPTION 'FAIL: participant with submissions was hard-deleted';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;

    UPDATE users SET username = 'deleted-user-' || id, is_disabled = true, disabled_at = now(),
                     deleted_at = now(), last_login_ip = NULL, registration_ip = NULL
    WHERE id = u_alice;
    SELECT count(*) INTO n FROM submissions WHERE user_id = u_alice;
    IF n <> 2 THEN RAISE EXCEPTION 'FAIL: anonymized user lost submissions'; END IF;
    SELECT count(*) INTO n FROM score_events WHERE user_id = u_alice;
    IF n <> 3 THEN RAISE EXCEPTION 'FAIL: anonymized user lost score events'; END IF;
    -- Their old name is free again.
    INSERT INTO users (username, password_hash) VALUES ('Alice', 'h');

    ----------------------------------------------------- archive + new CTF
    UPDATE ctfs SET status = 'archived', archived_at = now() WHERE id = c1;
    INSERT INTO ctfs (name) VALUES ('CTF 2') RETURNING id INTO c2;
    -- Bob can be credited for the same domain again in the new CTF.
    INSERT INTO submissions (ctf_id, user_id, site_url, domain)
    VALUES (c2, u_bob, 'scam-one.example', 'scam-one.example');
    SELECT count(*) INTO n FROM submissions WHERE ctf_id = c1 AND user_id = u_bob;
    IF n <> 1 THEN RAISE EXCEPTION 'FAIL: archived CTF history not preserved'; END IF;

    RAISE EXCEPTION USING ERRCODE = 'SHOK0', MESSAGE = 'all schema constraint tests passed';
  EXCEPTION WHEN SQLSTATE 'SHOK0' THEN
    RAISE NOTICE 'ScamHunt schema: all constraint tests passed (changes rolled back)';
  END;
END
$tests$;

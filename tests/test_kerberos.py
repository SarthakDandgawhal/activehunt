from activehunt.kerberos import (
    RoastResult,
    format_asrep_hash,
    format_tgs_hash,
    select_asrep_targets,
    select_kerberoast_targets,
    write_hash_files,
)

CIPHER = bytes(range(80))
REALM = "CORP.LOCAL"


def test_asrep_hash_rc4_matches_impacket_layout():
    expected = "$krb5asrep$23$svc_backup@CORP.LOCAL:%s$%s" % (CIPHER[:16].hex(), CIPHER[16:].hex())
    assert format_asrep_hash("svc_backup", REALM, 23, CIPHER) == expected


def test_asrep_hash_aes_uses_trailing_checksum():
    for etype in (17, 18):
        expected = "$krb5asrep$%d$svc_backup$CORP.LOCAL$%s$%s" % (etype, CIPHER[-12:].hex(), CIPHER[:-12].hex())
        assert format_asrep_hash("svc_backup", REALM, etype, CIPHER) == expected


def test_tgs_hash_rc4_matches_impacket_layout():
    spn = "MSSQLSvc/sql01.corp.local:1433"
    expected = "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01.corp.local~1433*$%s$%s" % (
        CIPHER[:16].hex(),
        CIPHER[16:].hex(),
    )
    assert format_tgs_hash("svc_sql", REALM, spn, 23, CIPHER) == expected


def test_tgs_hash_aes_matches_impacket_layout():
    spn = "MSSQLSvc/sql01.corp.local:1433"
    for etype in (17, 18):
        expected = "$krb5tgs$%d$svc_sql$CORP.LOCAL$*MSSQLSvc/sql01.corp.local~1433*$%s$%s" % (
            etype,
            CIPHER[-12:].hex(),
            CIPHER[:-12:].hex(),
        )
        assert format_tgs_hash("svc_sql", REALM, spn, etype, CIPHER) == expected


def test_hash_formatters_reject_bad_input():
    try:
        format_tgs_hash("u", REALM, "svc/host", 99, CIPHER)
    except ValueError:
        pass
    else:
        raise AssertionError("unsupported etype should raise")
    for func, args in [
        (format_tgs_hash, ("u", REALM, "svc/host", 23, b"short")),
        (format_asrep_hash, ("u", REALM, 23, b"short")),
    ]:
        try:
            func(*args)
        except ValueError:
            pass
        else:
            raise AssertionError("short cipher should raise")


def test_roast_target_selection_skips_disabled_and_blank(collection):
    kerb = select_kerberoast_targets(collection.users)
    asrep = select_asrep_targets(collection.users)
    assert [user.sam for user in kerb] == ["svc_sql"]
    assert [user.sam for user in asrep] == ["svc_backup"]


def test_roast_result_ok_flag():
    good = RoastResult(kind="kerberoast", username="svc_sql", hashcat="$krb5tgs$23$x")
    bad = RoastResult(kind="kerberoast", username="svc_sql", error="KDC_ERR_S_PRINCIPAL_UNKNOWN")
    assert good.ok and not bad.ok


def test_write_hash_files(tmp_path):
    results = [
        RoastResult(kind="kerberoast", username="svc_sql", realm=REALM, spn="MSSQLSvc/sql01:1433", etype=23, enctype="rc4_hmac", hashcat="$krb5tgs$23$good"),
        RoastResult(kind="kerberoast", username="broken", realm=REALM, spn="HTTP/x", error="KDC error"),
        RoastResult(kind="asrep", username="svc_backup", realm=REALM, etype=23, enctype="rc4_hmac", hashcat="$krb5asrep$23$good"),
    ]
    written = write_hash_files(results, tmp_path)
    assert written["kerberoast"].read_text(encoding="utf-8").strip() == "$krb5tgs$23$good"
    assert written["asrep"].read_text(encoding="utf-8").strip() == "$krb5asrep$23$good"
    payload = written["results"].read_text(encoding="utf-8")
    assert '"ok": true' in payload and '"ok": false' in payload


def test_write_hash_files_omits_empty_hash_lists(tmp_path):
    written = write_hash_files([RoastResult(kind="asrep", username="x", error="failed")], tmp_path)
    assert "kerberoast" not in written and "asrep" not in written
    assert written["results"].is_file()

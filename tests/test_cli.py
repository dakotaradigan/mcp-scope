from datetime import datetime, timedelta, timezone

from mcp_scope import SigningKeys, describe
from mcp_scope.cli import main, parse_duration, parse_until


def test_keygen_grant_inspect(capsys, tmp_path):
    key_file = tmp_path / "issuer.key"
    assert main(["keygen", "--out", str(key_file)]) == 0
    public_key = capsys.readouterr().out.strip()
    assert public_key.startswith("ed25519/")

    assert (
        main(
            [
                "grant",
                "--tool",
                "analyze_fit",
                "--issuer",
                "dakota",
                "--for",
                "acme",
                "--server",
                "https://resume.example/mcp",
                "--ttl",
                "7d",
                "--cap",
                "analyze_fit.pages=1..3",
                "--key-file",
                str(key_file),
            ]
        )
        == 0
    )
    slip = capsys.readouterr().out.strip()

    assert main(["inspect", slip, "--public-key", public_key]) == 0
    out = capsys.readouterr().out
    assert "Signature: verified" in out and "For acme" in out
    assert "Only on server https://resume.example/mcp" in out
    assert "analyze_fit: pages from 1 to 3" in out
    slip_id = describe(slip).revocation_ids[0][:16]
    assert f"Slip ID: {slip_id}" in out


def test_keygen_stdout_prints_both(capsys):
    assert main(["keygen"]) == 0
    out = capsys.readouterr().out.split()
    assert out[0].startswith("ed25519-private/") and out[1].startswith("ed25519/")


def test_grant_without_key_is_a_clean_error(capsys, monkeypatch):
    monkeypatch.delenv("MCP_SCOPE_PRIVATE_KEY", raising=False)
    assert main(["grant", "--tool", "x", "--issuer", "d", "--server", "s"]) == 2
    assert "no private key" in capsys.readouterr().err


def test_bad_cap_and_long_ttl_are_clean_errors(capsys, monkeypatch):
    monkeypatch.setenv("MCP_SCOPE_PRIVATE_KEY", SigningKeys.generate().private_text())
    base = ["grant", "--tool", "x", "--issuer", "d", "--server", "s"]
    assert main([*base, "--cap", "nope"]) == 2
    assert "TOOL.ARG=MAX" in capsys.readouterr().err
    assert main([*base, "--ttl", "60d"]) == 2
    assert "30 days" in capsys.readouterr().err


def test_times():
    assert parse_duration("30m") == timedelta(minutes=30)
    assert parse_duration("2w") == timedelta(weeks=2)
    assert parse_until("2027-01-31") == datetime(2027, 1, 31, 23, 59, 59, tzinfo=timezone.utc)
    assert parse_until("2027-01-31T17:00:00Z") == datetime(2027, 1, 31, 17, tzinfo=timezone.utc)

from mcp_scope.cli import main


def test_keygen_grant_inspect(capsys, tmp_path, monkeypatch):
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
                "--ttl",
                "7d",
                "--max-calls",
                "20",
                "--key-file",
                str(key_file),
            ]
        )
        == 0
    )
    slip = capsys.readouterr().out.strip()

    assert main(["inspect", slip, "--public-key", public_key]) == 0
    out = capsys.readouterr().out
    assert "Signature: verified" in out and "For acme" in out and "At most 20 calls" in out


def test_keygen_stdout_prints_both(capsys):
    assert main(["keygen"]) == 0
    out = capsys.readouterr().out.split()
    assert out[0].startswith("ed25519-private/") and out[1].startswith("ed25519/")


def test_grant_without_key_is_a_clean_error(capsys, monkeypatch):
    monkeypatch.delenv("MCP_SCOPE_PRIVATE_KEY", raising=False)
    assert main(["grant", "--tool", "x", "--issuer", "d"]) == 2
    assert "no private key" in capsys.readouterr().err


def test_bad_cap_is_a_clean_error(capsys, monkeypatch):
    from mcp_scope import SigningKeys

    monkeypatch.setenv("MCP_SCOPE_PRIVATE_KEY", SigningKeys.generate().private_text())
    assert main(["grant", "--tool", "x", "--issuer", "d", "--cap", "nope"]) == 2
    assert "TOOL.ARG=NUMBER" in capsys.readouterr().err

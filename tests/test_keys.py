import os
import stat

import pytest

from mcp_scope import KeyFormatError, SigningKeys, load_private_key, load_public_key
from mcp_scope.keys import private_key_from_text, public_key_from_text, write_private_key_file


def test_round_trip(keys):
    priv = private_key_from_text(keys.private_text())
    pub = public_key_from_text(keys.public_text())
    assert SigningKeys.from_private(priv).public_text() == keys.public_text()
    assert pub.to_bytes() == keys.public_key.to_bytes()


def test_text_formats(keys):
    assert keys.public_text().startswith("ed25519/")
    assert keys.private_text().startswith("ed25519-private/")
    assert len(keys.public_text().split("/")[1]) == 64


@pytest.mark.parametrize("bad", ["", "ed25519-private/zz", "ed25519-private/abcd", "rsa/00"])
def test_bad_private_key(bad):
    with pytest.raises(KeyFormatError):
        private_key_from_text(bad)


def test_public_key_rejected_as_private(keys):
    with pytest.raises(KeyFormatError, match="public key"):
        private_key_from_text(keys.public_text())


def test_error_never_echoes_key_material():
    secret = "ed25519-private/" + "ab" * 31 + "zz"
    with pytest.raises(KeyFormatError) as exc:
        private_key_from_text(secret)
    assert "ab" * 31 not in str(exc.value)


def test_load_from_env(keys, monkeypatch):
    monkeypatch.setenv("MCP_SCOPE_PRIVATE_KEY", keys.private_text())
    monkeypatch.setenv("MCP_SCOPE_PUBLIC_KEY", keys.public_text())
    assert load_private_key().to_bytes() == keys.private_key.to_bytes()
    assert load_public_key().to_bytes() == keys.public_key.to_bytes()


def test_missing_key(monkeypatch):
    monkeypatch.delenv("MCP_SCOPE_PRIVATE_KEY", raising=False)
    with pytest.raises(KeyFormatError, match="no private key"):
        load_private_key()


def test_key_file_is_owner_only_and_never_overwritten(keys, tmp_path):
    path = tmp_path / "issuer.key"
    write_private_key_file(path, keys)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_private_key(path=path).to_bytes() == keys.private_key.to_bytes()
    with pytest.raises(FileExistsError):
        write_private_key_file(path, keys)


def test_printing_the_keys_does_not_print_the_private_key(keys):
    secret = keys.private_key.to_bytes().hex()
    for text in (repr(keys), str(keys), f"{keys}"):
        assert secret not in text


def test_an_explicit_key_beats_the_environment(keys, monkeypatch):
    monkeypatch.setenv("MCP_SCOPE_PUBLIC_KEY", SigningKeys.generate().public_text())
    assert load_public_key(keys.public_text()).to_bytes() == keys.public_key.to_bytes()

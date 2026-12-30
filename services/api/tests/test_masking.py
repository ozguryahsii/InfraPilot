import pytest

from app.core.logging import scrub
from app.security.egress import prepare
from app.security.masking import Masker

POLICY = {
    "internal_domains": ["kurum.example"],
    "organization_terms": ["Gizli Holding"],
    "customer_terms": ["Müşteri AŞ"],
}


@pytest.fixture
def m():
    return Masker("k" * 40, "org", POLICY, 1)


@pytest.mark.parametrize(
    "raw",
    [
        "ayse.deneme@kurum.example",
        r"KURUM\ayse.deneme",
        "SRV-DB-01",
        "app01.kurum.example",
        "10.20.30.40",
        "192.168.1.7",
        "Gizli Holding",
        "Müşteri AŞ",
        "10000000146",
        "TR330006100519786457841326",
        "0532 123 45 67",
        "Hunter2Parola!",
    ],
)
def test_sensitive_value_never_survives(m, raw):
    prefix = "password=" if raw.startswith("Hunter") else "değer "
    out = m.text(f"olay {prefix}{raw} son")
    assert raw not in out
    assert out.startswith("olay ") and out.endswith("son")


def test_same_entity_same_token_and_case_insensitive(m):
    out = m.text("SRV-DB-01 ile srv-db-01 ve SRV-DB-02")
    toks = [w for w in out.split() if w.startswith("HOST_")]
    assert len(toks) == 3 and toks[0] == toks[1] != toks[2]


def test_investigation_values_are_kept_locally(m):
    s = "powershell.exe CVE-2026-12345 203.0.113.9 2026-12-28 10:00:00"
    assert m.text(s) == s


def test_egress_tokenises_public_indicators_and_restores_only_them(m):
    e = prepare({"t": m.text("10.20.30.40 -> 203.0.113.9 evil.example")}, POLICY)
    assert not e.reasons
    assert "203.0.113.9" not in e.serialized and "evil.example" not in e.serialized
    back = e.restore(e.body["t"])
    assert "203.0.113.9" in back and "10.20.30.40" not in back


@pytest.mark.parametrize(
    "leak",
    [
        "ali.veli (at) kurum",
        "ali@firma.example",
        "password=Gizli12345",
        "10.0.0.5",
        "Gizli Holding",
        "10000000146",
        "-----BEGIN RSA PRIVATE KEY-----",
        "x.kurum.example",
        "AKIAIOSFODNN7EXAMPLE",
    ],
)
def test_residual_scan_blocks_unmasked_payload(leak):
    """Maskeleyici atlanmış olsa bile bağımsız kapı yakalar."""
    assert prepare({"t": f"metin {leak} metin"}, POLICY).reasons


def test_log_scrubber():
    s = scrub("Authorization: Bearer abc.def https://x.sharepoint.com/f?tempauth=SECRET a@b.com password=abc123")
    assert not any(x in s for x in ("abc.def", "tempauth", "a@b.com", "abc123"))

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


# Adların hepsi uydurmadır.
@pytest.mark.parametrize(
    ("raw", "leak"),
    [
        (
            "203.0.113.9 IP'sinin blacklist'e eklenmesi ve elif.ornek kullanıcısının parolasının resetlenmesi",
            "elif.ornek",
        ),
        ("elif.ornek ile oturum açıldı.", "elif.ornek"),
        ("ELIF.ORNEK hesabı kilitlendi", "ELIF.ORNEK"),
        ("Elif.Ornek, adm-elif.ornek ve e.ornek2 denendi", "rnek"),
        ("elif.örnek-deneme bağlandı", "örnek"),
        (r"kurum\elif.ornek ile giriş", "elif.ornek"),
        ("eornek kullanıcısının parolası", "eornek"),
        ("eornek01 kullanıcı hesabı", "eornek01"),
        ("svc_yedek isimli hesap", "svc_yedek"),
        ("Elif Örnek isimli kullanıcı aradı", "Örnek"),
        ("İlgili Elif Örnek kullanıcısı aradı", "Örnek"),
        ("Sayın Elif Örnek,", "Örnek"),
        ("Elif Hanım bilgi verdi", "Elif"),
        ("Etkilenen Kullanıcı Bilgisi : Elif Örnek", "Örnek"),
        ("Hedef Kullanıcı\n\teornek", "eornek"),
        ("Kaynak: x, User Name=eornek, IP yok", "eornek"),
        ("failed login for user eornek7 from host", "eornek7"),
    ],
)
def test_usernames_in_prose_are_masked(m, raw, leak):
    out = m.text(raw)
    assert leak not in out and "USER_" in out, out
    assert "residual:username" not in prepare({"t": out}, POLICY).reasons


@pytest.mark.parametrize(
    "raw",
    [
        "powershell.exe -c (New-Object Net.WebClient).DownloadString",
        "İnceleme bitti.Yeni kayıt açıldı",
        "zararli.example ve indir.xyz adresleri",
        "auth.failure, user.login, destination.port ve policy.hit olayları",
        "Microsoft.Exchange.Management modülü, $wc.downloadfile(x)",
        "ilgili kullanıcının parolası, admin kullanıcısı, bu hesabın sahibi",
        "Tehdit İzleme Ekibi kayitlar.csv dosyasını inceledi",
        "Kullanıcı Sayısı : 5",
    ],
)
def test_technical_text_is_not_mistaken_for_a_person(m, raw):
    assert m.text(raw) == raw
    assert "residual:username" not in prepare({"t": raw}, POLICY).reasons


def test_person_has_one_token_in_every_spelling(m):
    m.discover("elif.ornek kullanıcısının parolası")
    out = m.text("Konu: Elif Örnek / ÖRNEK, ELİF / elif.ornek / KURUM\\elif.ornek / elif.ornek@kurum.example")
    assert out.count("USER_001") == 5 and "USER_002" not in out, out


@pytest.mark.parametrize("raw", ["elif.ornek", "ilk satır\nelif.ornek ikinci", "eornek7 kullanıcısının parolası"])
def test_gate_stops_a_username_the_masker_missed(raw):
    assert "residual:username" in prepare({"t": raw}, POLICY).reasons


LONG_ID = "-".join(["q8Zr2Lk9Xw", "4Tn7Vb1Mc6", "Yp3Hd5Jf0Gs"])


@pytest.mark.parametrize("around", ["{}", "ş{}", "{}ş", "id={}.", "/{}/", "https://zararli.example/a/{}", "satır\n{}"])
def test_keylike_value_is_masked_and_does_not_stop_the_assessment(m, around):
    raw = around.format(LONG_ID)
    assert LONG_ID not in m.text(raw)
    e = prepare({"t": raw}, POLICY)  # maskeleyiciden hiç geçmemiş alan da (ör. bildirim no) kapatılır
    assert LONG_ID not in e.serialized and not e.reasons


def test_gate_still_stops_a_keylike_value_it_cannot_mask():
    assert "residual:high_entropy" in prepare({LONG_ID: "x"}, POLICY).reasons


@pytest.mark.parametrize(
    "raw",
    [
        "https://zararli.example/Assets/Login/Portal1/index",
        "MultipleFailedLogonsFollowedBySuccess2",
        "Windows/System32/Tasks/Microsoft/Updater",
        "/subscriptions/3f2504e0-4f89-41d3-9a0c-0305e82c3301/resourceGroups/Uretim01",
        "HOST_001/INT_IP_001/Kayitlar/Sunucu2",
    ],
)
def test_readable_paths_and_ids_are_kept_and_not_blocked(m, raw):
    assert "[SECRET]" not in m.text(raw)
    assert not prepare({"t": m.text(raw)}, POLICY).reasons

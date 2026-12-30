import time

import pytest
from conftest import BODY, eml

from app.core.errors import ProcessingError
from app.modules.soc.csvlog import parse_bytes, parse_csv
from app.modules.soc.parser import parse_eml


def csv(text: str, **kw):  # noqa: ANN003
    args = {"max_rows": 100, "sample_rows": 5, "tz": "Europe/Istanbul", "deadline": time.monotonic() + 30} | kw
    return parse_csv("a.csv", text.encode() if isinstance(text, str) else text, **args)


def test_session_counters_are_not_double_counted():
    r = csv("SessionID,SrcIP,DstIP,BytesSent\n1,a,b,100\n1,a,b,250\n2,a,b,50\n")
    assert r.totals["bytes_sent"]["value"] == 300


def test_duplicate_rows_count_once_without_session():
    r = csv("Time,SrcIP,DstIP,BytesSent\nt,a,b,100\nt,a,b,100\nu,a,b,100\n")
    assert r.duplicate_rows == 1 and r.totals["bytes_sent"]["value"] == 200


def test_ambiguous_bytes_are_missing_not_guessed():
    assert parse_bytes("1.250") is None and parse_bytes("N/A") is None and parse_bytes("1250") == 1250
    r = csv("SrcIP,DstIP,BytesSent\na,b,1.250\na,b,N/A\n")
    assert r.totals["bytes_sent"]["value"] is None
    assert r.top_flows[0]["bytes_sent"] is None  # 0 diye gösterilmez
    assert any(w["code"] == "BYTES_UNPARSEABLE" for w in r.warnings)


def test_row_limit_is_flagged_as_incomplete():
    r = csv("SrcIP,DstIP,BytesSent\n" + "".join(f"a,b{i},1\n" for i in range(500)))
    assert r.truncated and not r.totals["bytes_sent"]["complete"]


@pytest.mark.parametrize("data", [b"", b"\x00\x01\x02bozuk", b"A" * 5000])
def test_non_eml_is_rejected(settings, data):
    with pytest.raises(ProcessingError) as e:
        parse_eml(data, settings)
    assert e.value.state in ("rejected", "quarantined")


def test_missing_fields_stay_missing(settings):
    m = parse_eml(eml("Merhaba, bir olay oldu.", subject="Bilgi"), settings)
    assert m.severity == "UNKNOWN" and "incident_id" not in m.fields
    codes = {w["code"] for w in m.warnings}
    assert "INCIDENT_ID_MISSING" in codes


def test_executable_attachment_is_quarantined_but_mail_kept(settings):
    m = parse_eml(eml(BODY, files=[("rapor.csv", b"MZ\x90\x00" + b"\x00" * 200)]), settings)
    assert m.attachments[0]["status"] == "quarantined" and m.fields["incident_id"] == "SOC-2026-07001"


def test_path_traversal_filename_is_neutralised(settings):
    m = parse_eml(eml(BODY, files=[("../../etc/passwd.csv", b"User,Action\nx,y\n")]), settings)
    assert "/" not in m.attachments[0]["name"] and ".." not in m.attachments[0]["name"]


def test_too_many_mime_parts(settings):
    s = settings.model_copy(update={"max_attachments": 2})
    m = parse_eml(eml(BODY, files=[(f"{i}.csv", b"User,Action\nx,%d\n" % i) for i in range(5)]), s)
    assert len(m.attachments) == 2 and any(w["code"] == "ATTACHMENT_LIMIT" for w in m.warnings)

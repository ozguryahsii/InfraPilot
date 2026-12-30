"""Deterministik demo sağlayıcısı. Gerçek yapay zekâ değildir; yalnız sentetik veri ve testler içindir."""

from typing import Any

from app.ai.base import ProviderResult

_PLAYBOOK: dict[str, dict[str, list[str]]] = {
    "driver_activity": {
        "hyp": [
            "Planlı bir sürücü/donanım güncellemesi kapsamında yetkili yönetici işlemi olabilir.",
            "İmzasız ya da zafiyetli bir sürücü yüklenerek ayrıcalık yükseltme denenmiş olabilir.",
        ],
        "chk": [
            "Olay saatini planlı değişiklik kayıtlarıyla karşılaştırın.",
            "Yüklenen sürücü paketinin imzasını ve yayıncısını uç noktada doğrulayın.",
            "İşlemi başlatan üst prosesi ve oturum türünü EDR üzerinden inceleyin.",
        ],
    },
    "exchange_admin": {
        "hyp": [
            "Yetkili Exchange yöneticisinin planlı yapılandırma değişikliği olabilir.",
            "Ele geçirilmiş bir yönetici hesabıyla kalıcılık ya da posta yönlendirme denenmiş olabilir.",
        ],
        "chk": [
            "İşlemi yapan hesabın değişiklik talebini doğrulayın.",
            "Değiştirilen kural veya yetkinin önceki halini Exchange denetim kaydından alın.",
            "Aynı hesabın son 24 saatteki oturum açma konumlarını kontrol edin.",
        ],
    },
    "auth_anomaly": {
        "hyp": [
            "Kullanıcı seyahatte ya da VPN üzerinden bağlanıyor olabilir.",
            "Parola denemesi ya da çalınmış kimlik bilgisi kullanımı olabilir.",
        ],
        "chk": [
            "Kullanıcıyla kurumsal kanaldan iletişime geçip oturumu doğrulayın.",
            "Başarısız denemelerden sonra başarılı oturum olup olmadığını inceleyin.",
            "MFA sonucunu ve cihaz uyumluluk durumunu kontrol edin.",
        ],
    },
    "network_traffic": {
        "hyp": [
            "Yedekleme, güncelleme ya da bulut senkronizasyonu kaynaklı meşru yüksek hacim olabilir.",
            "Yetkisiz veri çıkışı ya da komuta-kontrol iletişimi olabilir.",
        ],
        "chk": [
            "Hedef adresin iş amacını ve sahibini doğrulayın.",
            "Kaynak sunucudaki prosesi ve zamanlanmış görevleri inceleyin.",
            "Gönderilen/alınan byte oranını aynı sunucunun olağan trafiğiyle karşılaştırın.",
        ],
    },
    "role_change": {
        "hyp": [
            "Onaylı bir yetki talebinin uygulanması olabilir.",
            "Gereksiz ya da yetkisiz ayrıcalık yükseltme olabilir.",
        ],
        "chk": [
            "Rol atamasının onaylı bir talebi olduğunu doğrulayın.",
            "Atanan rolün süresini ve kapsamını kontrol edin.",
            "İşlemi yapan hesabın olağan yönetim görevlerini doğrulayın.",
        ],
    },
    "process_execution": {
        "hyp": [
            "Sistem yönetimi betiği ya da yazılım dağıtımı olabilir.",
            "Zararlı betik çalıştırma ya da yanal hareket hazırlığı olabilir.",
        ],
        "chk": [
            "Komut satırının tamamını ve betik içeriğini EDR üzerinden inceleyin.",
            "Prosesi başlatan üst prosesi ve kullanıcı oturumunu doğrulayın.",
            "Aynı komutun başka uç noktalarda görülüp görülmediğini araştırın.",
        ],
    },
    "other": {
        "hyp": ["Meşru bir operasyonel işlem olabilir.", "Yetkisiz ya da zararlı bir etkinlik olabilir."],
        "chk": ["SOC sağlayıcısından olayın ham kayıtlarını isteyin.", "Etkilenen varlığın sahibini doğrulayın."],
    },
}
_FIELD_TR = {
    "host": "etkilenen sunucu",
    "user": "kullanıcı",
    "target_user": "hedef kullanıcı",
    "process": "proses",
    "parent_process": "üst proses (parent process)",
    "command_line": "komut satırı",
    "src_ip": "kaynak IP",
    "dst_ip": "hedef IP",
    "country": "konum/ülke",
    "action": "yapılan işlem",
    "role": "rol adı",
    "object": "değiştirilen nesne",
}
_NAME = {
    "driver_activity": "Sürücü etkinliği",
    "exchange_admin": "Exchange yönetim işlemi",
    "auth_anomaly": "Kimlik doğrulama anomalisi",
    "network_traffic": "Ağ trafiği olayı",
    "role_change": "Rol/yetki değişikliği",
    "process_execution": "Proses çalıştırma olayı",
    "other": "Sınıflandırılamayan olay",
}


def _fmt(n: int) -> str:
    return f"{n:,}".replace(",", "\u00a0")  # noktalı binlik ayraç IP adresine benzeyebilir


class MockProvider:
    name = "mock"
    model = "mock-deterministic-1"
    is_mock = True

    def healthcheck(self) -> dict[str, Any]:
        return {"ok": True, "detail": "Demo sağlayıcısı; gerçek AI yanıtı üretmez."}

    def analyze(self, masked_case: dict[str, Any], schema: dict[str, Any]) -> ProviderResult:
        case, ev = masked_case["case"], masked_case["evidence"]
        kind = case["event_type"] if case["event_type"] in _PLAYBOOK else "other"
        obs: list[str] = []
        used: list[str] = []
        score = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}.get(case["source_severity"], 0)

        def cite(e: dict[str, Any], text: str) -> None:
            obs.append(f"{text} ({e['id']})")
            used.append(e["id"])

        for e in ev:
            d = e["data"]
            if e["kind"] == "fields" and len(obs) < 3:
                bits = [
                    f"{lbl} {d[k]}"
                    for k, lbl in (
                        ("host", "sunucu"),
                        ("user", "kullanıcı"),
                        ("process", "proses"),
                        ("src_ip", "kaynak"),
                        ("dst_ip", "hedef"),
                        ("role", "rol"),
                    )
                    if d.get(k)
                ]
                if bits:
                    cite(e, "Bildirimde yer alan alanlar: " + ", ".join(bits))
            elif e["kind"] == "csv_aggregate":
                cite(
                    e,
                    f"Ekte {_fmt(d['row_count'])} kayıt var"
                    + (f", {_fmt(d['duplicate_rows'])} yinelenen satır ayıklandı" if d.get("duplicate_rows") else ""),
                )
                for f, lbl in (("bytes_sent", "gönderilen"), ("bytes_received", "alınan")):
                    t = d.get("totals", {}).get(f)
                    if t and t["value"] is not None:
                        obs.append(
                            f"Kaynak satırlardan hesaplanan {lbl} toplam: {_fmt(t['value'])} byte"
                            + ("" if t["complete"] else " (kısmi)")
                            + f" ({e['id']})"
                        )
                        score += f == "bytes_sent" and t["value"] > 5_000_000_000
                    elif t:
                        obs.append(f"Toplam {lbl} byte hesaplanamadı ({e['id']})")
                res = dict(d.get("top", {}).get("result", []))
                fails = sum(v for k, v in res.items() if k.lower() in ("failure", "failed", "başarısız"))
                if fails >= 10:
                    obs.append(f"{_fmt(fails)} başarısız deneme görülüyor ({e['id']})")
                    score += 1
                    if any(k.lower() in ("success", "başarılı") for k in res):
                        obs.append(f"Aynı ekte başarılı oturum da var ({e['id']})")
                        score += 1
            elif e["kind"] == "text" and e["id"] not in used and len(used) < 5:
                cite(e, "SOC açıklaması değerlendirmeye alındı")
        codes = {w["code"] for w in masked_case["warnings"]}
        if "PROMPT_INJECTION_SUSPECTED" in codes and ev:
            obs.append(
                f"İçerikte analiz bileşenine talimat vermeye çalışan şüpheli metin var; dikkate alınmadı ({ev[0]['id']})"
            )
            score += 1
        missing = [f for w in masked_case["warnings"] if w["code"] == "FIELDS_MISSING" for f in w.get("fields", [])]
        unknowns = [f"{_FIELD_TR.get(f, f).capitalize()} bilgisi bulunmuyor." for f in dict.fromkeys(missing)]
        if "ATTACHMENT_QUARANTINED" in codes:
            unknowns.append("Karantinaya alınan ek incelenmedi.")
        if codes & {"CSV_ROW_LIMIT", "PARSE_TIME_LIMIT"}:
            unknowns.append("Ek dosyanın tamamı işlenemedi; sonuçlar kısmidir.")
        unknowns.append("Olay saatine ait planlı değişiklik kaydı bu veride yok.")
        similar = masked_case["similar_cases"]
        if len(missing) >= 2 or not used:
            verdict, conf = "needs_review", "low"
        elif score >= 4:
            verdict, conf = "likely_malicious", "medium"
        elif score >= 2:
            verdict, conf = "suspicious", "low" if missing else "medium"
        elif (
            case["source_severity"] in ("LOW", "INFORMATIONAL")
            and similar
            and all(c["verdict"] in ("benign_true_positive", "false_positive") for c in similar)
        ):
            verdict, conf = "likely_benign", "low"
        else:
            verdict, conf = "needs_review", "low"
        checks = list(_PLAYBOOK[kind]["chk"])
        if similar:
            checks.append("Benzer vakalardaki karar gerekçesinin bu olay için de geçerli olduğunu bağımsız doğrulayın.")
        ref = case.get("provider_incident_id") or case["case_id"]
        summary = f"{_NAME[kind]}: “{case['title']}”. Kaynak önem derecesi {case['source_severity']}. " + (
            "Kanıtlar kesin hüküm için yeterli değil."
            if verdict == "needs_review"
            else "Kanıtlar analist doğrulaması gerektiriyor."
        )
        out = {
            "summary_tr": summary,
            "source_severity": case["source_severity"],
            "ai_assessment": verdict,
            "confidence": conf,
            "evidence_ids": list(dict.fromkeys(used)) or ([ev[0]["id"]] if ev else []),
            "observations": obs or ["Yapılandırılmış gözlem çıkarılamadı."],
            "hypotheses": _PLAYBOOK[kind]["hyp"],
            "unknowns": unknowns,
            "recommended_checks": checks,
            "similar_case_ids": [c["case_id"] for c in similar],
            "draft_reply_tr": f"Merhaba,\n\n{ref} numaralı bildirim incelemeye alındı. Değerlendirmeyi tamamlamak için şu "
            "adımlar yürütülecek:\n- " + "\n- ".join(checks[:3]) + "\n\nSonuç analist onayından sonra paylaşılacaktır.",
        }
        return ProviderResult(out, self.model, 0, 0, 0.0)

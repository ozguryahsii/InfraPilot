# Test planı ve sonuçlar

## Çalıştırma

```bash
# Sunucu testleri: ayrı bir infrapilot_test veritabanını her seferinde baştan kurar
docker run -d --name ip-test-db -e POSTGRES_USER=infrapilot -e POSTGRES_PASSWORD=owner -e POSTGRES_DB=infrapilot -p 127.0.0.1:55432:5432 postgres:16-alpine
make test

# Tarayıcı testleri: çalışan demo ortamına karşı, veriyi değiştirir
docker compose up --build -d
make e2e
```

Başka bir PostgreSQL için `TEST_OWNER_URL` verin; bu rol veritabanı oluşturabilmelidir. **Üretim sunucusunu göstermeyin.**

## Son sonuç (31 Aralık 2026)

| Takım | Sonuç |
|---|---|
| Sunucu (pytest, gerçek PostgreSQL 16, kısıtlı uygulama rolü) | 206 / 206 geçti |
| Arayüz bileşenleri (vitest) | 10 / 10 geçti |
| Tarayıcı (Playwright, Compose konteynerlerine karşı) | 19 / 19 geçti |
| Erişilebilirlik (axe, WCAG 2 A/AA otomatik kuralları, koyu ve açık tema) | İhlal yok (19 testin 2'si) |
| Bağımlılık taraması (pip-audit, npm audit), 30 Aralık | Bilinen açık yok |
| Temiz kurulum (`docker compose up --build`), 30 Aralık | Çalıştı |
| Üretim kipi açılışı (sahte Entra kimlikleriyle), 30 Aralık | Açıldı; demo girişi, demo verisi ve API belgesi kapalı |

## Zorunlu kabul testleri

| Şart | Kanıt | Durum |
|---|---|---|
| Kurumlar arası ve rol aşımı | `test_authz.py`: tüm uç noktalar oturumsuz 401; 21 rol denemesi; ikinci kurum hiçbir kaydı görmez | Geçti |
| İzleyici karar veremez, ayar değiştiremez | `test_role_limits`, E2E "izleyici yalnız okur" | Geçti |
| EML ve CSV'de prompt injection | `test_prompt_injection_has_no_effect` | Geçti, demo motoruyla |
| Nöbetçi sırlar istek, veritabanı, log, denetim ve hatada yok | `test_leakage.py` | Geçti (aşağıdaki sınırla) |
| Kapı hatasında gönderim yok | `test_gate_failure_means_no_egress` | Geçti |
| Eksik değer uydurulmaz | `test_ambiguous_bytes_are_missing_not_guessed`, `test_invented_or_malformed_output_is_not_shown` | Geçti |
| AI zaman aşımı ve hız sınırı | `test_ai_timeout_keeps_incident_and_retries`, `test_ai_adapters.py` | Geçti, sahte sunucuyla |
| Graph 401, 403, 429, sayfalama, yönlendirme | `test_graph.py` | Geçti, **sahte HTTP ile** |
| Kendi oturumuyla OneDrive: bağlanma, düğmeyle ve aralıkla çekme, token yenileme, bağlantıyı kesme | `test_onedrive.py` | Geçti, **sahte Microsoft yanıtlarıyla** |
| Copilot: bağlanma, izin denetimi, maskeli istek, web araması kapalı, vaka dışı kaynaklı yanıtın reddi, otomatik yorumlama | `test_copilot.py` | Geçti, **sahte Microsoft yanıtlarıyla** |
| Vakaları temizleme: onaysız silmez, ayarlar kalır, örnek vakalar geri gelmez, üretimde çalışmaz | `test_clear_cases.py` | Geçti |
| Düz cümlede geçen kullanıcı adı (`ad.soyad`, "x kullanıcısı", "Ad Soyad isimli", tablo hücresi) maskelenir; kaçarsa kapı durdurur; teknik adlar bozulmaz | `test_masking.py` | Geçti, uydurma adlarla |
| Anahtara benzeyen değer gönderimi durdurmadan kapatılır | `test_masking.py` | Geçti |
| Temizlenen vaka aynı OneDrive dosyasından yeni maskelemeyle geri gelir | `test_onedrive.py` | Geçti, **sahte Microsoft yanıtlarıyla** |
| Dosya değişikliği, yeniden deneme, tekrar | `test_pipeline.py` | Geçti |
| Bozuk ve büyük dosya | `test_parsing.py`, `test_bad_files_do_not_create_incidents` | Geçti |
| Her etkin düğme ve filtre | `e2e/app.spec.ts` | Geçti |

## Test edilmeyenler

- **Gerçek OneDrive, ilk denemenin ötesinde.** 31 Aralık 2026'da kullanıcı kendi hesabını bağladı: üç bağlantı denetimi geçti (izin tek klasörle sınırlı, klasör okunuyor, dışarıdaki dosya reddediliyor) ve dört gerçek e-posta geldi. Aralıkla çekme, token yenileme ve hız sınırı canlıda denenmedi. Kontrol listesi: [GRAPH-SETUP](GRAPH-SETUP.md#kabul-testi).
- **Gerçek Entra ID girişi.** Akış yazıldı, bir tenant ile denenmedi.
- **Gerçek AI modeli, tek deneme dışında.** 31 Aralık 2026'da kullanıcı kendi hesabıyla bir sentetik vakayı Copilot'a (beta API) yorumlattı: yanıt 38 saniyede geldi, kanıt denetiminden geçti, ancak uzundu. İstem bunun üzerine kısaltıldı (`soc-tr-2`); **yeni istem gerçek Copilot'ta henüz denenmedi**. Değerlendirme kalitesi hakkında bir iddia yok; prompt injection sonucu gerçek modelde tekrarlanmalı.
- **Power Automate akışı.** Yalnız kılavuz.
- Yük testi, yedekten dönüş, sızma testi, Safari/Firefox, ekran okuyucuyla elle deneme.

## Bilinen sınırlar

- Kişi adı yalnız `ad.soyad` biçiminden ya da yanındaki sözcükten ("kullanıcısı", "isimli", "Sayın", "Bey", "Hanım") tanınır. Bağlamsız geçen "Ad Soyad" ve noktasız hesap adı kaçabilir.
- Bağlamsız geçen bir parola sözcüğü (yanında "parola", "password" gibi bir ifade yoksa) maskeleyici tarafından tanınmaz. Testler bu durumu açıkça ayrı tutar.
- Demo vaka seti küçüktür ve doğruluk ölçüsü olarak kullanılamaz.

## Ölçülecek başarı göstergeleri

Pilotta öncesi ve sonrası ölçün: vaka başına inceleme süresi, düzeltilen AI önerisi oranı, ayrıştırma başarısı, eksik kanıt oranı, benzer vaka kullanımı, eşitleme gecikmesi. Genel bakış ekranı bunların bir bölümünü gösterir.

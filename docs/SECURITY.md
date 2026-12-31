# Güvenlik

## Sınırlar

- Kaynak klasör salt okunurdur; uygulama e-posta göndermez, OneDrive'da dosya değiştirmez, vaka kapatmaz.
- Tarayıcıya ve depoya sır konmaz. Sırlar `secrets/` klasöründen dosya adıyla okunur.
- Ham ileti saklanmaz. Yetkili kişi gerekçe yazarak kaynaktan anlık okur; işlem denetime yazılır, yanıt önbelleğe alınmaz.

## Tehditler ve önlemler

| Tehdit | Önlem | Test |
|---|---|---|
| Başka kurumun verisine erişim | Her sorguda kurum süzgeci, yabancı kayıt için 404 | `test_authz.py` |
| Rol aşımı | Sunucuda uç nokta başına yetki; yönetici karar veremez, analist ayar değiştiremez | `test_authz.py` |
| CSRF ve oturum | HttpOnly, SameSite çerez, CSRF başlığı, Origin denetimi, sunucuda iptal | `test_authz.py` |
| E-posta ya da CSV içinde prompt injection | İçerik veri olarak sarılır, modele araç verilmez, yanıt şemadan geçer, durum değiştirmez | `test_leakage.py` |
| Sırrın AI'a, loga ya da denetime sızması | İki aşamalı maske, bağımsız kapı, log süzgeci, içerik taşımayan hata kayıtları | `test_leakage.py`, `test_masking.py` |
| Uydurma kanıt | Kanıt numarası, IP ve CVE denetimi; hesaplanamayan değer boş kalır | `test_leakage.py`, `test_parsing.py` |
| Zararlı ya da dev dosya | Boyut, satır, ek ve süre sınırı; çalıştırılabilir ek karantinada | `test_parsing.py` |
| Graph üzerinden fazla yetki | Token rolü tam olarak `Files.SelectedOperations.Selected` değilse bağlantı reddedilir | `test_graph.py` |
| Kullanıcı oturumuyla okumada token sızması ya da fazla yetki | Token yalnız bellekte; loga, veritabanına ve tarayıcıya yazılmaz. Geniş kapsamlı token ve yenileme reddedilir. PKCE, tek kullanımlık ve tarayıcıya bağlı dönüş | `test_onedrive.py` |
| İndirme adresinin kötüye kullanımı | Yalnız https ve beklenen Microsoft uçları; başka hosta kimlik başlığı gitmez | `test_graph.py` |
| Denetim kaydının değiştirilmesi | Uygulama rolünde UPDATE/DELETE yok, ayrıca trigger | `test_authz.py` |
| CSV dışa aktarımında formül | Tehlikeli başlangıçlar kaçırılır | `test_pipeline.py` |

## Maskeleme

Her zaman maskelenir: parola ve anahtarlar, kullanıcı adları, e-posta, TCKN, kart/IBAN ve tanınmayan CSV kolonlarının tamamı. Sunucu adı, iç IP, AD etki alanı, kurum ve müşteri adları varsayılan olarak maskelenir; kapatmak risk onayı ister ve denetime yazılır.

Genel IP, dış alan adı ve hash'ler analistin işi için yerelde açık kalır, AI'a giderken token olur.

**Bilinen sınırlar.** Desen tabanlı maskeleme eksiksiz olamaz:
- Düz cümlede kullanıcı adı `ad.soyad` biçiminden ya da yanındaki sözcükten ("x kullanıcısı", "Ad Soyad isimli") tanınır. Bağlamsız geçen bir kişi adı ya da parola, sözlükte veya vakanın alanlarında yoksa tanınmaz.
- Anahtara benzeyen uzun diziler (oturum kimliği, izleme numarası) da kapatılır; ayırt edilemez ve AI değerlendirmesi için gerekmez.
- Maskeleme e-posta gelirken yapılır. Maskeleme kuralı ya da listesi değişince eski vakalar değişmez: `clear-cases` ile temizleyip yeniden çekin.
- `ad.soyad (at) kurum` gibi yazımlar yerel görünümde kalır; AI'a gönderim engellenir.
- Bu yüzden kurum, müşteri ve alan adı listelerini canlıdan önce doldurun ve *Maskeleme testi* ekranını kullanın.

## Dış AI

Beş koşulun tümü gerekir: sunucuda `EXTERNAL_AI_ENABLED`, yöneticinin notlu onayı, https uç nokta, `EGRESS_ALLOWED_HOSTS` içinde host, okunabilir anahtar dosyası. Model ya da uç nokta değişirse onay düşer.

### Microsoft 365 Copilot

Anahtar dosyası yerine kullanıcının kendi oturumu kullanılır; öteki dört koşul aynen geçerlidir ve ayrıca kendi `PSEUDONYM_KEY` değeriniz gerekir. Kayıt kimlikleri değişirse onay düşer ve oturumlar kapanır.

**Proje dokümanından bilinçli sapma:** doküman `Mail.Read` ve `Sites.Read.All` gibi geniş izinleri yasaklar. Microsoft bu API için yedi geniş okuma iznini birden şart koştuğundan, proje sahibi 31 Aralık 2026'da bu sağlayıcı için kabul etti. İzinler ayrı bir Entra kaydındadır; OneDrive bağlantısı bu izinlerle açılmaz. InfraPilot bu izinlerle posta, Teams ya da SharePoint'e istek göndermez, yalnız iki Copilot adresini çağırır. Yine de token çalınırsa bu verileri okuyabilir; bu yüzden yalnız bellekte tutulur.

Copilot'un kurum verisine bakması kapatılamaz. Web araması her iletide kapatılır; alıntı ya da dış kaynak bildiren ve maskelenmemiş değer içeren yanıt saklanmaz ve gösterilmez. Kaynak bildirmeyen bir yanıtın yalnız vakaya dayandığı kesin değildir. Karar: [ADR 0010](ADR/0010-copilot-chat-api.md).

Varsayılan Anthropic modeli 30 günlük veri saklama gerektirir ve sıfır saklama sözleşmesiyle kullanılamaz. Sözleşmenizi etkinleştirmeden önce doğrulayın. Sağlayıcı isteği reddederse başka modele otomatik geçilmez.

## Anahtar yenileme ve iptal

| Sır | Yenileme | Acil iptal |
|---|---|---|
| Graph sertifikası | Entra'ya yenisini ekleyin, `secrets/graph_certificate.pem` ve parmak izini değiştirin, `api` ile `worker` servislerini yeniden oluşturun, eskisini silin | Entra'da sertifikayı ya da klasör iznini kaldırın |
| OneDrive oturumu (kullanıcı) | Yeniden bağlanın; token diskte tutulmaz | **Bağlantıyı kes**; onay için Entra'da kurumsal uygulama kaydını silin |
| OIDC istemci sırrı | Dosyayı değiştirip `api` servisini yeniden başlatın | Entra'da sırrı silin |
| Copilot oturumu (kullanıcı) | Yeniden bağlanın; token diskte tutulmaz | **Bağlantıyı kes**; onay için Entra'da "InfraPilot Copilot" kurumsal uygulama kaydını silin |
| AI anahtarı | Dosyayı değiştirin | Sağlayıcıda iptal edin, `EXTERNAL_AI_ENABLED=false` |
| `PSEUDONYM_KEY` | Yenilenirse eski vakalardaki varlıklar yenileriyle eşleşmez | Aynı |
| Veritabanı parolaları | `ALTER ROLE … PASSWORD`, sonra `.env` | Aynı |

## Canlıya almadan önce

Bunlar kurum kararıdır; uygulama hiçbirini kendiliğinden yapmaz:

- [ ] Bilgi güvenliği ve veri işleme (KVKK) onayı
- [ ] Entra uygulama kaydı, yönetici onayı ve klasöre `read` ataması
- [ ] Gerçek tenant'ta olumlu ve olumsuz erişim testinin kaydı ([GRAPH-SETUP](GRAPH-SETUP.md))
- [ ] Power Automate akışı için DLP ve sahiplik onayı
- [ ] Dış AI kullanılacaksa sözleşme, saklama süresi ve bölge onayı
- [ ] OneDrive ve veritabanı için saklama süresi (uygulama otomatik silmez)
- [ ] Yedekleme ve geri yükleme testi
- [ ] Sunucu, TLS, disk şifreleme, izleme ve işletim sorumlusu
- [ ] Demo ayarlarının kaldırıldığının doğrulanması

## Açık bildirmek

Depo herkese açıktır. Güvenlik açığını issue olarak açmayın, depo sahibine özel olarak iletin. Gerçek SOC iletisi, log ya da anahtarı depoya eklemeyin.

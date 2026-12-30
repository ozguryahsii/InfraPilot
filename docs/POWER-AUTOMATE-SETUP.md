# Power Automate akışı

> Akış oluşturulmadı ve denenmedi. Bağlayıcı kullanımı kurumunuzun DLP politikasına bağlıdır; önce onay alın.

Akış, SOC e-postasını olduğu gibi `.eml` olarak ayrılmış OneDrive klasörüne kopyalar. Özgün iletiyi taşımaz, silmez, iletmez.

## Adımlar

1. **Otomatik bulut akışı**, tetikleyici: *Office 365 Outlook, When a new email arrives (V3)*
   | Alan | Değer |
   |---|---|
   | Folder | Inbox ya da SOC alt klasörü |
   | From | SOC sağlayıcısının doğrulanmış adresleri |
   | Subject Filter | `SOC OLAY BİLDİRİMİ` (gerçek konu varyasyonlarıyla deneyin) |
   | Only with Attachments | No |
   | Include Attachments | No |
2. ***Export email (V2)***: Message Id = tetikleyicideki Message Id. Original Mailbox Address boş.
3. ***OneDrive for Business, Create file***
   | Alan | Değer |
   |---|---|
   | Folder Path | `/InfraPilot/SOC/Incoming` |
   | File Name | `concat(formatDateTime(utcNow(),'yyyyMMddTHHmmssfffZ'),'-',guid(),'.eml')` |
   | File Content | Export email çıktısı |
4. **Hata dalı.** 2. ve 3. adım için *Run after: has failed, has timed out* ile kendinize kısa bildirim gönderin. İçeriği değil, yalnız çalıştırma kimliğini ekleyin.
5. **Gizlilik.** 1–3. adımların ayarlarında *Secure Inputs* ve *Secure Outputs* açın. Akışı kişisel değil, sorumlusu belli bir iş hesabına bağlayın.
6. `GRAPH_SENDER_ALLOWLIST` değerine aynı gönderenleri yazın. Konu ve gönderen filtresi kimlik doğrulama değildir; uygulama ikinci kez denetler ve listede olmayanı karantinaya alır.

## Kabul testi

Sentetik iletilerle: eksiz, CSV ekli, Türkçe karakterli konu ve ek adı, aynı iletinin tekrarı, aynı olayın güncellemesi, şifreli ya da korumalı ileti, büyük ek, listede olmayan gönderen.

Haftalık olarak SOC sağlayıcısının gönderdiği olay sayısını InfraPilot'taki sayıyla karşılaştırın. Akış **her iletiyi yakalar varsaymayın**:

- Bağlayıcı sayfasında ileti içeriği için 49 MB üst sınırı yazıyor. InfraPilot sınırı 20 MB'tır.
- Tetikleyici gecikebilir; klasörler arasında taşınan eski iletiler atlanabilir.
- Korumalı iletinin gövdesi okunamaz. InfraPilot bunları karantinada gösterir.
- Export email (V2) için ara sıra bozuk çıktı bildiren kullanıcılar var. Bozuk dosya *İşler* ekranında görünür.

Kaynak: [Power Automate e-posta tetikleyicileri](https://learn.microsoft.com/en-us/power-automate/email-triggers).

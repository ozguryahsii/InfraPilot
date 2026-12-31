# 0010: Yorumlama için Copilot Chat API (beta)

**Durum:** Kabul edildi, 2026-12-31. Gerçek hesapta denenmedi.

**Bağlam.** Proje sahibi vakaların kendi Microsoft 365 Copilot lisansıyla, uygulamanın içinden ve API ile yorumlanmasını istiyor. Kuruluş genelinde izin ve kopyala-yapıştır istemiyor.

**Karar.** Microsoft Graph beta Copilot Chat API. Ayrı Entra kaydı, authorization code + PKCE, istemci sırrı yok, tek hesap için onay, token yalnız bellekte. Veri iletinin içinde ve en çok 12.000 karakter kanıtla gider. Yanıt aynı şema ve kanıt denetiminden geçer; vaka dışı kaynak bildiren yanıt reddedilir. Yorumlama işleri oturumun bulunduğu API sürecinde çalışır.

**Sonuçlar.** API yedi geniş okuma iznini birlikte şart koşar; bu, proje dokümanındaki izin kuralından proje sahibinin onayıyla sapmadır ve yalnız bu kayıtla sınırlıdır. Copilot'un kurum verisine bakması kapatılamaz. Beta API üretim için desteklenmez.

**Elenenler.** Work IQ API: kuruluş genelinde kayıt ister. İzinleri "InfraPilot" kaydına eklemek: token bütün onaylı izinleri taşır, OneDrive bağlantısının dar kalması bozulur.

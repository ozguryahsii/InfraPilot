# 0009: OneDrive'ı kullanıcının oturumuyla okuma

**Durum:** Kabul edildi, 2026-12-31. Gerçek tenant'ta denenmedi.

**Bağlam.** İlk kullanım yereldir ve tek kişiliktir. Kullanıcı kuruluş genelinde izin vermek istemiyor; klasör sınırı, salt okuma ve "dosyalar bilgisayara eşitlenmez" kuralı sürüyor. Vakalar düğmeyle, istenirse aralıklarla çekilecek.

**Karar.** Temsilci `Files.SelectedOperations.Selected` izni, tek hesap için onay ve klasöre `read` ataması. Oturum authorization code + PKCE ile açılır, istemci sırrı yoktur. Kimlikler ekrandan girilir ve kaynağın ayarında tutulur; sır alanı yoktur. Token yalnız API sürecinin belleğindedir. `offline_access` yalnız kullanıcı aralıklı çekmeyi açarsa istenir. AI'ya gönderim varsayılan olarak "Yorumla" düğmesini bekler.

**Sonuçlar.** Uygulama yeniden başlayınca yeniden bağlanmak gerekir. OneDrive işleri worker'da değil API sürecinde çalışır, bu yüzden API tek süreç kalmalıdır. Sertifikalı uygulama izni (GRAPH-SETUP.md) kurum genelindeki kullanım için durur.

**Elenenler.** `Files.Read`: onayı kolaydır ama bütün OneDrive'ı açar. Refresh token'ı veritabanında saklamak: yerel kullanımda gereksiz risk.

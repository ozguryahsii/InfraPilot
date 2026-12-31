# Graph yetkisi

Durum: kabul edildi, 2026-12-30

**Karar.** Token rolü tam olarak `Files.SelectedOperations.Selected` olmalı; eksik ya da fazlası reddedilir. Drive ve klasör kimliği yalnız sunucu ortamından okunur.

**Neden.** Fazla yetkiyi sessizce kabul etmek, klasör sınırını anlamsız kılar. Kimliklerin ekrandan değişmesi, yöneticinin kapsamı genişletmesine yol açardı.

**Sonuç.** Klasör izninin alt dosyalara geçtiği gerçek tenant'ta doğrulanmalı. Delta Query sonraya bırakıldı.

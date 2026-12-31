# İki aşamalı maskeleme

Durum: kabul edildi, 2026-12-30

**Karar.** İç varlıklar ve sırlar saklanmadan önce maskelenir. Dış IP, alan adı ve hash'ler yerelde kalır, yalnız AI isteğinde token'a çevrilir. İstekten önce ayrı desenlerle ikinci tarama yapılır; bulgu varsa gönderim olmaz.

**Neden.** Analist dış göstergeleri görmeden inceleme yapamaz, ancak bunların modele gitmesi gerekmez. İkinci tarama, maskeleyicideki bir hatayı yakalamak içindir.

**Sonuç.** Bazı temiz vakalar da engellenebilir; gizlilik öncelikli seçildi. Asıl değerler saklanmadığı için geri çevrilemez, ham içerik kaynaktan okunur.

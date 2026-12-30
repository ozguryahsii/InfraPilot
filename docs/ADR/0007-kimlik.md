# Kimlik ve roller

Durum: kabul edildi, 2026-12-30

**Karar.** Demo girişi yalnız demo modunda ve localhost'ta. Üretimde Entra ID (kod akışı, PKCE). Kullanıcı önceden tanımlı olmalı. Yönetici vaka kararı veremez; ham içerik ayrı bir yetkidir.

**Neden.** Görev ayrılığı ve tenant'taki herkesin kendiliğinden erişmemesi.

**Sonuç.** Kullanıcı komutla eklenir; ekrandan rol ve ham içerik yetkisi değiştirilir.

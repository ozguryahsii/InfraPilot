# Firewall byte hesabı

Durum: kabul edildi, 2026-12-30

**Karar.** Oturum numarası varsa oturum başına en yüksek sayaç alınır. Yoksa birebir aynı satırlar bir kez sayılır. `1.250` gibi belirsiz değerler okunmaz. Geçerli satır yoksa sonuç "Hesaplanamadı" olur.

**Neden.** Firewall'lar aynı oturumu artan sayaçla tekrar yazabilir; toplamak hacmi şişirir. Belirsiz sayıyı tahmin etmek kanıt uydurmaktır.

**Sonuç.** Sayacı artımlı yazan ürünlerde toplam eksik çıkar. Yeni bir log kaynağı eklenince kural o ürünle doğrulanmalı.

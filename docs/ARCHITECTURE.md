# Mimari

```mermaid
flowchart LR
  subgraph M365[Kurumsal M365 tenant]
    A[SOC e-postası] --> B[Power Automate] --> C[(OneDrive: Incoming)]
  end
  C -->|Graph, salt okunur| W[Worker]
  W -->|maskeli| D[(PostgreSQL)]
  D --> G{Çıkış kapısı}
  G -->|temiz ve onaylı| P[AI sağlayıcısı]
  G -->|şüpheli| X[Gönderim yok]
  P --> V[Şema ve kanıt denetimi] --> D
  D --> API --> UI[Tarayıcı]
```

| Servis | Görev |
|---|---|
| `web` | Statik arayüz, güvenlik başlıkları ve `/api` vekili. Dışarı açılan tek port, yalnız `127.0.0.1` |
| `api` | Oturum, yetki, sorgular ve komutlar. Uzun işi kuyruğa bırakır |
| `worker` | Kaynağı dinler, dosyayı işler, AI değerlendirmesi üretir |
| `setup` | Şema ve demo verisi; biter ve kapanır. Tablo sahibi rolünü yalnız bu servis kullanır |
| `db` | PostgreSQL 16, yalnız iç ağda |

## Bir dosyanın yolu

1. **Eşitleme.** 2–5 dakikada bir seçili klasör listelenir. `drive + item + eTag` daha önce görülmediyse iş açılır.
2. **İndirme.** Dosya belleğe okunur, diske yazılmaz. SHA-256 aynıysa yineleme sayılır.
3. **Ayrıştırma.** Gönderen listesi, boyut, ek sayısı ve süre sınırları uygulanır. Çalıştırılabilir içerik ve arşivler karantinaya alınır, açılmaz.
4. **Saklama maskesi.** Kişi, sunucu, iç IP, kurum adı ve sırlar veritabanına yazılmadan token olur.
5. **Vaka.** Kaynak vaka numarası varsa mevcut vakaya yeni **kanıt sürümü** eklenir; yoksa yeni vaka açılır. Verilmiş karar silinmez, "yeni kanıt var" olarak işaretlenir.
6. **Çıkış kapısı.** Dış IP, alan adı ve hash'ler de token'a çevrilir. Bağımsız ikinci tarama bir şey bulursa istek gönderilmez.
7. **Değerlendirme.** Yanıt şemaya, var olan kanıt numaralarına ve verilen benzer vakalara karşı denetlenir. Kanıtta olmayan IP ya da CVE içeren yanıt gösterilmez.
8. **Analist kararı.** Vaka durumunu ve kararı yalnız analist değiştirir. Onayladığı not benzer vakalarda örnek olur.

## Dayanıklılık

- Kuyruk PostgreSQL üzerindedir (`FOR UPDATE SKIP LOCKED`). İşler kira süreli alınır; worker ölürse iş yeniden alınır, eski worker sonuç yazamaz.
- Geçici hatalar artan beklemeyle 5 kez denenir, `Retry-After` dikkate alınır. Sonunda iş "başarısız" görünür ve elle yeniden denenir.
- Aynı iş, aynı dosya ve aynı ileti ikinci kez vaka üretmez.

## Veri modeli

Kurum verisi taşıyan her tablo `organization_id` içerir ve her sorgu buna göre süzülür. `incidents` → `evidence_versions` → `evidence_rows` (E-001…), `analyses`, `analyst_reviews` (sürümlü), `knowledge_items`. `audit_events` tablosuna yalnız ekleme yapılabilir. `entity_tokens` asıl değeri değil, anahtarlı HMAC'ini tutar.

## Yeni modül eklemek

`services/api/app/modules/<ad>` ve `apps/web/src/pages` altına eklenir. Kimlik, denetim, maskeleme, kuyruk ve AI adaptörü ortaktır; modül bunları yeniden yazmaz.

Kararların gerekçeleri: [ADR](ADR/).

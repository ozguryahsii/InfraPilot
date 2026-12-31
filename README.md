# InfraPilot AI

Kurumsal IT, güvenlik ve operasyon platformu. Bu sürümde **SOC Analisti** modülü çalışır: yönetilen SOC bildirimlerini (EML ve CSV ekleri) alır, ayrıştırır, maskeler, kanıta bağlı AI değerlendirmesi üretir ve kararı analiste bırakır. Diğer beş modül menüde yalnız "Planlandı" olarak görünür.

> **Durum:** Demo ortamı uçtan uca çalışır ve yalnız sentetik veri kullanır. Gerçek Microsoft Graph, Entra ID ve dış AI bağlantıları kodda vardır, ancak **gerçek bir hesapla test edilmemiştir** ve varsayılan olarak kapalıdır. Demo ekranındaki AI değerlendirmeleri kural tabanlı bir motordan gelir, gerçek model yanıtı değildir.

## Hızlı başlangıç

Gereken: Docker Desktop ya da Docker Engine ile Compose v2.

```bash
git clone https://github.com/ozguryahsii/InfraPilot.git
cd InfraPilot
docker compose up --build
```

Komut veritabanını kurar, şemayı uygular ve sentetik veriyi yükler. Ardından <http://localhost:8080> adresini açın.

| Demo kullanıcısı | Yetki |
|---|---|
| Demo Analist | İnceler, karar verir, bilgi notu onaylar |
| Demo Kıdemli Analist | Analist yetkisi ve gerekçeyle ham içerik görüntüleme |
| Demo Yönetici | Bağlantı, maskeleme, AI ve kullanıcı ayarları; vaka kararı veremez |
| Demo İzleyici | Yalnız okur |

Parola yoktur; giriş ekranında rol seçilir. Demo girişi yalnız `localhost` adresinde çalışır ve üretimde uygulama bu ayarla açılmaz.

**Denemek için:** Demo Analist ile girin, *Vakalar* sayfasında **Yeni vakaları getir** düğmesine basın. Bir yeni vaka ve bir vaka güncellemesi gelir.

**Demo verisini sıfırlamak** (tüm yerel verinizi siler):

```bash
docker compose run --rm setup python -m app.cli reset-demo
```

**Yalnız vakaları silmek** (kendi maillerinizle denemeden önce):

```bash
docker compose run --rm setup python -m app.cli clear-cases
```

Ne silineceğini sayılarıyla yazar ve onay ister. Bütün vakalar, onlardan üretilenler ve sentetik vaka kaynağı silinir; örnek vakalar yeniden başlatınca geri gelmez. Copilot ve OneDrive bağlantı bilgileri, maskeleme ayarları, kullanıcılar ve denetim kaydı kalır. Klasördeki mailler bir sonraki **Yeni vakaları getir** ile yeniden alınır.

**Durdurmak:** `docker compose down`. Veritabanı birimini de silmek için `docker compose down -v`.

## Yapı

```
apps/web              React arayüzü (TR/EN, koyu/açık)
services/api          FastAPI, worker, migrasyonlar, testler
packages/contracts    OpenAPI ve üretilen TypeScript tipleri
tests/fixtures        Sentetik EML örnekleri
infra                 nginx ve veritabanı rolü
docs                  Mimari, güvenlik, kurulum kılavuzları, test raporu, ADR
```

## Demo ve üretim farkı

| | Demo | Üretim |
|---|---|---|
| Giriş | Rol seçimi, yalnız localhost | Entra ID (OIDC) |
| Kaynak | Bellekte üretilen sentetik klasör | Microsoft Graph, seçili tek klasör, salt okunur |
| AI | Kural tabanlı demo motoru | Kurum içi model ya da onaylı dış sağlayıcı |
| Anahtar ve parolalar | Depodaki bilinen demo değerleri | Zorunlu olarak değiştirilir; demo anahtarıyla açılmaz |

Üretim için `.env.example` dosyasını `.env` adıyla kopyalayın ve en az şunları ayarlayın:

`APP_ENV=production`, `AUTH_MODE=oidc`, `OIDC_TENANT_ID`, `OIDC_CLIENT_ID`, `PUBLIC_ORIGIN=https://…`, `ALLOWED_HOSTS`, `COOKIE_SECURE=true`, `PSEUDONYM_KEY`, `DB_OWNER_PASSWORD`, `APP_DB_PASSWORD`.

Entra uygulamasında yönlendirme adresi `PUBLIC_ORIGIN/api/v1/auth/oidc/callback` olmalıdır. İstemci sırrı `secrets/oidc_client_secret` dosyasına yazılır. TLS'i öndeki kurumsal ters vekil sonlandırır; Compose yalnız `127.0.0.1` üzerinde dinler. Demo veritabanını üretime çevirmeyin, boş bir birimle başlayın.

Üretimde kurum ve ilk kullanıcılar komutla açılır. Tanımlı olmayan hesap, tenant içinde olsa bile giremez:

```bash
docker compose run --rm setup python -m app.cli create-org kurum "Kurum Adı"
docker compose run --rm setup python -m app.cli create-user kurum <entra-nesne-kimligi> "Ad Soyad" admin
```

Canlıya almadan önceki onay listesi: [docs/SECURITY.md](docs/SECURITY.md#canlıya-almadan-önce).

## Gerçek bağlantılar

- [OneDrive klasörünü kendi hesabınızla bağlama](docs/ONEDRIVE-KENDI-HESABIM.md): tek kişilik, yerel kullanım; kuruluş geneli izin gerekmez
- [Microsoft Graph uygulama izniyle bağlama](docs/GRAPH-SETUP.md): kurum genelinde kullanım
- [Power Automate akışı](docs/POWER-AUTOMATE-SETUP.md)
- [Vakaları Microsoft 365 Copilot ile yorumlatma](docs/COPILOT-KURULUM.md): kendi hesabınız ve lisansınızla, beta API; anahtar dosyası gerekmez
- Diğer dış AI sağlayıcıları: `EXTERNAL_AI_ENABLED=true`, `EGRESS_ALLOWED_HOSTS` ve `secrets/` altında anahtar dosyası gerekir. Ardından yönetici, *AI sağlayıcısı* ekranında kurum onayını notla kaydeder. Bu koşullardan biri eksikse hiçbir istek gitmez.

Dosyalar kişisel bilgisayara indirilmez ve eşitlenmez; sunucu yalnız Graph üzerinden okur.

## Ortam değişkenleri

Tam liste ve açıklamalar [.env.example](.env.example) dosyasındadır. Sırlar değişkene değil, `secrets/` altındaki dosyalara yazılır ve konteyner kullanıcısının (uid 10001) okuyabilmesi gerekir. Alım sınırları `services/api/app/core/config.py` içindedir: ileti 20 MB, ek başına 100.000 satır, 20 ek, 60 saniye.

## Geliştirme

`uv`, Node 22 ve PostgreSQL 16 gerekir.

```bash
make test        # sunucu ve arayüz testleri
make e2e         # demoyu sıfırlar, tarayıcı testlerini çalıştırır
make contracts   # API değişince tipleri yeniden üretir
make audit       # bağımlılık taraması
```

Ayrıntı: [docs/TEST-PLAN.md](docs/TEST-PLAN.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| 8080 kullanımda | `WEB_PORT=8090 PUBLIC_ORIGIN=http://localhost:8090 docker compose up --build` |
| "Geçersiz istek kaynağı" (403) | Tarayıcıdaki adres `PUBLIC_ORIGIN` ile birebir aynı olmalı (`127.0.0.1` ile `localhost` farklıdır) |
| Derlemede sertifika hatası | Kurumsal ağ TLS'i inceliyor: `EXTRA_CA_FILE=/yol/ca.pem docker compose -f compose.yaml -f compose.corp-ca.yaml up --build` |
| `password authentication failed` | Parola ilk kurulumdan sonra değiştirilmiş. Demo ise `docker compose down -v` ile baştan kurun |
| `setup` hata verip duruyor | `docker compose logs setup`; güvensiz ayar birleşimleri bilerek reddedilir |
| Vaka "Gönderim engellendi" | Maskeleme sonrası denetim şüpheli veri buldu. Nedeni vaka ekranında yazar; gerekirse maskeleme politikasına terim ekleyin |
| Kaynak "İzin gerekli" | Graph izni ya da klasör ataması eksik: [GRAPH-SETUP](docs/GRAPH-SETUP.md) |

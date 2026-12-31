# OneDrive klasörünü kendi hesabınızla bağlama

> 31 Aralık 2026'da gerçek bir hesapta denendi: klasör izni verildi, 7. adımdaki üç denetim geçti ve dört e-posta geldi. Aralıklarla otomatik çekme yalnız sahte Microsoft yanıtlarıyla test edildi. Kendi kurulumunuzda da 7. adımdaki test geçmeden çalışıyor saymayın.

InfraPilot yalnız sizin Microsoft oturumunuzla ve yalnız seçtiğiniz klasörü okur. Onay bütün kuruluş için değil, tek hesap için verilir. Dosyalar bilgisayara eşitlenmez: indirilen e-posta bellekte işlenir, veritabanına maskelenmiş hâli yazılır. Posta kutusuna ve Teams'e erişim yoktur.

## 1. Kendi anahtarınızla başlatın

Maskelenen değerlerin parmak izi bu anahtarla hesaplanır; depodaki demo anahtarı herkese açık olduğu için gerçek klasörde kabul edilmez. Depo klasöründe bir kez:

```bash
echo "PSEUDONYM_KEY=$(openssl rand -hex 32)" >> .env
docker compose up -d --build
```

`.env` dosyasını kimseyle paylaşmayın ve silmeyin.

## 2. Entra uygulaması

*Microsoft Entra ID > App registrations* altında tek kiracılı bir uygulama:

- **Authentication > Add a platform > Mobile and desktop applications**, özel adres `http://localhost:8080/api/v1/onedrive/callback`
- **API permissions > Microsoft Graph > Delegated permissions >** `Files.SelectedOperations.Selected`. Entra'nın eklediği `User.Read` kalabilir. Başka izin eklenirse InfraPilot bağlantıyı reddeder.
- **"Grant admin consent" düğmesine basmayın.** İstemci sırrı oluşturmayın.

## 3. Klasörün kimliklerini alın

[Graph Explorer](https://developer.microsoft.com/graph/graph-explorer)'da klasörün sahibi olan hesapla oturum açın ve şunu çalıştırın (klasör adını kendinizinkiyle değiştirin):

```http
GET https://graph.microsoft.com/v1.0/me/drive/root:/InfraPilot-Vakalar?$select=id,parentReference
```

Yanıttaki `id` klasör kimliği, `parentReference.driveId` drive kimliğidir.

## 4. InfraPilot'a yalnız bu klasör için okuma izni verin

Yine Graph Explorer'da, 3. adımdaki kimliklerle ve Entra'daki *Application (client) ID* ile:

```http
POST https://graph.microsoft.com/beta/me/drive/items/{klasör-kimliği}/permissions
Content-Type: application/json

{ "roles": ["read"], "grantedToV2": { "application": { "id": "{client-id}", "displayName": "InfraPilot" } } }
```

Graph Explorer *Modify permissions* sekmesinde `Files.ReadWrite` isteyebilir. Bu izin **InfraPilot'a değil Graph Explorer'a** ve yalnız sizin hesabınıza verilir; onay ekranında "Consent on behalf of your organization" kutusunu işaretlemeyin. Beklenen yanıt `201 Created` ve içinde `"roles": ["read"]`. Yanıttaki `id` değerini saklayın; izni geri alırken gerekir.

Adresteki sürüm **beta** olmalı ve `displayName` yazılmalı. 31 Aralık 2026'da gerçek bir hesapta `v1.0` adresi `displayName` olmadan `400 Invalid request` verdi, yukarıdaki istek kabul edildi. Farkı hangisinin yarattığı bilinmiyor.

403 alırsanız durun. Microsoft'un iki belgesi burada farklı izin söylüyor ([API sayfası](https://learn.microsoft.com/graph/api/driveitem-post-permissions), [genel bakış](https://learn.microsoft.com/graph/permissions-selected-overview)). InfraPilot uygulamasına daha geniş izin eklemeyin.

Bu atama klasörün izin mirasını keser: klasör ileride üst klasörden gelen paylaşımları almaz.

## 5. Bilgileri ekrana girin

<http://localhost:8080> adresinde **Demo Yönetici** ile girin. *Bağlantılar ve ayarlar > Kurumsal OneDrive > Bağlantı bilgilerini gir*. Kabul edilen gönderenlere SOC bildirimlerini gönderen adresi yazın; örnek mailler için `soc-bildirim@ornek-soc.example`.

İki seçenek kapalı gelir:

| Seçenek | Açılırsa |
|---|---|
| Belli aralıklarla kendiliğinden çek | Microsoft'tan ayrıca süreklilik izni (`offline_access`) istenir. Okunabilen yer değişmez. Bağlantı siz InfraPilot'tan çıkınca da sürer; **Bağlantıyı kes** ile ya da uygulama yeniden başlayınca biter, sonra bir kez yeniden bağlanırsınız. |
| Gelen vakaları kendiliğinden yorumlat | Her yeni vaka maskelenip seçili AI sağlayıcısına gider. Kapalıyken yalnız **Yorumla**'ya bastığınız vaka gider. Copilot kullanıyorsanız onda da süreklilik izni istenir ve bir kez yeniden bağlanırsınız. |

## 6. Bağlanın

**OneDrive'a bağlan** düğmesine basın. Microsoft onay ekranında "Consent on behalf of your organization" kutusunu **boş bırakın**. Bu izin yönetici onayı istediği için hesabın yönetici rolü olmalıdır.

## 7. Test edin

**Bağlantıyı test et** üç şeyi denetler: izin yalnız seçili öğelerle sınırlı mı, klasör okunuyor mu, klasör dışı reddediliyor mu. Sonuncusu için klasörün dışındaki bir dosyanın kimliğini bağlantı bilgilerine ekleyin. Klasör dışı okunabilirse InfraPilot bağlantıyı hata sayar.

Sonra **Demo Analist** ile girip *Vakalar* sayfasında **Yeni vakaları getir**'e basın. Aralıklı çekme kapalıysa her InfraPilot oturumunda bir kez **OneDrive'a bağlan** gerekir. [Örnek mailleri](../tests/fixtures/onedrive-ornek) klasöre yükleyerek deneyebilirsiniz.

## Gerçek maillere geçmeden

- *Maskeleme* ekranında kurumun alan adlarını, kurum ve müşteri adlarını ekleyin.
- Copilot ile yorumlatma: [COPILOT-KURULUM](COPILOT-KURULUM.md). Dış AI kullanacaksanız kurumun güvenlik ve veri işleme onayını alın.

## Geri alma

- **Bağlantıyı kes** InfraPilot'taki oturumu siler.
- *Entra > Enterprise applications > InfraPilot* kaydını silmek onayı kaldırır.
- Klasör iznini `DELETE …/me/drive/items/{klasör-kimliği}/permissions/{izin-kimliği}` kaldırır; izin kimliği 4. adımın yanıtındadır.

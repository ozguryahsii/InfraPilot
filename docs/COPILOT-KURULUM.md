# Vakaları Microsoft 365 Copilot ile yorumlatma

> Gerçek bir hesapta 31 Aralık 2026'da tek bir sentetik demo vakasıyla denendi ve yanıt alındı; gerçek vakayla ve kendiliğinden yorumlatmayla denenmedi. API Microsoft'ta **beta** sürümdedir; haber verilmeden değişebilir.

**Copilot ile yorumla**'ya bastığınızda vaka maskelenir, Copilot'a gönderilir ve yanıt vaka ekranında çıkar. İsterseniz yeni vakalar kendiliğinden gönderilir. Bağlanan hesapta Microsoft 365 Copilot lisansı olmalıdır.

## Önce bilmeniz gerekenler

- Microsoft bu API için yedi okuma iznini **birlikte** şart koşar: posta, Teams sohbet ve kanal iletileri, toplantı dökümleri, SharePoint, kişiler ve dış bağlayıcılar. Biri eksikse çalışmaz.
- InfraPilot bu verileri istemez. Ancak **Copilot yanıt verirken onlara kendisi bakabilir** ve bu kapatılamaz. Vaka dışından kaynak gösteren yanıtlar reddedilir.
- Gönderilen maskeli metin Copilot sohbet geçmişinizde kalabilir.
- Bu izinler **ayrı bir Entra kaydına** verilir. "InfraPilot" kaydına eklerseniz OneDrive bağlantısı fazla izin yüzünden reddedilir.

## 1. Entra'da ikinci kaydı açın

1. *Microsoft Entra ID > App registrations > New registration*. Ad: `InfraPilot Copilot`. Hesap türü: yalnız bu kuruluş (*single tenant*). Yönlendirme adresini boş bırakıp kaydedin.
2. *Authentication > Add a platform > Mobile and desktop applications*. Özel adres:

   ```text
   http://localhost:8080/api/v1/ai/copilot/callback
   ```

3. *API permissions > Add a permission > Microsoft Graph > **Delegated permissions***. Şu yedisini seçin; hazır gelen `User.Read` kalabilir:

   ```text
   Sites.Read.All
   Mail.Read
   People.Read.All
   OnlineMeetingTranscript.Read.All
   Chat.Read
   ChannelMessage.Read.All
   ExternalItem.Read.All
   ```

4. **"Grant admin consent" düğmesine basmayın** ve istemci sırrı oluşturmayın.
5. *Overview* sayfasından *Application (client) ID* ve *Directory (tenant) ID* değerlerini alın.

## 2. Dış AI'ı sunucuda açın

Depo klasöründeki `.env` dosyasında şunlar olmalı. `PSEUDONYM_KEY` satırını [OneDrive kurulumunda](ONEDRIVE-KENDI-HESABIM.md) eklediyseniz değiştirmeyin; yoksa oradaki komutla ekleyin.

```bash
EXTERNAL_AI_ENABLED=true
EGRESS_ALLOWED_HOSTS=graph.microsoft.com
```

Sonra `docker compose up -d --build`.

## 3. Kimlikleri ekrana girin

<http://localhost:8080> adresinde **Demo Yönetici** ile girin. *Bağlantılar ve ayarlar > AI sağlayıcısı > Microsoft 365 Copilot (beta)* satırında **Yapılandır**'a basıp iki kimliği girin, onayı notuyla birlikte işaretleyip kaydedin ve **Kullanıma al**'a basın.

## 4. Bağlanın ve deneyin

1. **Demo Analist** ile girip bir vaka açın ve **Copilot'a bağlan**'a basın.
2. Microsoft'un onay ekranında "Consent on behalf of your organization" kutusunu **boş bırakın**. Onay yalnız sizin hesabınız için verilir. İzinlerin bir kısmı yönetici onayı istediğinden hesabın yönetici rolü olmalıdır.
3. **Copilot ile yorumla**'ya basın. Düğme *AI değerlendirmesi* kutusunun en üstündedir; vakayı Copilot daha önce yorumladıysa adı **Yeniden yorumla** olur. Yanıt birkaç dakika sürebilir.

Copilot bağlantısı InfraPilot oturumunuza bağlıdır. Demo Yönetici'ye geçip dönerseniz ya da uygulamayı yeniden başlatırsanız bir kez daha **Copilot'a bağlan**'a basın.

Önce [örnek maillerle](../tests/fixtures/onedrive-ornek) deneyin. Gerçek vakaları göndermeden önce kurumun güvenlik ve veri işleme onayını alın, *Maskeleme* ekranına kurum ve müşteri adlarını ekleyin. Göndermeden önce *Gönderilecek veriyi göster* tam olarak ne gideceğini gösterir.

## Kendiliğinden yorumlatma

OneDrive bağlantı bilgilerinde **Gelen vakaları kendiliğinden yorumlat** seçeneğini açın ve Copilot'a yeniden bağlanın. Microsoft'tan ayrıca süreklilik izni (`offline_access`) istenir; bağlantı siz InfraPilot'tan çıkınca da sürer. **Bağlantıyı kes** ile ya da uygulama yeniden başlayınca biter.

## Sorun çıkarsa

| Ekrandaki ileti | Anlamı |
|---|---|
| Yedi izinden en az biri verilmemiş | Kayıttaki izinleri 1. adımdaki listeyle karşılaştırın |
| Gerekenden fazla izin var | Kayda yedi izin dışında bir izin eklenmiş; kaldırıp onayı yenileyin |
| Microsoft isteği reddetti | Bu hesapta Copilot lisansı yok ya da kuruluş ilkesi engelliyor |
| Copilot vaka dışındaki bir kaynağa dayandı | Yanıt güvenlik için gösterilmedi; yeniden deneyebilirsiniz |

## Geri alma

**Bağlantıyı kes** InfraPilot'taki oturumu siler. *Entra > Enterprise applications > InfraPilot Copilot* kaydını silmek onayı kaldırır.

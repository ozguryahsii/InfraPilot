# Microsoft Graph kurulumu

> Tek kişilik yerel kullanım için [kendi hesabınızla bağlama](ONEDRIVE-KENDI-HESABIM.md) yeterlidir. Bu sayfa kurum genelinde, oturum açmadan çalışan bağlantı içindir.

> Bu bağlantı **gerçek bir tenant'ta denenmedi**. Kod sahte HTTP yanıtlarıyla test edildi. Aşağıdaki doğrulama adımları geçmeden canlı sayılmaz. Uygulama hiçbir izni kendisi istemez.

## Gereken izin

Yalnız uygulama izni **`Files.SelectedOperations.Selected`** ve tek bir klasöre `read` ataması. Tokenda başka herhangi bir rol görülürse (`Files.Read.All`, `Sites.*`, `Mail.*`, `User.Read.All` dahil) bağlantı istek yapılmadan reddedilir. Entra uygulamaya varsayılan olarak `User.Read` *temsilci* iznini ekler; uygulama tokenında görünmez, yine de kaldırın.

İki ayrı kimlik kullanın:

| Kimlik | Yetki | Ömür |
|---|---|---|
| **Çalışma zamanı** uygulaması | `Files.SelectedOperations.Selected`, sertifika | Kalıcı |
| **Kurulum** görevlisi | Klasöre izin atayabilen yönetici | Yalnız kurulum anı |

Çalışma zamanı uygulamasının sertifikasını kurulum için kullanmayın ve bu uygulamaya geniş izin vermeyin.

## Adımlar

1. **Klasör.** İş hesabının OneDrive for Business alanında `/InfraPilot/SOC/Incoming` klasörünü oluşturun, paylaşmayın. Dışında, boş bir test dosyası da bırakın.
2. **Uygulama kaydı.** Entra ID'de tek tenant'lı uygulama açın. İstemci sırrı eklemeyin.
3. **Sertifika.** Açık anahtarı uygulamaya yükleyin:
   ```bash
   openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=infrapilot-graph" \
     -keyout secrets/graph_certificate.pem -out graph_certificate.cer
   openssl x509 -in graph_certificate.cer -noout -fingerprint -sha1 | tr -d ':'
   ```
   Özel anahtar `secrets/` dışına çıkmaz. Üretimde kurum sertifika yetkilisini tercih edin.
4. **İzin ve onay.** Yalnız `Files.SelectedOperations.Selected` uygulama iznini ekleyin, yönetici onayı verin. Onay tek başına hiçbir dosyaya erişim açmaz.
5. **Kimlikler.** Kurulum görevlisi drive ve klasör kimliğini alır:
   ```http
   GET https://graph.microsoft.com/v1.0/users/{hesap}/drive?$select=id
   GET https://graph.microsoft.com/v1.0/drives/{drive-id}/root:/InfraPilot/SOC/Incoming?$select=id
   ```
6. **Klasöre okuma ataması.** Yine kurulum görevlisi:
   ```http
   POST https://graph.microsoft.com/v1.0/drives/{drive-id}/items/{folder-id}/permissions
   Content-Type: application/json

   {
     "roles": ["read"],
     "grantedToV2": { "application": { "id": "<calisma-zamani-client-id>" } }
   }
   ```
   [Resmi sayfa](https://learn.microsoft.com/en-us/graph/api/driveitem-post-permissions) yalnız `grantedToV2` alanının kabul edildiğini söylüyor. Hata alırsanız çalışma zamanı uygulamasına daha geniş izin vermeyin.
7. **Yapılandırma.** `.env` içinde `GRAPH_ENABLED=true` ve `GRAPH_*` alanlarını doldurun. `GRAPH_NEGATIVE_TEST_ITEM_ID` klasör dışındaki test dosyasının kimliğidir. `docker compose up -d` ile yeniden başlatın.
8. **Etkinleştirme.** Yönetici *Bağlantılar* ekranında **Bağlantıyı test et** düğmesine basar, sonuç doğruysa kaynağı açar.

## Kabul testi

| Test | Beklenen |
|---|---|
| Klasör listeleme | Çalışır |
| Atamadan **önce** var olan EML'yi okuma | Çalışır |
| Atamadan **sonra** eklenen EML'yi okuma | Çalışır |
| Klasör dışındaki dosyayı okuma | 403 ya da 404; ekranda "klasör dışı erişim reddedildi" |
| Aynı kimlikle dosya yükleme ve silme (elle) | 403 |
| Atamayı kaldırınca | "Bağlantı yetkisi bekleniyor" |

İzin mirası (ikinci ve üçüncü satır) resmi belgeden doğrulanamadı. İkinci el kaynaklar klasör izninin içindeki dosyaları kapsadığını söylüyor; kanıt olarak bu testi esas alın.

## Bilmeniz gerekenler

- Yalnız `GET …/items/{klasör}/children` ve `GET …/items/{dosya}/content` çağrılır. Alt klasörlere inilmez, dosyanın o klasörde olduğu ayrıca denetlenir.
- Microsoft, ön kimlikli `tempauth` indirme adreslerini [1 Nisan 2027'ye kadar kaldıracağını duyurdu](https://devblogs.microsoft.com/microsoft365dev/pre-authenticated-tempauth-urls-are-retiring-move-to-microsoft-entra-id-tokens-before-april-1-2027/). İstemci hem doğrudan yanıtı hem yönlendirmeyi destekler; geçişten sonra yeniden test edin.
- `Files.ReadWrite.AppFolder` yazma ve silme de verdiği için kullanılmaz.
- İzin alınamazsa demo ile devam edin. Paylaşım linki ya da kişisel hesap ile dolaşmayın.

Kaynaklar: [Selected izinlere genel bakış](https://learn.microsoft.com/en-us/graph/permissions-selected-overview), [izin başvurusu](https://learn.microsoft.com/en-us/graph/permissions-reference), [çocukları listeleme](https://learn.microsoft.com/en-us/graph/api/driveitem-list-children), [içerik indirme](https://learn.microsoft.com/en-us/graph/api/driveitem-get-content).

# Postexia — Güvenlik analizi

> İlke: **Kullanıcı açıkça istemedikçe hiçbir veri cihazdan çıkmaz; uygulama dışarıdan yönetilemez.**
> Kapsam: `flectar/mail` @ `3f331f6`, uygulama (`src/`), çekirdek (`crates/flectar-mail-core/src/`), platform kodu, derleme ve CI.
> Yöntem: Statik kod incelemesi. Ağa çıkılmadı, derleme yapılmadı. En kritik bulgular kodda ayrıca doğrulandı (✔).

## 1. Sonuç

Kod tabanı genel olarak **iyi korunmuş**. Kötü amaçlı kod, telemetri, reklam ya da çökme raporu gönderen bir bileşen **yok**. Sürekli açık duran bir ağ portu **yok**. Ağdan kod indirilip çalıştırılmıyor. Sürüm derlemelerinde sertifika doğrulamasını kapatmanın bir yolu **yok**.

Postexia ilkesini ihlal eden noktalar dört grupta toplanıyor:
1. **Flectar'a bağlı servisler:** güncelleme kontrolü, eşitleme sunucusu, gizlilik ve hata bildirimi linkleri.
2. **Üçüncü taraflara sızan meta veriler:** gönderen logoları, otomatik hesap ayarı, Google avatarları, DeepL.
3. **Dışarıdan tetiklenebilen eylemler:** cihaz eşitleme, MCP ajan erişimi, Windows bildirim butonları, otomatik takvim ekleme.
4. **Yerel veri:** veritabanı diskte şifresiz duruyor, silinen e-postalar diskten temizlenmiyor.

## 2. Dışarı giden bağlantılar

### 2.1 Üçüncü taraflar (kaldırılacak veya varsayılan olarak kapatılacak)
| Risk | Ne | Nereye | Ne gidiyor | Tetikleyici / varsayılan | Kod |
|---|---|---|---|---|---|
| **Yüksek** | Güncelleme kontrolü | `api.github.com` (flectar/mail) | IP, User-Agent | Açılıştan 60 sn sonra, sonra her 24 saatte. **Varsayılan AÇIK** ✔ (yalnızca `FLECTAR_UPDATE_CHECKS=github` ile derlenen sürümlerde) | `src/updates.rs:41,338`, `models.rs:4115` |
| **Yüksek** | Gönderen logoları | `twenty-icons.com` | **Görünen her e-postanın gönderen alan adı** | Liste gösterilirken. Uzak görsellere bağlı, varsayılan kapalı ✔ | `src/favicon.rs:165`, `src/main.rs:5070,6254` |
| Orta | Google profil fotoğrafı | `*.googleusercontent.com` | IP | Google hesabında otomatik. Hiçbir ayara bağlı değil | `src/main.rs:2202`, `src/favicon.rs:231` |
| Orta | Otomatik hesap ayarı | `autoconfig.thunderbird.net` (Mozilla), `http://autoconfig.<alan>` (**şifresiz**), DNS MX/SRV | Yazılan adresin alan adı | Hesap eklerken yazmaya başlayınca. Kapatılamıyor | `accounts/autoconfig/mod.rs:37,173-181,257`, `autoconfig/dav.rs` |
| Orta | Eşitleme sunucusu | `mail-sync.flectar.com` ✔ | Ayar sayfası açılınca IP. Eşitleme açılınca şifreli veri + **bilgisayar adı ve işletim sistemi** | Varsayılan kapalı | `device_sync/mod.rs:43,388`, `src/sync_controller.rs:749` |
| Orta | Çeviri | `api.deepl.com` (sabit) veya kullanıcının sunucusu | **E-posta metni** | Varsayılan kapalı | `translate/service.rs:75-77` |
| Orta | Hata bildirimi / gizlilik linki | `github.com/flectar/mail`, `flectar.com` | Sürüm ve ayarlar (URL'de) | Tıklanınca | `src/rendering_report.rs:12`, `src/main.rs:1355` |
| Orta | Yerel model indirme | `huggingface.co` (proxy kullanmıyor) | Model istekleri | Bu özellik varsayılan derlemede yok | `embed/mod.rs:630` |
| Düşük | Sertifika iptal kontrolü (OCSP/CRL) | Sertifika yetkilileri | Sertifika seri no, IP | İşletim sisteminin doğrulayıcısı yapıyor. **Doğrulanmadı** | `net/tls.rs:56` |

### 2.2 Kullanıcının kendi istediği (kabul edilebilir)
- IMAP/POP3/SMTP/JMAP/CalDAV/CardDAV: yalnızca kullanıcının sunucusuna. SMTP EHLO adı `flectar.local`; bilgisayar adı gönderilmiyor.
- Gmail ve Microsoft API'leri: yalnızca o hesap eklendiyse.
- Uzak görseller: varsayılan **kapalı** ✔. Açıldığında yalnızca GET ve yalnızca görsel; özel ağ adreslerine erişim engelleniyor, boyut sınırlı.
- Abonelikten çık: yalnızca tıklanınca ve DKIM imzalıysa. Okundu bilgisi: varsayılan **Asla** ✔.
- AI ve çeviri: hiçbiri önceden ayarlı değil.

**Hesap eklenmemiş bir kurulumda:** Yerel derleme hiçbir yere bağlanmıyor. Flectar'ın yayın derlemesi ise GitHub'a güncelleme kontrolü yapıyor.

## 3. Dışarıdan kontrol yüzeyleri

| Risk | Yüzey | Ne yapılabilir | Varsayılan | Kod |
|---|---|---|---|---|
| **Yüksek** | Cihaz eşitleme | Eşitleme açıldığında **şifreler ve OAuth jetonları da** eşitleniyor (`sync_sign_ins: true` ✔). Gruptaki bir cihaz, bir hesabın **IMAP/SMTP sunucu adresini değiştirebiliyor** ✔. Uygulama sonra saklı şifreyle o adrese bağlanabilir. Uzak görsel ve okundu bilgisi ayarları da uzaktan değiştirilebiliyor ✔ | Eşitleme kapalı | `device_sync/collections.rs:81-84,1016-1033`, `models.rs:4122` |
| **Yüksek** | MCP ajan erişimi | Aynı kullanıcı altında çalışan her program e-postaları okuyabilir, taşıyabilir, çöpe atabilir. **Kimlik doğrulama yok**; ajan adını kendisi bildiriyor. E-posta gönderemiyor, kalıcı silemiyor | Kapalı | `src/agents/` |
| Orta | Windows bildirim butonları (COM) | Başka bir yerel program sahte etkinleştirme mesajıyla e-postayı okundu yapabilir, arşivleyebilir veya silebilir. Mesajda doğrulama kodu yok ✔ | Windows'ta açık | `src/notifications.rs:398`, `src/notifications/windows.rs:633` |
| Orta | Takvim davetleri | Tanıdık göndericilerin davetleri takvime **otomatik** ekleniyor ✔. Otomatik yanıt (RSVP) gönderilmiyor | `Known` | `models.rs:3268-3275` |
| Orta | AI ile kural uygulama | E-postaya gömülü bir talimatla modele "çöpe at" kararı verdirilebilir (prompt injection) | Kapalı | `lib.rs:11490-11700` |
| Düşük | Tek örnek IPC (Unix soketi) | Yalnızca pencereyi gösterme ve `mailto` ile oluşturucu açma. Kullanıcı kimliği (uid) kontrolü yok | — | `src/single_instance.rs:334` |
| Düşük | OAuth geri dönüş dinleyicisi | Yalnızca 127.0.0.1, yalnızca giriş sırasında, `state` ve PKCE kontrolüyle | — | `oauth/loopback.rs` |

**İyi durumdakiler:**
- E-posta kuralları **iletme veya yönlendirme yapamıyor**.
- `mailto` içindeki `attach=` yok sayılıyor.
- Ekler hiçbir zaman otomatik açılmıyor.
- Linklerde yalnızca http, https, mailto ve tel destekleniyor.
- Başlatılan tüm süreçler uygulamanın kendisi veya `xdg-open`; hiçbiri e-posta içeriğinden argüman almıyor.

## 4. Yerel veri ve içerik

| Risk | Konu | Durum | Kod |
|---|---|---|---|
| Orta | Diskte şifreleme | SQLite veritabanı, `.eml` dosyaları, ekler ve yedekler **şifresiz**. Windows'ta klasörlere özel erişim izni (ACL) atanmıyor | `db/mod.rs:182`, `config.rs:140`, `file_io.rs:263` |
| Orta | Silinen e-posta | `secure_delete` ve `VACUUM` yok; silinen veri disk sayfalarında ve WAL dosyasında kalıyor | `db/repo/messages.rs:1615` |
| Orta | Şifresiz bağlantı | "Şifreleme yok" seçilirse ve sunucu izin verirse parola açık metin gidiyor. STARTTLS seçiliyse şifresiz bağlantıya geri düşülmüyor ✔ | `imap/mod.rs:497-560` |
| Orta | Google istemci sırrı | Anahtar zincirinde değil, ayarlarda (JSON) duruyor ve eşitlemeyle gönderiliyor | `models.rs:3636`, `device_sync/app_keys.rs` |
| Düşük-Orta | Linkler | Gerçek adres tıklamadan önce gösterilmiyor. Punycode/IDN taklit uyarısı yok | `src/renderer_input_controller.rs:120` |
| Düşük | Loglar | Abonelikten çıkma URL'si ve OAuth hata yanıtı loga yazılabiliyor (bugün loglar bir dosyaya yazılmıyor) | `lib.rs:4859`, `oauth/flow.rs:213` |
| Düşük | CSS | `<style>` serbest; uzak yükleme ağ katmanında engelleniyor | `mime/mod.rs:1426` |

**İyi durumdakiler:**
- Parolalar ve jetonlar işletim sisteminin anahtar zincirinde tutuluyor; sürüm derlemelerinde açık metin yedek dosyası yok.
- Sertifika doğrulama: TLS 1.2 ve üstü. `FLECTAR_MAIL_TLS_INSECURE` **yalnızca debug derlemede** çalışıyor ✔.
- OAuth'ta PKCE S256 ve `state` kontrolü var.
- PDF önizleme ayrı ve **sandbox'lı** bir süreçte açılıyor (Landlock/seccomp, macOS sandbox, Windows AppContainer).
- Zip içe aktarmada dizin aşımı (zip-slip) yok. Görsel boyutları sınırlı.
- OpenPGP desteği var (sistemdeki GnuPG ile).

## 5. Tedarik zinciri ve derleme

| Risk | Bulgu | Kod |
|---|---|---|
| **Yüksek** | Tek dış git bağımlılığı: `flectar/mail-sync-client`. Derleme sırasında Flectar'ın reposundan çekiliyor | `crates/flectar-mail-core/Cargo.toml:76-77` |
| **Yüksek** | CI iş akışları Flectar altyapısına yayın yapıyor: Google Play, RPM deposu (GitHub Pages), Flathub. `FLECTAR_*` secret'ları kullanılıyor. `ohos.yml` PR'larda self-hosted runner kullanıyor | `.github/workflows/*` |
| Orta | OAuth istemci kimlikleri ve **Google masaüstü istemci sırrı**, derleme sırasında binary'ye gömülüyor | `crates/flectar-mail-core/build.rs:69-110` |
| Orta | Flectar'ın Android imza sertifikası ve Play parmak izleri repoda | `platform/android/app-signing-certificate.*` |
| Düşük | `cargo-deny`, `cargo-audit` ve `cargo-vet` yapılandırması yok | — |

**İyi durumdakiler:**
- `cargo build` sırasında hiçbir şey indirilmiyor.
- pdfium ve diğer indirmeler SHA-256 ile doğrulanıyor.
- Yamalı crate'lerin kaynağı ve checksum'ları belgelenmiş; yamalarda telemetri yok.
- GitHub Actions adımları SHA ile sabitlenmiş.
- `.cargo/config.toml` zararsız.

## 6. Eylem planı

### P0 — "Dışarı veri yok, dışarıdan kontrol yok" için zorunlu (Adım 02)
1. **Flectar Sync'i tamamen kaldır:** `device_sync`, git bağımlılığı, `DEFAULT_SERVER_URL` ve ayar ekranı.
2. **Güncelleme kontrolünü kaldır** (`updates.rs` derleme dışı bırakılsın). Sürümler GitHub'dan elle takip edilir.
3. **twenty-icons.com'u kaldır.** Gönderen logoları yerel baş harf avatarıyla gösterilsin.
4. **Google avatar indirmeyi** uzak görsel iznine bağla veya kaldır.
5. **Otomatik ayar:** `autoconfig.thunderbird.net` ve **şifresiz HTTP** sorgularını kaldır. Yalnızca kullanıcının kendi alan adına HTTPS sorgusu kalsın; bunun için de "otomatik bul" butonuna basılsın.
6. **DeepL sabit adresini kaldır.** Yalnızca kullanıcının girdiği LibreTranslate veya yerel model kullanılsın.
7. **Flectar linklerini kaldır:** gizlilik politikası, GitHub issue formu, dışa aktarma alt bilgisi. Yerine repo içi `PRIVACY.md`.
8. **MCP ajan erişimini** derleme özelliğinin (feature flag) arkasına al; varsayılan derlemede olmasın.
9. **CI temizliği:** Play, RPM, Flathub ve ohos iş akışlarını sil; `FLECTAR_*` secret'larını kaldır, varsayılan izin `contents: read` olsun.
10. **`cargo-deny`:** yalnızca crates.io kabul edilsin; bilinmeyen git kaynakları, güvenlik açığı bildirimleri (advisory) ve lisans uyumsuzlukları reddedilsin.

### P1 — Güvenli varsayılanlar (Adım 03)
11. Takvim davetleri varsayılan olarak **yalnızca yanıtlananlar** (`Answered`) eklensin.
12. Windows bildirim butonlarına rastgele doğrulama kodu (nonce) eklensin; bildirimdeki "Sil" butonu kaldırılsın.
13. Şifresiz bağlantıda parola gönderimi yalnızca yerel ağda ve açık onayla yapılsın.
14. `PRAGMA secure_delete`, `auto_vacuum` ve hesap silinince WAL temizliği.
15. Windows'ta veri klasörü ve yedekler için yalnızca kullanıcıya özel erişim izni (ACL).
16. Linklerin gerçek adresi gösterilsin; punycode ve metin/adres uyuşmazlığı uyarısı verilsin.
17. Loglarda URL ve sunucu yanıtları maskelensin.
18. Unix soketlerine uid kontrolü ve 0600 izni.

### P2 — Yol haritası
19. İsteğe bağlı disk şifrelemesi: SQLCipher, anahtar sistemin anahtar zincirinde.
20. "Ağ etkinliği" ekranı: uygulamanın hangi sunucuya ne zaman bağlandığını gösteren yerel kayıt. Postexia için güven özelliği olur.
21. İleride eşitleme gerekirse: yalnızca yerel ağ veya dosya ile, şifreler hariç.
22. OCSP/CRL davranışının platform bazında test edilmesi (Adım 06).
23. Kendi OAuth uygulamalarımız: istemci sırrı binary'ye gömülmeden kaydedilsin.

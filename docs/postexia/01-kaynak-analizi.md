# Postexia — Adım 01: Kaynak kodu ve lisans analizi

> **Fast by Nature. Free by Design.**
> Kaynak: `github.com/flectar/mail` @ `3f331f6` (6 Aralık 2026) · Hedef repo: `github.com/berksemerci/postexia`

## 1. Proje özeti

| Konu | Durum |
|---|---|
| Dil / UI | Rust 2024 (1.95+), arayüz **Slint 1.19**, e-posta HTML'i **Blitz** (WebView yok) |
| Sürüm | `0.1.0-beta.1` (core `0.2.29`) — beta, Blitz renderer deneysel |
| Platformlar | Windows, macOS, Linux, Android, iOS, HarmonyOS (ohos) |
| Protokoller | IMAP, POP3, SMTP, JMAP, CalDAV, CardDAV, Gmail API, Microsoft Graph |
| Depolama | SQLite (`rusqlite`, bundled) — zaten yerel ve çevrimdışı çalışıyor |
| Kimlik bilgileri | `keyring` → Windows Credential Manager / macOS Keychain / Secret Service |
| Boyut | ~2.700 dosya, `Cargo.lock`'ta 978 paket |
| Yamalı (vendored) crate'ler | blitz-dom, blitz-paint, fontique, slint (core/winit/software/android), vello, jmap-client, smithay-clipboard, spellbook |

## 2. Lisans — ne yapabiliriz, ne yapmalıyız

- Ana kod **AGPL-3.0-only**. Fork, değişiklik, dağıtım, ticari kullanım serbest.
- **Zorunlular:** Postexia da AGPL-3.0-only kalmalı; kaynak kodu her zaman açık olmalı. `LICENSE`, `LICENSES/`, `THIRD_PARTY_NOTICES.md` ve Flectar telif notları korunmalı; değiştirdiğimiz dosyalar "değiştirildi" diye işaretlenmeli (AGPL §5).
- Slint **GPL-3.0** seçeneğiyle kullanılıyor, AGPL ile uyumlu. Diğer bağımlılıklar MIT/Apache, sorun yok.
- "Free & Open Source / No Subscription" prensiplerimiz lisansla tam uyumlu.

### Marka politikası (TRADEMARKS.md) — fork için zorunlu
1. Flectar'a benzemeyen bir isim → **Postexia** ✔
2. Tüm logo, ikon ve marka varlıklarını değiştirmek
3. `com.flectar.mail`, desktop ID, bundle ID, paket adları, güncelleme kanalları ve **imza sertifikaları** değiştirilmeli
4. Açıkça yazılmalı: *"Flectar Mail'den türetilmiştir; Flectar tarafından üretilmemiş, desteklenmemektedir."*
5. Flectar'ın sitesi, güvenlik iletişimi ve destek kanalları bizimki gibi gösterilmemeli

## 3. Ağ istekleri ve Flectar'a bağımlılıklar

### Kaldırılacak / değiştirilecek Flectar servisleri
| # | Ne | Nerede | Öneri |
|---|---|---|---|
| 1 | **Flectar Mail Sync** — varsayılan sunucu `mail-sync.flectar.com` + `flectar/mail-sync-client` git bağımlılığı | `crates/flectar-mail-core/src/device_sync/`, `Cargo.toml` | **No Cloud Dependency** ile çelişiyor: v1.0'da kaldır; ileride LAN/dosya ile eşitleme |
| 2 | Güncelleme kontrolü → `api.github.com/repos/flectar/mail` | `src/updates.rs` (sadece `FLECTAR_UPDATE_CHECKS=github` ile derlenince) | `berksemerci/postexia`'ya yönlendir, kapalı başlasın (isteğe bağlı) |
| 3 | Gizlilik politikası linkleri `flectar.com/.../privacy` | `src/main.rs:1353` | Postexia sayfası / repo içi PRIVACY.md |
| 4 | Render hatası bildirimi → flectar GitHub issue | `src/rendering_report.rs:12` | Postexia repo |
| 5 | Dışa aktarılan Markdown'da "[Flectar Mail](https://flectar.com)" | `src/mail.rs:5125` | Postexia |
| 6 | Weblate çeviri sunucusu `translate.flectar.com` | README, CI | Kendi çeviri akışımız |

### Gmail / Outlook OAuth — kritik
- Hazır Google/Microsoft istemci kimlikleri repo'da **yok**; derleme sırasında `FLECTAR_GOOGLE_DESKTOP_CLIENT_ID` vb. ortam değişkenleriyle gömülüyor (`oauth/providers.rs`).
- Postexia'nın **kendi Google Cloud ve Azure uygulamasını** kaydetmesi gerekir. Gmail'in kısıtlı izinleri için Google doğrulaması (CASA güvenlik denetimi) zaman ve para ister.
- Kısa vadede: Ayarlar'da kullanıcının **kendi OAuth uygulamasını girmesi** zaten destekleniyor. IMAP + uygulama şifresi de çalışıyor.

### Üçüncü taraf istekler (Flectar dışı)
| Servis | Amaç | Varsayılan | Not |
|---|---|---|---|
| `twenty-icons.com` | Gönderen logoları | Kapalı (uzak görseller açılınca) | Gönderen alan adını üçüncü tarafa sızdırır → kaldır veya yerel çözüm |
| `autoconfig.thunderbird.net` | Hesap otomatik ayarı | Açık | Alan adı Mozilla'ya gider; kabul edilebilir, belgelenmeli |
| Google / Microsoft API | Gmail, Takvim, Graph | Hesap varsa | Gerekli |
| Çeviri (LibreTranslate vb.) ve AI sunucusu | Kullanıcı ayarlar | Hiçbiri önceden ayarlı değil | Uyumlu |
| `hf-hub` (yerel embedding modeli) | Anlamsal arama | Özellik derlenmiyor | Sorun yok |

### Telemetri
`sentry`, `analytics`, `posthog`, crash reporter **bulunamadı**. `startup_metrics` yalnızca `FLECTAR_STARTUP_METRICS=1` ile terminale yazıyor. **No Telemetry ve No Ads prensipleri zaten büyük ölçüde sağlanıyor.**

## 4. Marka izi (Adım 02'nin kapsamı)
- `flectar` kelimesi ~**9.200 kez**, en az ~430 dosyada geçiyor.
- `com.flectar.mail*` kimlikleri (~260 kez): desktop, metainfo, macOS login plist, OAuth yönlendirme şeması.
- Crate adları: `flectar-mail`, `flectar-mail-core`, `flectar-spell`. Ortam değişkenleri: `FLECTAR_*`. Çeviri dosyası: `lang/*/flectar-mail.po`.
- Platform: `platform/windows/flectar-mail.ico`, macOS entitlements, **Android imza sertifikası** (`app-signing-certificate.pem`, Play yükleme sertifikası) → bizim anahtarlarımızla değiştirilmeli.
- Dağıtım: `.github/workflows/` (Google Play, ohos, RPM deposu), `fastlane/`, `packaging/flathub`, Microsoft Store kodu.
- Çok dilli README'ler (`docs/readme/`), `resources/app-icon`, ekran görüntüleri.

## 5. Mevcut modüller — prensiplerle eşleşme
| Prensip | Durum |
|---|---|
| Local First / çevrimdışı | ✔ SQLite, yerel arama (FTS), veritabanı yedeği (snapshot) mevcut |
| Privacy First | ✔ Uzak görseller varsayılan kapalı, WebView yok, SSRF koruması |
| No Cloud Dependency | ✖ Flectar Sync ve varsayılan sunucusu kaldırılmalı |
| No Telemetry / No Ads | ✔ |
| Cross-Platform / Native | ✔ (5 platform + ohos) |
| Türkçe | ◐ `lang/tr` var: 3.025 metnin **347'si çevrilmemiş** (~%89 tamam) |
| Ekstralar | MCP ajan sunucusu (yerel, isteğe bağlı), AI özellikleri (kullanıcının kendi sunucusu) |

## 6. Riskler
1. **Yamalı crate'ler:** 11 vendored crate'in yükseltmesi zor; upstream'i (Flectar) takip etmek önemli.
2. **Beta + deneysel renderer:** karmaşık HTML e-postaları bozuk görünebilir.
3. **OAuth doğrulaması:** Gmail/Outlook kolay giriş için en büyük maliyet/zaman kalemi.
4. **Kapsam:** v1.0 için masaüstüne (Windows/macOS/Linux) odaklanmak; Android/iOS/ohos'u şimdilik dondurmak önerilir.

## 7. Adım 02 için öneriler
- Upstream geçmişi korunarak `berksemerci/postexia`'ya aktarılsın; `upstream` remote'u güvenlik düzeltmeleri için tutulsun.
- Uygulama kimliği önerisi: `io.github.berksemerci.Postexia` (kendi alan adımız yoksa Flathub bunu kabul ediyor).
- Yeniden adlandırma tek bir betikle yapılsın ve gözden geçirilebilir commit'lere bölünsün: (a) kimlikler ve crate'ler, (b) arayüz metinleri ve çeviriler, (c) varlıklar (asset), (d) servislerin kaldırılması.

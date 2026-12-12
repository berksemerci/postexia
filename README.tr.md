<div align="center">
  <h1>Postexia</h1>
  <p><strong>Fast by Nature. Free by Design.</strong></p>
  <p><a href="README.md">English</a> · <strong>Türkçe</strong></p>
</div>

Postexia; Windows, macOS ve Linux için yerel öncelikli, takvim ve kişileri de
içeren yerel (native) bir e-posta istemcisidir. Rust ile yazılmıştır, anında
açılır, az bellek kullanır ve e-postalarınızı kendi cihazınızda tutar.

> [!NOTE]
> Postexia, [Flectar Mail](https://github.com/flectar/mail) tabanlıdır.
> Bağımsız bir projedir; Flectar tarafından üretilmez, desteklenmez veya
> sponsorluk edilmez. Ayrıntılar için [Kökeni](#kökeni) bölümüne bakın.

## İlkeler

| | |
| --- | --- |
| **Özgür ve açık kaynak** | AGPL-3.0. Ücretli sürüm, abonelik veya yapay sınır yok. |
| **Önce gizlilik** | Telemetri, analiz veya reklam yok. Uzak görseller siz izin verene kadar engellenir. |
| **Önce yerel** | E-posta, takvim ve kişiler yerel bir veritabanında; şifreler ve oturum anahtarları işletim sisteminizin anahtar zincirinde saklanır. Eşitlenen e-postalar çevrimdışı da kullanılabilir. |
| **Bulut bağımlılığı yok** | Postexia yalnızca sizin yapılandırdığınız sunuculara bağlanır. Postexia sunucusu, eşitleme servisi veya güncelleme sunucusu yoktur. |
| **Dışarıdan yönetilemez** | Uzaktan yapılandırma veya uzaktan kod yok. İsteğe bağlı yapay zekâ ajanı erişimi varsayılan derlemede bulunmaz. |
| **Yerel performans** | Pencereye gömülü bir tarayıcı değil, Rust ile yazılmış bir arayüz. E-posta HTML'i WebView'da değil Rust ile yazılmış bir motorda gösterilir; içindeki betikler hiçbir zaman çalışmaz. |
| **Çok platformlu** | Windows, macOS ve Linux (x86_64 ve arm64). |

Uygulamanın kurduğu bütün bağlantı türleri [PRIVACY.md](PRIVACY.md) dosyasında listelenir.

## Özellikler

- IMAP, POP3, SMTP, JMAP, CalDAV ve CardDAV; ayrıca Gmail ve Microsoft 365
- Birleşik gelen kutusu, konuşmalar, sekmeler, kayıtlı aramalar ve yerel tam metin arama
- E-postanın yanında takvim ve kişiler
- E-posta kuralları, şablonlar, zamanlanmış gönderim, erteleme ve hatırlatıcılar
- Sistemdeki GnuPG ile OpenPGP
- Sandbox içinde PDF önizleme
- Açık ve koyu tema, renk paletleri, sıkışık ve ferah düzenler

## Durum

Postexia geliştirmenin erken aşamasındadır. Henüz hazır sürüm paketi yoktur;
kaynak koddan derleyebilirsiniz.

Gmail ve Outlook ile tek tıkla giriş, Postexia'nın henüz sahip olmadığı OAuth
uygulama kayıtları gerektirir. O zamana kadar giriş ayarlarından kendi Google
veya Microsoft uygulama kaydınızı ekleyebilir ya da herhangi bir hesabı IMAP ve
uygulama şifresiyle bağlayabilirsiniz.

## Kaynak koddan derleme

Rust 1.95 veya üstü gerekir. Linux'ta ayrıca
[docs/install.md](docs/install.md#building-from-source) dosyasındaki
geliştirme paketlerini kurun.

```sh
git clone https://github.com/berksemerci/postexia.git
cd postexia
cargo run --release --bin postexia
```

## Katkı

Hata bildirimleri ve pull request'ler memnuniyetle karşılanır; bkz.
[CONTRIBUTING.md](CONTRIBUTING.md). Güvenlik sorunlarını
[SECURITY.md](SECURITY.md) dosyasında anlatıldığı gibi gizli olarak bildirin.

## Kökeni

Postexia, Flectar ve katkıcılarının geliştirdiği AGPL-3.0 lisanslı e-posta
istemcisi Flectar Mail'in bir çatalı (fork) olarak başladı. Onların telif
notları korunur ve çalışmaları özgün lisansı altında kalır. Postexia;
Flectar'ın servislerine (cihaz eşitleme, güncelleme kontrolü) ve diğer
üçüncü taraflara bağlı parçaları kaldırdı ve bundan sonra bağımsız olarak
gelişiyor.

Arayüz için [Slint](https://slint.dev/), e-posta gösterimi için
[Blitz](https://github.com/DioxusLabs/blitz) kullanılır; bkz.
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Lisans

[GNU Affero Genel Kamu Lisansı v3.0 (yalnızca)](LICENSE). Ayrıca bkz.
[LICENSING.md](LICENSING.md) ve [TRADEMARKS.md](TRADEMARKS.md).

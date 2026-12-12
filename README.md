<div align="center">
  <h1>Postexia</h1>
  <p><strong>Fast by Nature. Free by Design.</strong></p>
  <p><strong>English</strong> · <a href="README.tr.md">Türkçe</a></p>
</div>

Postexia is a native, local-first email client for Windows, macOS and Linux,
with calendars and contacts. It is written in Rust, opens instantly, uses
little memory, and keeps your mail on your own device.

> [!NOTE]
> Postexia is based on [Flectar Mail](https://github.com/flectar/mail). It is
> an independent project and is not produced, sponsored or supported by
> Flectar. See [Origins](#origins).

## Principles

| | |
| --- | --- |
| **Free & open source** | AGPL-3.0. No paid edition, no subscription, no artificial limits. |
| **Privacy first** | No telemetry, no analytics, no ads. Remote images are blocked until you allow them. |
| **Local first** | Mail, calendars and contacts live in a local database; passwords and tokens live in your operating system's keychain. Synced mail stays usable offline. |
| **No cloud dependency** | Postexia talks only to the servers you configure. There is no Postexia server, no sync service and no update server. |
| **Nothing controls it from outside** | No remote configuration and no remote code. Optional AI-agent access is not part of the default build. |
| **Native performance** | A Rust interface, not a browser in a window. Email HTML is rendered by a Rust engine, never in a WebView, and its scripts never run. |
| **Cross-platform** | Windows, macOS and Linux (x86_64 and arm64). |

[PRIVACY.md](PRIVACY.md) lists every kind of connection the app makes.

## Features

- IMAP, POP3, SMTP, JMAP, CalDAV and CardDAV, plus Gmail and Microsoft 365
- Unified inbox, conversations, tabs, saved searches and local full-text search
- Calendars and contacts next to your mail
- Mail rules, templates, scheduled sending, snooze and reminders
- OpenPGP through your system's GnuPG
- Sandboxed PDF previews
- Light and dark themes, colour palettes, compact and spacious layouts

## Status

Postexia is in early development. There are no release builds yet; build it
from source.

Built-in Gmail and Outlook sign-in need OAuth app registrations that Postexia
does not have yet. Until then, add your own Google or Microsoft app
registration in the sign-in settings, or connect any account with IMAP and an
app password.

## Building from source

You need Rust 1.95 or newer. On Linux, also install the development packages
listed in [docs/install.md](docs/install.md#building-from-source).

```sh
git clone https://github.com/berksemerci/postexia.git
cd postexia
cargo run --release --bin postexia
```

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Origins

Postexia started as a fork of Flectar Mail, an AGPL-3.0 email client by
Flectar and its contributors. Their copyright notices are kept, and their work
remains under its original licence. Postexia removed the parts that depended on
Flectar's services (device sync, update checks) and on other third parties,
and develops independently from here.

It also relies on [Slint](https://slint.dev/) for its interface and
[Blitz](https://github.com/DioxusLabs/blitz) for rendering email; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

[GNU Affero General Public License v3.0 only](LICENSE). See
[LICENSING.md](LICENSING.md) and [TRADEMARKS.md](TRADEMARKS.md).

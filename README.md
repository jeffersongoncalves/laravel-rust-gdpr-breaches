![Laravel Rust GDPR Breaches](banners/laravel-rust-gdpr-breaches.png)

# Laravel Rust GDPR Breaches

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-gdpr-breaches?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-gdpr-breaches/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-gdpr-breaches/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-gdpr-breaches/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-gdpr-breaches?style=flat-square)](LICENSE.md)

GDPR personal data breaches (Arts. 33 and 34) for [Laravel for Rust](https://laravel.com/rust): document every breach (Art. 33(5)), assess its risk, notify the supervisory authority within 72 hours of becoming aware of it (a later notice needs the reasons for the delay), complete a phased notice (Art. 33(4)), communicate a high-risk breach to the data subjects or record why that isn't owed (Art. 34(3)), and list what's overdue.

Rust port of [jeffersongoncalves/laravel-gdpr-breaches](https://github.com/jeffersongoncalves/laravel-gdpr-breaches).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-gdpr-breaches = { git = "https://github.com/jeffersongoncalves/laravel-rust-gdpr-breaches" }
```

```rust
providers.add(laravel_rust_gdpr_breaches::GdprBreachesServiceProvider);
```

The provider adds the `gdpr_breaches` migration and `gdpr:breaches-overdue` (schedule it hourly if you want a reminder).

| Env | Default | |
|---|---|---|
| `GDPR_BREACHES_DEADLINE_HOURS` | `72` | Hours to notify the authority (Art. 33(1)) |

## Usage

```rust
use laravel_rust_gdpr_breaches::{self as breaches, Details, Notice, Risk};

let mut breach = breaches::open("Leaked backup", None, Details {   // discovered now: due in 72h
    data_categories: Some(vec!["email".into(), "password".into()]),
    affected_subjects: Some(1200),
    ..Details::default()
}).await?;

breaches::assess(&mut breach, Risk::High, Some("Rotated credentials")).await?;
breaches::notify_authority(&mut breach, Notice {
    reference: Some("DPA-123"),
    delay_reason: None,     // required after the deadline
    phased: true,           // the rest follows (Art. 33(4))
    ..Notice::default()
}).await?;
breaches::send_further_information(&mut breach, None).await?;
breaches::notify_subjects(&mut breach, None).await?;           // or skip_subject_notice(.., "Encrypted data")
breaches::close(&mut breach, None).await?;

breaches::pending().await?;   // owing an authority notice, a subject notice or the rest of a phased one
breaches::overdue().await?;   // not notified to the authority past due_at
```

`Risk::Unlikely` needs no notice (documented only), `Risk::Risk` the authority, `Risk::High` the authority and the data subjects.

## Errors

Every function returns `laravel::Result`. `notify_authority` fails after the deadline without a delay reason, `send_further_information` without a phased notice, `close` before the risk is assessed.

Differences from the PHP package: no events (read `overdue()` / `pending()`); the risk accessor is `risk_level()`, the `risk` column stays text.

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).

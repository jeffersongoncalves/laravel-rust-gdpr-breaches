use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_gdpr_breaches::{
    Breach, Details, GdprBreachesServiceProvider, Notice, Risk, assess, close, deadline,
    notify_authority, notify_subjects, open, overdue, pending, send_further_information,
    skip_subject_notice,
};

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
        ]))
        .with_providers(|providers| {
            providers.add(GdprBreachesServiceProvider);
        })
        .refresh_database()
        .create()
}

fn at(value: &str) -> Timestamp {
    value.parse().unwrap()
}

#[tokio::test]
async fn late_notices_need_a_reason_and_phased_notices_are_tracked() {
    app()
        .scope(async || {
            assert_eq!(
                deadline(at("2026-01-05T10:00:00Z"))?,
                at("2026-01-08T10:00:00Z")
            );
            let details = Details {
                data_categories: Some(vec!["email".into(), "password".into()]),
                affected_subjects: Some(1200),
                ..Details::default()
            };
            let mut leak = open("Leaked backup", Some(at("2026-01-05T10:00:00Z")), details).await?;
            assert!(leak.is_overdue(), "not assessed yet still owes the notice");
            assert_eq!(overdue().await?.len(), 1);
            assert!(close(&mut leak, None).await.is_err(), "assess first");

            assess(&mut leak, Risk::High, Some("Rotated credentials")).await?;
            let late = Notice {
                reference: Some("DPA-123"),
                at: Some(at("2026-01-09T10:00:00Z")),
                ..Notice::default()
            };
            assert!(
                notify_authority(&mut leak, late.clone()).await.is_err(),
                "after 72 hours without a reason"
            );
            notify_authority(
                &mut leak,
                Notice {
                    delay_reason: Some("Forensics took four days"),
                    phased: true,
                    ..late
                },
            )
            .await?;
            assert!(overdue().await?.is_empty());
            assert!(leak.owes_further_information() && leak.owes_subject_notice());
            send_further_information(&mut leak, None).await?;
            assert!(leak.is_pending(), "subjects not told yet");
            notify_subjects(&mut leak, None).await?;
            assert!(pending().await?.is_empty());
            close(&mut leak, None).await?;
            assert_eq!(leak.measures.as_deref(), Some("Rotated credentials"));

            let mut lost = open("Lost encrypted laptop", None, Details::default()).await?;
            assert!(send_further_information(&mut lost, None).await.is_err());
            assess(&mut lost, Risk::High, None).await?;
            notify_authority(&mut lost, Notice::default()).await?;
            assert_eq!(pending().await?.len(), 1, "subjects owed");
            skip_subject_notice(&mut lost, "Full-disk encryption (Art. 34(3)(a))").await?;
            assert!(pending().await?.is_empty());

            let mut minor = open("Misdirected email", None, Details::default()).await?;
            assess(&mut minor, Risk::Unlikely, Some("Recipient deleted it")).await?;
            assert!(!minor.is_pending(), "unlikely risk: documented only");
            assert_eq!(Breach::query().count().await?, 3);
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

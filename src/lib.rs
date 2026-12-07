//! GDPR personal data breaches (Arts. 33 and 34) for Laravel for Rust: document every breach
//! (Art. 33(5)), assess its risk, notify the supervisory authority within 72 hours of becoming
//! aware of it (a later notice needs the reasons for the delay), complete a phased notice
//! (Art. 33(4)), communicate a high-risk breach to the data subjects or record why that isn't
//! owed (Art. 34(3)), and list what's overdue (`gdpr:breaches-overdue`).

use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::db::{self, Json, col};
use laravel::foundation::ServiceProvider;
use laravel::model::{create, model, update};
use laravel::time::{Timestamp, ToSpan};
use serde_json::Value;

/// Risk to the rights and freedoms of natural persons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    /// Unlikely to result in a risk: document it (Art. 33(5)), no notification owed.
    Unlikely,
    /// Notify the supervisory authority (Art. 33(1)).
    Risk,
    /// Also communicate the breach to the data subjects (Art. 34(1)).
    High,
}

impl Risk {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unlikely => "unlikely",
            Self::Risk => "risk",
            Self::High => "high",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        [Self::Unlikely, Self::Risk, Self::High]
            .into_iter()
            .find(|risk| risk.as_str() == value)
    }

    #[must_use]
    pub fn requires_authority_notice(self) -> bool {
        self != Self::Unlikely
    }

    #[must_use]
    pub fn requires_subject_notice(self) -> bool {
        self == Self::High
    }
}

/// A personal data breach (Art. 4(12)).
#[model(table = "gdpr_breaches")]
pub struct Breach {
    pub id: i64,
    pub title: String,
    pub description: Option<String>,
    pub occurred_at: Option<Timestamp>,
    /// When the controller became aware.
    pub discovered_at: Timestamp,
    pub due_at: Timestamp,
    /// A [`Risk`] as text, `None` while under assessment.
    pub risk: Option<String>,
    pub data_categories: Option<Json<Value>>,
    pub affected_subjects: Option<i64>,
    pub affected_records: Option<i64>,
    pub consequences: Option<String>,
    pub measures: Option<String>,
    pub authority_notified_at: Option<Timestamp>,
    pub authority_reference: Option<String>,
    pub delay_reason: Option<String>,
    pub further_information_owed: bool,
    pub further_information_at: Option<Timestamp>,
    pub subjects_notified_at: Option<Timestamp>,
    pub no_subject_notice_reason: Option<String>,
    pub closed_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Breach {
    #[must_use]
    pub fn risk_level(&self) -> Option<Risk> {
        self.risk.as_deref().and_then(Risk::parse)
    }

    /// Not assessed yet, or assessed as a risk, and the authority not notified.
    #[must_use]
    pub fn owes_authority_notice(&self) -> bool {
        self.closed_at.is_none()
            && self.authority_notified_at.is_none()
            && self
                .risk_level()
                .is_none_or(Risk::requires_authority_notice)
    }

    /// High risk and the data subjects neither told nor exempted (Art. 34(3)).
    #[must_use]
    pub fn owes_subject_notice(&self) -> bool {
        self.closed_at.is_none()
            && self.risk_level().is_some_and(Risk::requires_subject_notice)
            && self.subjects_notified_at.is_none()
            && self.no_subject_notice_reason.is_none()
    }

    /// A phased notice still owes the rest of the information (Art. 33(4)).
    #[must_use]
    pub fn owes_further_information(&self) -> bool {
        self.further_information_owed && self.further_information_at.is_none()
    }

    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.closed_at.is_none()
            && (self.owes_authority_notice()
                || self.owes_subject_notice()
                || self.owes_further_information())
    }

    #[must_use]
    pub fn is_overdue(&self) -> bool {
        self.owes_authority_notice() && self.due_at < Timestamp::now()
    }
}

/// Optional details of a new breach.
#[derive(Debug, Clone, Default)]
pub struct Details {
    pub description: Option<String>,
    pub occurred_at: Option<Timestamp>,
    pub data_categories: Option<Vec<String>>,
    pub affected_subjects: Option<i64>,
    pub affected_records: Option<i64>,
    pub consequences: Option<String>,
    pub measures: Option<String>,
}

/// Package config, from `GDPR_BREACHES_DEADLINE_HOURS` (default 72, Art. 33(1)).
#[derive(Debug, Clone)]
pub struct BreachesConfig {
    pub deadline_hours: i64,
}

/// The authority deadline of a breach the controller became aware of at `discovered_at`.
///
/// # Errors
///
/// On a timestamp out of range.
pub fn deadline(discovered_at: Timestamp) -> laravel::Result<Timestamp> {
    let hours = laravel::config::config()
        .section::<BreachesConfig>()
        .deadline_hours;
    Ok(discovered_at.checked_add(hours.hours())?)
}

/// Register a breach, `discovered_at` defaulting to now: the 72-hour clock starts there.
///
/// # Errors
///
/// When the insert fails.
pub async fn open(
    title: &str,
    discovered_at: Option<Timestamp>,
    details: Details,
) -> laravel::Result<Breach> {
    let discovered_at = discovered_at.unwrap_or_else(Timestamp::now);
    create!(Breach {
        title: title,
        description: details.description,
        occurred_at: details.occurred_at,
        discovered_at,
        due_at: deadline(discovered_at)?,
        risk: None::<String>,
        data_categories: details.data_categories.map(|c| Json(Value::from(c))),
        affected_subjects: details.affected_subjects,
        affected_records: details.affected_records,
        consequences: details.consequences,
        measures: details.measures,
        authority_notified_at: None::<Timestamp>,
        authority_reference: None::<String>,
        delay_reason: None::<String>,
        further_information_owed: false,
        further_information_at: None::<Timestamp>,
        subjects_notified_at: None::<Timestamp>,
        no_subject_notice_reason: None::<String>,
        closed_at: None::<Timestamp>,
    })
    .await
}

/// Record the risk assessment (and the measures, when given). [`Risk::Unlikely`]: no
/// notification owed; keep the reasoning in the measures.
///
/// # Errors
///
/// When the update fails.
pub async fn assess(
    breach: &mut Breach,
    risk: Risk,
    measures: Option<&str>,
) -> laravel::Result<()> {
    let measures = measures
        .map(str::to_owned)
        .or_else(|| breach.measures.clone());
    update!(breach {
        risk: Some(risk.as_str().to_owned()),
        measures
    })
    .await
}

/// How the authority was notified.
#[derive(Debug, Clone, Default)]
pub struct Notice<'a> {
    pub reference: Option<&'a str>,
    /// Defaults to now.
    pub at: Option<Timestamp>,
    /// Required after the deadline (Art. 33(1)).
    pub delay_reason: Option<&'a str>,
    /// Some information is still missing and will follow (Art. 33(4)).
    pub phased: bool,
}

/// The supervisory authority was notified.
///
/// # Errors
///
/// When notified after the deadline without a delay reason, or the update fails.
pub async fn notify_authority(breach: &mut Breach, notice: Notice<'_>) -> laravel::Result<()> {
    let at = notice.at.unwrap_or_else(Timestamp::now);
    let delay_reason = notice
        .delay_reason
        .filter(|reason| !reason.trim().is_empty());
    if at > breach.due_at && delay_reason.is_none() {
        return Err(laravel::Error::msg(format!(
            "Breach [{}] is notified after 72 hours: give the reasons for the delay (Art. 33(1)).",
            breach.id
        )));
    }
    update!(breach {
        authority_notified_at: Some(at),
        authority_reference: notice.reference.map(str::to_owned),
        delay_reason: delay_reason.map(str::to_owned),
        further_information_owed: notice.phased,
        further_information_at: None,
    })
    .await
}

/// The rest of a phased notice was sent (Art. 33(4)).
///
/// # Errors
///
/// When there is no phased notice, or the update fails.
pub async fn send_further_information(
    breach: &mut Breach,
    at: Option<Timestamp>,
) -> laravel::Result<()> {
    if !breach.further_information_owed {
        return Err(laravel::Error::msg(format!(
            "Breach [{}] has no phased notice to complete.",
            breach.id
        )));
    }
    update!(breach {
        further_information_at: Some(at.unwrap_or_else(Timestamp::now))
    })
    .await
}

/// The data subjects were told (Art. 34(1)).
///
/// # Errors
///
/// When the update fails.
pub async fn notify_subjects(breach: &mut Breach, at: Option<Timestamp>) -> laravel::Result<()> {
    update!(breach {
        subjects_notified_at: Some(at.unwrap_or_else(Timestamp::now))
    })
    .await
}

/// High risk, but no communication owed: encrypted data, risk no longer likely, or a public
/// communication instead (Art. 34(3)(a) to (c)).
///
/// # Errors
///
/// When the update fails.
pub async fn skip_subject_notice(breach: &mut Breach, reason: &str) -> laravel::Result<()> {
    update!(breach {
        no_subject_notice_reason: Some(reason.to_owned())
    })
    .await
}

/// Close the breach.
///
/// # Errors
///
/// When the risk wasn't assessed, or the update fails.
pub async fn close(breach: &mut Breach, measures: Option<&str>) -> laravel::Result<()> {
    if breach.risk.is_none() {
        return Err(laravel::Error::msg(format!(
            "Assess the risk of breach [{}] before closing it.",
            breach.id
        )));
    }
    let measures = measures
        .map(str::to_owned)
        .or_else(|| breach.measures.clone());
    update!(breach {
        closed_at: Some(Timestamp::now()),
        measures
    })
    .await
}

fn owes_authority() -> db::Condition {
    col("closed_at").is_null()
        & col("authority_notified_at").is_null()
        & db::any([
            col("risk").is_null(),
            col("risk").ne(Risk::Unlikely.as_str()),
        ])
}

/// Open breaches owing a notice or the rest of a phased one, oldest deadline first.
///
/// # Errors
///
/// When the query fails.
pub async fn pending() -> laravel::Result<Vec<Breach>> {
    let subjects = col("risk").eq(Risk::High.as_str())
        & col("subjects_notified_at").is_null()
        & col("no_subject_notice_reason").is_null();
    let further =
        col("further_information_owed").eq(true) & col("further_information_at").is_null();
    Breach::query()
        .filter(col("closed_at").is_null() & db::any([owes_authority(), subjects, further]))
        .order_by(Breach::due_at.asc())
        .get()
        .await
}

/// Breaches not notified to the authority past their deadline, oldest first.
///
/// # Errors
///
/// When the query fails.
pub async fn overdue() -> laravel::Result<Vec<Breach>> {
    Breach::query()
        .filter(owes_authority() & Breach::due_at.lt(Timestamp::now()))
        .order_by(Breach::due_at.asc())
        .get()
        .await
}

/// `gdpr:breaches-overdue`.
#[derive(clap::Parser)]
#[command(
    name = "gdpr:breaches-overdue",
    about = "List breaches not notified to the supervisory authority within 72 hours"
)]
pub struct OverdueCommand;

#[laravel::console::command]
impl OverdueCommand {
    async fn handle(self) -> laravel::Result<()> {
        let breaches = overdue().await?;
        if breaches.is_empty() {
            println!("No overdue breaches.");
        }
        for breach in &breaches {
            println!("#{} {}: due {}", breach.id, breach.title, breach.due_at);
        }
        if !breaches.is_empty() {
            println!("{} breach(es) past the 72-hour deadline.", breaches.len());
        }
        Ok(())
    }
}

/// Registers the `gdpr_breaches` migration and `gdpr:breaches-overdue`.
pub struct GdprBreachesServiceProvider;

impl ServiceProvider for GdprBreachesServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(BreachesConfig {
            deadline_hours: env.get("GDPR_BREACHES_DEADLINE_HOURS").unwrap_or(72),
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.commands().add::<OverdueCommand>();
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");

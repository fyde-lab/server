use std::time::{Duration, SystemTime};

use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};
use uuid::Uuid;
use validator::{Validate, ValidationError};

/// The largest a report can be, in bytes (1 MiB).
pub const MAX_REPORT_SIZE: usize = 1024 * 1024;
/// The longest a user note can be, in characters.
pub const MAX_USER_NOTE_LEN: u64 = 4096;
pub const MAX_CLIENT_ID_LEN: u64 = 64;
/// Script versions are stored as `BIGINT`.
pub const MAX_SCRIPT_VERSION: u64 = i64::MAX as u64;
/// The longest a run can have taken, in milliseconds (24 hours).
pub const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1000;
/// The most reports a listing returns per page.
pub const MAX_PAGE_SIZE: u32 = 100;
/// The largest `offset` a listing accepts: storage binds it as a Postgres
/// `BIGINT`.
pub const MAX_OFFSET: u64 = i64::MAX as u64;
/// Generous upper bound on an outcome filter: clients write short words
/// (`"succeeded"`, `"failed"`...).
pub const MAX_OUTCOME_FILTER_LEN: u64 = 32;

/// The kind of device a report was generated on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Android,
    Ios,
    Desktop,
    Web,
}

impl DeviceType {
    /// The name this type is persisted under.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Desktop => "desktop",
            Self::Web => "web",
        }
    }

    /// The type persisted under `name`, `None` for a name [`Self::as_str`]
    /// never returns.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "android" => Some(Self::Android),
            "ios" => Some(Self::Ios),
            "desktop" => Some(Self::Desktop),
            "web" => Some(Self::Web),
            _ => None,
        }
    }
}

/// A report a client generated locally after running a script. Carries
/// nothing identifying the user who uploaded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub(super) id: Uuid,
    /// The client-generated id of the run the report is about: one report
    /// per run.
    pub(super) run_id: Uuid,
    /// A JSON object, stored as sent.
    pub(super) report: String,
    pub(super) user_note: Option<String>,
    pub(super) device_type: DeviceType,
    pub(super) client_id: String,
    pub(super) script_id: Uuid,
    pub(super) script_version: u64,
    pub(super) duration: Duration,
    pub(super) created_at: SystemTime,
}

/// A [`Report`] without its content, as [`super::ReportsService::list`]
/// returns it, plus what a listing shows of the content: its size, and its
/// top-level `outcome` and `error_code` members, which fyde-sdk writes to
/// tell how the run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportSummary {
    pub id: Uuid,
    pub user_note: Option<String>,
    pub device_type: DeviceType,
    pub client_id: String,
    pub script_id: Uuid,
    pub script_version: u64,
    pub duration: Duration,
    /// When the report was uploaded.
    pub created_at: SystemTime,
    /// The content's size, in bytes.
    pub size: u64,
    /// The content's top-level `outcome` member, when it's a string.
    pub outcome: Option<String>,
    /// The content's top-level `error_code` member, when it's an integer
    /// that fits a `u32`.
    pub error_code: Option<u32>,
}

/// A stored report with its content, as [`super::ReportsService::fetch`]
/// returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReport {
    pub summary: ReportSummary,
    /// The report itself, a JSON object, as it was uploaded.
    pub report: String,
}

/// Input to [`super::ReportsService::list`]: a page of reports, most
/// recently uploaded first, matching every filter given.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListReports {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only reports of this script's runs.
    pub script_id: Option<Uuid>,
    /// Only reports uploaded from this kind of device.
    pub device_type: Option<DeviceType>,
    /// Only reports whose top-level `outcome` member is this string.
    #[validate(length(min = 1, max = MAX_OUTCOME_FILTER_LEN))]
    pub outcome: Option<String>,
}

/// A page of reports, returned by [`super::ReportsService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportsPage {
    pub reports: Vec<ReportSummary>,
    /// How many reports match the listing in total, across every page.
    pub total: u64,
}

/// Input to [`super::ReportsService::fetch`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FetchReport {
    pub report_id: Uuid,
}

/// Input to [`super::ReportsService::upload`]. Deliberately has no field
/// for the uploader's user, and the uploader's session only bounds how
/// often it may upload: it's never stored with the report, nor logged.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct UploadReport {
    /// The id of the session uploading the report, from the caller's
    /// authenticated session (so not validated): the key of the upload
    /// rate limit, kept in memory only.
    pub uploader_session_id: Uuid,
    #[validate(custom(function = "json_object"))]
    pub report: String,
    #[validate(
        length(min = 1, max = MAX_USER_NOTE_LEN),
        custom(function = "user_note_charset")
    )]
    pub user_note: Option<String>,
    /// `None` when the caller didn't pick one, which the service rejects.
    pub device_type: Option<DeviceType>,
    #[validate(
        length(min = 1, max = MAX_CLIENT_ID_LEN),
        custom(function = "client_id_charset")
    )]
    pub client_id: String,
    pub script_id: Uuid,
    #[validate(range(max = MAX_SCRIPT_VERSION))]
    pub script_version: u64,
    #[validate(range(max = MAX_DURATION_MS))]
    pub duration_ms: u64,
    /// The client-generated id of the run the report is about.
    pub run_id: Uuid,
}

/// Checks `report` is a JSON object of at most [`MAX_REPORT_SIZE`] bytes
/// (checked first, so an oversized report is never parsed).
fn json_object(report: &str) -> Result<(), ValidationError> {
    if report.len() > MAX_REPORT_SIZE {
        return Err(ValidationError::new("too_large")
            .with_message(format!("must be at most {MAX_REPORT_SIZE} bytes").into()));
    }
    match serde_json::from_str::<serde_json::Value>(report) {
        Ok(serde_json::Value::Object(_)) => Ok(()),
        _ => Err(ValidationError::new("invalid_json").with_message("must be a JSON object".into())),
    }
}

/// Checks a note is visible text: letters, combining marks, digits,
/// punctuation, symbols, plain spaces, tabs and line breaks. Refuses other
/// control and format characters (zero-width, bidirectional overrides, ...)
/// for the same reason `users`' device names do.
fn user_note_charset(note: &str) -> Result<(), ValidationError> {
    let allowed = |c: char| {
        matches!(c, ' ' | '\t' | '\n' | '\r')
            || matches!(
                c.general_category_group(),
                GeneralCategoryGroup::Letter
                    | GeneralCategoryGroup::Mark
                    | GeneralCategoryGroup::Number
                    | GeneralCategoryGroup::Punctuation
                    | GeneralCategoryGroup::Symbol
            )
    };
    if note.trim().is_empty() || !note.chars().all(allowed) {
        return Err(ValidationError::new("invalid_character").with_message(
            "must be visible text: letters, digits, punctuation, symbols, spaces and line breaks only"
                .into(),
        ));
    }
    Ok(())
}

/// The same charset as `clients`' ids.
fn client_id_charset(id: &str) -> Result<(), ValidationError> {
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ValidationError::new("invalid_character")
            .with_message("must only contain lowercase ASCII letters, digits or '-'".into()));
    }
    Ok(())
}

/// Builds a [`Report`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeReport {
    report: Report,
}

#[cfg(test)]
impl FakeReport {
    pub(crate) fn new() -> Self {
        use crate::testing::{random_bool, random_hex, random_past_time, random_u64};

        Self {
            report: Report {
                id: Uuid::now_v7(),
                run_id: Uuid::new_v4(),
                report: format!(r#"{{"run":"{}"}}"#, random_hex(8)),
                user_note: random_bool().then(|| format!("note {}", random_hex(4))),
                device_type: [
                    DeviceType::Android,
                    DeviceType::Ios,
                    DeviceType::Desktop,
                    DeviceType::Web,
                ][random_u64(4) as usize],
                client_id: "fyde-android".to_string(),
                script_id: Uuid::now_v7(),
                script_version: random_u64(100) + 1,
                duration: Duration::from_millis(random_u64(60_000)),
                created_at: random_past_time(),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.report.id = id;
        self
    }

    pub(crate) fn with_run_id(mut self, run_id: Uuid) -> Self {
        self.report.run_id = run_id;
        self
    }

    pub(crate) fn with_report(mut self, report: impl Into<String>) -> Self {
        self.report.report = report.into();
        self
    }

    pub(crate) fn with_user_note(mut self, user_note: Option<&str>) -> Self {
        self.report.user_note = user_note.map(str::to_string);
        self
    }

    pub(crate) fn with_device_type(mut self, device_type: DeviceType) -> Self {
        self.report.device_type = device_type;
        self
    }

    pub(crate) fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.report.client_id = client_id.into();
        self
    }

    pub(crate) fn with_script_id(mut self, script_id: Uuid) -> Self {
        self.report.script_id = script_id;
        self
    }

    pub(crate) fn with_script_version(mut self, script_version: u64) -> Self {
        self.report.script_version = script_version;
        self
    }

    pub(crate) fn with_duration(mut self, duration: Duration) -> Self {
        self.report.duration = duration;
        self
    }

    pub(crate) fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.report.created_at = created_at;
        self
    }

    pub(crate) fn build(self) -> Report {
        self.report
    }
}

/// Builds a [`ReportSummary`] filled with random-but-plausible data, for
/// use in tests.
#[cfg(test)]
pub(crate) struct FakeReportSummary {
    summary: ReportSummary,
}

#[cfg(test)]
impl FakeReportSummary {
    pub(crate) fn new() -> Self {
        let report = FakeReport::new().build();
        Self {
            summary: ReportSummary {
                id: report.id,
                user_note: report.user_note,
                device_type: report.device_type,
                client_id: report.client_id,
                script_id: report.script_id,
                script_version: report.script_version,
                duration: report.duration,
                created_at: report.created_at,
                size: report.report.len() as u64,
                outcome: Some("failed".to_string()),
                error_code: Some(5002),
            },
        }
    }

    pub(crate) fn build(self) -> ReportSummary {
        self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_upload() -> UploadReport {
        UploadReport {
            uploader_session_id: Uuid::now_v7(),
            report: r#"{"steps":[{"name":"login","ok":true}]}"#.to_string(),
            user_note: Some("It hung on the login page.\nTried twice.".to_string()),
            device_type: Some(DeviceType::Android),
            client_id: "fyde-android".to_string(),
            script_id: Uuid::now_v7(),
            script_version: 3,
            duration_ms: 12_345,
            run_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn a_well_formed_upload_is_valid() {
        assert!(valid_upload().validate().is_ok());
        assert!(
            UploadReport {
                user_note: None,
                ..valid_upload()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn a_report_must_be_a_json_object() {
        for report in ["", "not json", "[1, 2]", "\"text\"", "null", "{\"a\":"] {
            let input = UploadReport {
                report: report.to_string(),
                ..valid_upload()
            };
            assert!(input.validate().is_err(), "{report:?} should be invalid");
        }
    }

    #[test]
    fn a_report_is_bounded_in_bytes() {
        let padding = "a".repeat(MAX_REPORT_SIZE - r#"{"a":""}"#.len());
        let at_limit = format!(r#"{{"a":"{padding}"}}"#);
        let over_limit = format!(r#"{{"a":"{padding}a"}}"#);

        assert!(
            UploadReport {
                report: at_limit,
                ..valid_upload()
            }
            .validate()
            .is_ok()
        );
        assert!(
            UploadReport {
                report: over_limit,
                ..valid_upload()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn a_user_note_must_be_visible_text_within_bounds() {
        let too_long = "a".repeat(MAX_USER_NOTE_LEN as usize + 1);
        for note in [
            "",
            "   ",
            "a\u{0}b",
            "a\u{202E}b",
            "a\u{200B}b",
            too_long.as_str(),
        ] {
            let input = UploadReport {
                user_note: Some(note.to_string()),
                ..valid_upload()
            };
            assert!(input.validate().is_err(), "{note:?} should be invalid");
        }
    }

    #[test]
    fn a_client_id_outside_the_charset_or_bounds_is_invalid() {
        let too_long = "a".repeat(MAX_CLIENT_ID_LEN as usize + 1);
        for client_id in ["", "Fyde", "fyde_cli", "fyde cli", too_long.as_str()] {
            let input = UploadReport {
                client_id: client_id.to_string(),
                ..valid_upload()
            };
            assert!(input.validate().is_err(), "{client_id:?} should be invalid");
        }
    }

    #[test]
    fn numbers_are_bounded() {
        assert!(
            UploadReport {
                duration_ms: MAX_DURATION_MS + 1,
                ..valid_upload()
            }
            .validate()
            .is_err()
        );
        assert!(
            UploadReport {
                script_version: MAX_SCRIPT_VERSION + 1,
                ..valid_upload()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let run_id = Uuid::new_v4();
        let script_id = Uuid::now_v7();
        let created_at = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        let report = FakeReport::new()
            .with_id(id)
            .with_run_id(run_id)
            .with_report("{}")
            .with_user_note(Some("note"))
            .with_device_type(DeviceType::Ios)
            .with_client_id("fyde-ios")
            .with_script_id(script_id)
            .with_script_version(7)
            .with_duration(Duration::from_millis(42))
            .with_created_at(created_at)
            .build();

        assert_eq!(
            report,
            Report {
                id,
                run_id,
                report: "{}".to_string(),
                user_note: Some("note".to_string()),
                device_type: DeviceType::Ios,
                client_id: "fyde-ios".to_string(),
                script_id,
                script_version: 7,
                duration: Duration::from_millis(42),
                created_at,
            }
        );
    }
}

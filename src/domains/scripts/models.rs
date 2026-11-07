use std::collections::HashMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::{Validate, ValidationError};

/// Bounds on what a script carries, checked on create and update (see
/// [`NewScript`]/[`UpdateScript`]). Far above what any published scraper
/// needs (the largest is ~30 KiB of Lua, with 5 allowed domains and 4
/// parameters), but small enough that a listing page of
/// [`ScriptSettings`] stays well under tonic's 4 MiB message limit and a
/// user can't store unbounded data outside its plan's size quota.
pub const MAX_NAME_LEN: u64 = 128;
pub const MAX_DESCRIPTION_LEN: u64 = 4096;
pub const MAX_SHORT_DESCRIPTION_LEN: u64 = 256;
/// In bytes.
pub const MAX_SCRIPT_LEN: usize = 256 * 1024;
pub const MAX_ALLOWED_DOMAINS: usize = 32;
/// The longest a DNS name can be.
pub const MAX_DOMAIN_LEN: usize = 253;
pub const MAX_PARAMETERS: usize = 32;
pub const MAX_PARAMETER_KEY_LEN: usize = 64;
pub const MAX_PARAMETER_TEXT_LEN: usize = 256;

/// Checks a script's source is non-empty and at most [`MAX_SCRIPT_LEN`]
/// bytes (`length` would count characters).
fn valid_script(script: &str) -> Result<(), ValidationError> {
    if script.is_empty() || script.len() > MAX_SCRIPT_LEN {
        return Err(ValidationError::new("length")
            .with_message(format!("must be 1 to {MAX_SCRIPT_LEN} bytes").into()));
    }
    Ok(())
}

/// Checks `settings` stays within the bounds above: at most
/// [`MAX_ALLOWED_DOMAINS`] host names (letters, digits, `.`, `-`, and
/// `:`/`[`/`]` for an IP literal), and at most [`MAX_PARAMETERS`]
/// parameters keyed by an identifier (letters, digits, `_`, `-`), with
/// bounded labels and placeholders.
fn valid_settings(settings: &ScriptSettings) -> Result<(), ValidationError> {
    let invalid =
        |message: String| Err(ValidationError::new("invalid").with_message(message.into()));

    if settings.allowed_domains.len() > MAX_ALLOWED_DOMAINS {
        return invalid(format!("at most {MAX_ALLOWED_DOMAINS} allowed domains"));
    }
    for domain in &settings.allowed_domains {
        let charset_ok = domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
        if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN || !charset_ok {
            return invalid(format!(
                "allowed domain {domain:?} must be a host name of 1 to {MAX_DOMAIN_LEN} characters"
            ));
        }
    }

    if settings.parameters.len() > MAX_PARAMETERS {
        return invalid(format!("at most {MAX_PARAMETERS} parameters"));
    }
    for (key, parameter) in &settings.parameters {
        let charset_ok = key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if key.is_empty() || key.len() > MAX_PARAMETER_KEY_LEN || !charset_ok {
            return invalid(format!(
                "parameter key {key:?} must be 1 to {MAX_PARAMETER_KEY_LEN} letters, digits, '_' or '-'"
            ));
        }
        if parameter.label.chars().count() > MAX_PARAMETER_TEXT_LEN
            || parameter.placeholder.chars().count() > MAX_PARAMETER_TEXT_LEN
        {
            return invalid(format!(
                "parameter {key:?}'s label and placeholder must be at most {MAX_PARAMETER_TEXT_LEN} characters"
            ));
        }
    }

    Ok(())
}

/// The kind of value a [`ScriptParameter`] expects, so a client can render
/// the right form control (text field, number field, toggle) and coerce
/// the entered value before sending it back to the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptParameterType {
    String,
    Number,
    Boolean,
}

/// A single configurable parameter a script declares it needs from the
/// user (e.g. a login username, an API key) before it can run.
/// [`ScriptSettings::parameters`] holds these keyed by the parameter's
/// machine name (e.g. "username", "password") as the script itself refers
/// to it — the client renders a form from them when the script is
/// installed, and hands the entered values to the script's run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptParameter {
    /// Human-readable label for the form control, e.g. "Mot de passe".
    pub label: String,
    /// Example value shown in the empty form control, e.g. "••••••••".
    #[serde(default)]
    pub placeholder: String,
    pub parameter_type: ScriptParameterType,
    /// Whether the script requires this parameter to be set before it can
    /// run.
    #[serde(default)]
    pub required: bool,
    /// Whether the value is sensitive (e.g. a password) and should be
    /// masked by the client. The server never sees the value either way.
    #[serde(default)]
    pub secret: bool,
}

/// A script's declared configuration schema: the parameters it needs from
/// the user before it can run. Persisted as JSON (see
/// `storage_postgres.rs`'s `settings` column) rather than normalized into its
/// own table, since it's only ever read/written whole, never queried by
/// field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScriptSettings {
    /// Keyed by the parameter's machine name. See [`legacy_parameters`] for
    /// the older shape still found in persisted rows.
    #[serde(default, deserialize_with = "legacy_parameters")]
    pub parameters: HashMap<String, ScriptParameter>,
    /// The only hosts (or subdomains of them) this script's HTTP/browser
    /// calls may reach. Empty means unrestricted. `#[serde(default)]` so
    /// rows persisted before this field existed still deserialize.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Reads [`ScriptSettings::parameters`], also accepting the list rows were
/// persisted with before parameters were keyed by machine name (the
/// migration's `{"parameters":[]}` default, and what every script was
/// stored with while the gRPC handler dropped parameters). A list carries
/// no machine names to key its entries by, so it reads as no parameters;
/// the next update of the script stores the current shape.
fn legacy_parameters<'de, D>(
    deserializer: D,
) -> std::result::Result<HashMap<String, ScriptParameter>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Parameters {
        Keyed(HashMap<String, ScriptParameter>),
        Legacy(#[allow(dead_code, reason = "only its shape matters")] Vec<serde::de::IgnoredAny>),
    }

    Ok(match Parameters::deserialize(deserializer)? {
        Parameters::Keyed(parameters) => parameters,
        Parameters::Legacy(_) => HashMap::new(),
    })
}

/// A user-authored script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) name: String,
    pub(super) description: String,
    pub(super) short_description: String,
    pub(super) is_public: bool,
    /// The script's icon, stored by the `icons` domain.
    pub(super) icon_id: Option<Uuid>,
    pub(super) version: u64,
    pub(super) script: String,
    pub(super) settings: ScriptSettings,
    pub(super) checksum: String,
    pub(super) last_updated: SystemTime,
    /// The kind of script this is: `"scraper"` or `"parser"`, enforced by
    /// `ScriptsService::create`/`update`'s validation — but it's a `String`
    /// rather than an enum since more kinds are expected later.
    pub(super) r#type: String,
}

impl Script {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// The user owning this script.
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    /// A one-line summary, shorter than [`Self::description`], for display
    /// where space is limited (e.g. a marketplace list row).
    pub fn short_description(&self) -> &str {
        &self.short_description
    }

    pub fn is_public(&self) -> bool {
        self.is_public
    }

    /// The id of the script's icon, stored by the `icons` domain, `None`
    /// if it has none.
    pub fn icon_id(&self) -> Option<Uuid> {
        self.icon_id
    }

    /// The only hosts (or subdomains of them) this script's HTTP/browser
    /// calls may reach. Empty means unrestricted.
    pub fn allowed_domains(&self) -> &[String] {
        &self.settings.allowed_domains
    }

    /// The parameters this script needs from the user before it can run,
    /// keyed by machine name.
    pub fn parameters(&self) -> &HashMap<String, ScriptParameter> {
        &self.settings.parameters
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn script(&self) -> &str {
        &self.script
    }

    /// Only read by test fixtures today — production code only needs
    /// [`Self::allowed_domains`]/[`Self::parameters`], never the whole
    /// settings back.
    #[cfg(test)]
    pub fn settings(&self) -> &ScriptSettings {
        &self.settings
    }

    /// Hex-encoded SHA-256 digest of [`Self::script`], computed by the
    /// server on create/update (see `ScriptsService::create`/`update`) —
    /// never caller-supplied, so there's no setter for it on [`NewScript`]/
    /// [`UpdateScript`]. Only read by test fixtures today — not yet
    /// exposed over gRPC, so production code never needs it back.
    #[cfg(test)]
    pub fn checksum(&self) -> &str {
        &self.checksum
    }

    pub fn last_updated(&self) -> SystemTime {
        self.last_updated
    }

    pub fn r#type(&self) -> &str {
        &self.r#type
    }
}

/// Everything about a [`Script`] but its content and checksum, as returned
/// by the paginated listings
/// ([`super::ScriptsService::list_enabled`]/[`super::ScriptsService::list_public`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptMetadata {
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) description: String,
    pub(super) short_description: String,
    pub(super) is_public: bool,
    /// See [`Script::icon_id`].
    pub(super) icon_id: Option<Uuid>,
    pub(super) version: u64,
    pub(super) settings: ScriptSettings,
    pub(super) last_updated: SystemTime,
    /// See [`Script::type`].
    pub(super) r#type: String,
}

impl ScriptMetadata {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    /// See [`Script::short_description`].
    pub fn short_description(&self) -> &str {
        &self.short_description
    }

    pub fn is_public(&self) -> bool {
        self.is_public
    }

    /// See [`Script::icon_id`].
    pub fn icon_id(&self) -> Option<Uuid> {
        self.icon_id
    }

    /// See [`Script::allowed_domains`].
    pub fn allowed_domains(&self) -> &[String] {
        &self.settings.allowed_domains
    }

    /// See [`Script::parameters`].
    pub fn parameters(&self) -> &HashMap<String, ScriptParameter> {
        &self.settings.parameters
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn last_updated(&self) -> SystemTime {
        self.last_updated
    }

    pub fn r#type(&self) -> &str {
        &self.r#type
    }
}

/// Where a page of a paginated listing resumes: right after the script
/// `id`, which sorted at `sorted_at` (when it was enabled, for
/// [`super::ScriptsService::list_enabled`], or last updated, for
/// [`super::ScriptsService::list_public`]). `id` breaks ties between
/// scripts sorted at the same second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptsCursor {
    pub sorted_at: SystemTime,
    pub id: Uuid,
}

/// Input to [`super::ScriptsService::list_enabled`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListUserScripts {
    pub user_id: Uuid,
    /// How many scripts to return at most. 0 means the default.
    pub page_size: u32,
    /// The [`ScriptMetadataPage::next_page_token`] of the previous page, or
    /// empty for the first page.
    pub page_token: String,
}

/// Input to [`super::ScriptsService::list_public`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPublicScripts {
    /// How many scripts to return at most. 0 means the default.
    pub page_size: u32,
    /// The [`ScriptMetadataPage::next_page_token`] of the previous page, or
    /// empty for the first page.
    pub page_token: String,
}

/// A page of scripts returned by [`super::ScriptsService::list_enabled`]/
/// [`super::ScriptsService::list_public`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptMetadataPage {
    pub scripts: Vec<ScriptMetadata>,
    /// The token listing the page after this one, or `None` when this is
    /// the last page.
    pub next_page_token: Option<String>,
}

/// A new script to be created by the scripts service. Validated (see the
/// `MAX_*` bounds above) before anything else.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct NewScript {
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_NAME_LEN))]
    pub name: String,
    #[validate(length(max = MAX_DESCRIPTION_LEN))]
    pub description: String,
    #[validate(length(max = MAX_SHORT_DESCRIPTION_LEN))]
    pub short_description: String,
    pub is_public: bool,
    /// An icon created beforehand through the `icons` domain, which the
    /// service checks exists.
    pub icon_id: Option<Uuid>,
    #[validate(custom(function = "valid_script"))]
    pub script: String,
    #[validate(custom(function = "valid_settings"))]
    pub settings: ScriptSettings,
    pub r#type: String,
}

/// A request to update an existing script, made by `user_id`. Validated
/// like [`NewScript`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct UpdateScript {
    pub id: Uuid,
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_NAME_LEN))]
    pub name: String,
    #[validate(length(max = MAX_DESCRIPTION_LEN))]
    pub description: String,
    #[validate(length(max = MAX_SHORT_DESCRIPTION_LEN))]
    pub short_description: String,
    pub is_public: bool,
    /// An icon created beforehand through the `icons` domain, which the
    /// service checks exists.
    pub icon_id: Option<Uuid>,
    #[validate(custom(function = "valid_script"))]
    pub script: String,
    #[validate(custom(function = "valid_settings"))]
    pub settings: ScriptSettings,
    pub r#type: String,
}

/// Input to [`super::ScriptsService::list_all`]. Not validated here: only
/// reachable through `admin::AdminService::list_scripts`, which validates
/// its own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListScripts {
    pub offset: u64,
    pub limit: u32,
}

/// A page of scripts returned by [`super::ScriptsService::list_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptsPage {
    pub scripts: Vec<Script>,
    /// How many scripts exist in total, across every page.
    pub total: u64,
}

/// Input to [`super::ScriptsService::set_public`]. Not validated here: only
/// reachable through `admin::AdminService`, which parses `script_id` from
/// its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetScriptVisibility {
    pub script_id: Uuid,
    pub is_public: bool,
}

/// Input to [`super::ScriptsService::delete`]. Not validated here, for the
/// same reason as [`SetScriptVisibility`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteScript {
    pub script_id: Uuid,
}

/// Input to [`super::ScriptsService::delete_all_for_user`]. Not validated
/// here, for the same reason as [`SetScriptVisibility`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteUserScripts {
    pub user_id: Uuid,
}

/// Input to [`super::ScriptsService::count_enabled_for_account`]. Not
/// validated: `account_id` is never client-supplied, only ever read back
/// from an already-persisted [`crate::domains::users::User`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountAccountEnabledScripts {
    pub account_id: Uuid,
}

/// Server-wide script counters, returned by
/// [`super::ScriptsService::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptsStats {
    pub script_count: u64,
    pub public_script_count: u64,
}

/// Builds a [`Script`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeScript {
    script: Script,
}

#[cfg(test)]
impl FakeScript {
    pub(crate) fn new() -> Self {
        Self {
            script: Script {
                id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
                name: crate::testing::random_hex(8),
                description: crate::testing::random_hex(16),
                short_description: crate::testing::random_hex(16),
                is_public: crate::testing::random_bool(),
                icon_id: Some(Uuid::now_v7()),
                version: 1,
                script: crate::testing::random_hex(64),
                settings: ScriptSettings {
                    parameters: HashMap::from([(
                        crate::testing::random_hex(6),
                        ScriptParameter {
                            label: crate::testing::random_hex(6),
                            placeholder: crate::testing::random_hex(8),
                            parameter_type: ScriptParameterType::String,
                            required: crate::testing::random_bool(),
                            secret: crate::testing::random_bool(),
                        },
                    )]),
                    allowed_domains: vec![format!("{}.example.com", crate::testing::random_hex(6))],
                },
                checksum: crate::testing::random_hex(64),
                last_updated: crate::testing::random_past_time(),
                r#type: "parser".to_string(),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.script.id = id;
        self
    }

    pub(crate) fn with_user_id(mut self, user_id: Uuid) -> Self {
        self.script.user_id = user_id;
        self
    }

    pub(crate) fn with_name(mut self, name: impl Into<String>) -> Self {
        self.script.name = name.into();
        self
    }

    pub(crate) fn with_description(mut self, description: impl Into<String>) -> Self {
        self.script.description = description.into();
        self
    }

    pub(crate) fn with_short_description(mut self, short_description: impl Into<String>) -> Self {
        self.script.short_description = short_description.into();
        self
    }

    pub(crate) fn with_is_public(mut self, is_public: bool) -> Self {
        self.script.is_public = is_public;
        self
    }

    pub(crate) fn with_icon_id(mut self, icon_id: Option<Uuid>) -> Self {
        self.script.icon_id = icon_id;
        self
    }

    pub(crate) fn with_settings(mut self, settings: ScriptSettings) -> Self {
        self.script.settings = settings;
        self
    }

    pub(crate) fn with_version(mut self, version: u64) -> Self {
        self.script.version = version;
        self
    }

    pub(crate) fn with_script(mut self, script: impl Into<String>) -> Self {
        self.script.script = script.into();
        self
    }

    pub(crate) fn with_checksum(mut self, checksum: impl Into<String>) -> Self {
        self.script.checksum = checksum.into();
        self
    }

    pub(crate) fn with_last_updated(mut self, last_updated: SystemTime) -> Self {
        self.script.last_updated = last_updated;
        self
    }

    pub(crate) fn with_type(mut self, r#type: impl Into<String>) -> Self {
        self.script.r#type = r#type.into();
        self
    }

    pub(crate) fn build(self) -> Script {
        self.script
    }
}

/// Builds a [`ScriptMetadata`] filled with random-but-plausible data,
/// overridable field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeScriptMetadata {
    metadata: ScriptMetadata,
}

#[cfg(test)]
impl FakeScriptMetadata {
    pub(crate) fn new() -> Self {
        let script = FakeScript::new().build();
        Self {
            metadata: ScriptMetadata {
                id: script.id,
                name: script.name,
                description: script.description,
                short_description: script.short_description,
                is_public: script.is_public,
                icon_id: script.icon_id,
                version: script.version,
                settings: script.settings,
                last_updated: script.last_updated,
                r#type: script.r#type,
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.metadata.id = id;
        self
    }

    pub(crate) fn with_is_public(mut self, is_public: bool) -> Self {
        self.metadata.is_public = is_public;
        self
    }

    pub(crate) fn with_last_updated(mut self, last_updated: SystemTime) -> Self {
        self.metadata.last_updated = last_updated;
        self
    }

    pub(crate) fn build(self) -> ScriptMetadata {
        self.metadata
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_persisted_with_a_parameter_list_read_as_no_parameters() {
        let settings: ScriptSettings =
            serde_json::from_str(r#"{"parameters":[],"allowed_domains":["example.com"]}"#).unwrap();

        assert_eq!(settings.parameters, HashMap::new());
        assert_eq!(settings.allowed_domains, vec!["example.com".to_string()]);
    }

    #[test]
    fn settings_round_trip_through_json() {
        let settings = FakeScript::new().build().settings;

        let json = serde_json::to_string(&settings).unwrap();

        assert_eq!(
            serde_json::from_str::<ScriptSettings>(&json).unwrap(),
            settings
        );
    }

    #[test]
    fn fake_script_builds_with_plausible_defaults() {
        let script = FakeScript::new().build();

        assert!(!script.name.is_empty());
        assert!(!script.script.is_empty());
        assert_eq!(script.version, 1);
    }

    #[test]
    fn fake_script_metadata_overrides_defaults() {
        let id = Uuid::now_v7();
        let last_updated = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let metadata = FakeScriptMetadata::new()
            .with_id(id)
            .with_is_public(true)
            .with_last_updated(last_updated)
            .build();

        assert_eq!(metadata.id, id);
        assert!(metadata.is_public);
        assert_eq!(metadata.last_updated, last_updated);
        assert!(!metadata.name.is_empty());
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let user_id = Uuid::now_v7();
        let icon_id = Uuid::now_v7();
        let last_updated = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let settings = ScriptSettings {
            parameters: HashMap::from([(
                "api_key".to_string(),
                ScriptParameter {
                    label: "API key".to_string(),
                    placeholder: "abc123".to_string(),
                    parameter_type: ScriptParameterType::String,
                    required: true,
                    secret: true,
                },
            )]),
            allowed_domains: vec!["example.com".to_string()],
        };

        let script = FakeScript::new()
            .with_id(id)
            .with_user_id(user_id)
            .with_name("My Script")
            .with_description("Does something useful")
            .with_short_description("Does something")
            .with_is_public(true)
            .with_icon_id(Some(icon_id))
            .with_version(3)
            .with_script("echo hello")
            .with_settings(settings.clone())
            .with_checksum("abc123")
            .with_last_updated(last_updated)
            .with_type("parser")
            .build();

        assert_eq!(
            script,
            Script {
                id,
                user_id,
                name: "My Script".to_string(),
                description: "Does something useful".to_string(),
                short_description: "Does something".to_string(),
                is_public: true,
                icon_id: Some(icon_id),
                version: 3,
                script: "echo hello".to_string(),
                settings,
                checksum: "abc123".to_string(),
                last_updated,
                r#type: "parser".to_string(),
            }
        );
    }
}

use std::collections::HashMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
    /// The only values a [`ScriptParameterType::String`] parameter accepts,
    /// offered by the client as a select, in this order. Empty means free
    /// input.
    #[serde(default)]
    pub choices: Vec<ScriptParameterChoice>,
}

/// One of the values a [`ScriptParameter`] with choices accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptParameterChoice {
    /// What the script receives when this choice is picked, e.g. "sms".
    pub value: String,
    /// What the form shows for it, e.g. "SMS".
    pub label: String,
}

/// A script's declared configuration schema: the parameters it needs from
/// the user before it can run, and the hosts it may reach.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScriptSettings {
    /// Keyed by the parameter's machine name.
    #[serde(default)]
    pub parameters: HashMap<String, ScriptParameter>,
    /// The only hosts (or subdomains of them) this script's HTTP/browser
    /// calls may reach. Empty means unrestricted.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Everything about a script but its source, as the store
/// (`tools::store`) serves it: at its latest approved version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptMetadata {
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) description: String,
    pub(super) short_description: String,
    /// Always `true`: the store only serves approved scripts, which every
    /// user may see. Kept for the protos, whose clients read it.
    pub(super) is_public: bool,
    /// The script's icon, served by the `icons` domain (from the store).
    pub(super) icon_id: Option<Uuid>,
    pub(super) version: u64,
    pub(super) settings: ScriptSettings,
    /// When this version was approved in the store.
    pub(super) last_updated: SystemTime,
    /// The kind of script this is, e.g. `"scraper"` or `"parser"`. A
    /// `String` rather than an enum since more kinds are expected later.
    pub(super) r#type: String,
    /// Whether the script drives the embedded browser (`fyde.browser`), so
    /// a client can start it while setting a run up. `false` means it never
    /// does (a client may still start it lazily).
    pub(super) uses_browser: bool,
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

    /// A one-line summary, shorter than [`Self::description`], for display
    /// where space is limited (e.g. a marketplace list row).
    pub fn short_description(&self) -> &str {
        &self.short_description
    }

    pub fn is_public(&self) -> bool {
        self.is_public
    }

    /// The id of the script's icon, `None` if it has none.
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

    pub fn last_updated(&self) -> SystemTime {
        self.last_updated
    }

    pub fn r#type(&self) -> &str {
        &self.r#type
    }

    /// See [`ScriptMetadata::uses_browser`]'s field.
    pub fn uses_browser(&self) -> bool {
        self.uses_browser
    }
}

/// A script with its source, as [`super::ScriptsService::fetch_by_id`]
/// returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub(super) metadata: ScriptMetadata,
    pub(super) script: String,
}

impl Script {
    /// Everything but the source.
    pub fn metadata(&self) -> &ScriptMetadata {
        &self.metadata
    }

    pub fn id(&self) -> Uuid {
        self.metadata.id
    }

    pub fn name(&self) -> &str {
        &self.metadata.name
    }

    pub fn description(&self) -> &str {
        &self.metadata.description
    }

    pub fn short_description(&self) -> &str {
        &self.metadata.short_description
    }

    pub fn is_public(&self) -> bool {
        self.metadata.is_public
    }

    pub fn icon_id(&self) -> Option<Uuid> {
        self.metadata.icon_id
    }

    pub fn allowed_domains(&self) -> &[String] {
        self.metadata.allowed_domains()
    }

    pub fn parameters(&self) -> &HashMap<String, ScriptParameter> {
        self.metadata.parameters()
    }

    pub fn version(&self) -> u64 {
        self.metadata.version
    }

    /// The script's Lua source.
    pub fn script(&self) -> &str {
        &self.script
    }

    pub fn last_updated(&self) -> SystemTime {
        self.metadata.last_updated
    }

    pub fn r#type(&self) -> &str {
        &self.metadata.r#type
    }

    pub fn uses_browser(&self) -> bool {
        self.metadata.uses_browser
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

/// Input to [`super::ScriptsService::list_all`]. Not validated here: only
/// reachable through `admin::AdminService::list_scripts`, which validates
/// its own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListScripts {
    pub offset: u64,
    pub limit: u32,
    /// Only lists scripts owned by this user. Owners live in the store, so
    /// no script listed here has one: any owner lists nothing.
    pub owner_user_id: Option<Uuid>,
    /// Only lists scripts of this type, e.g. `"scraper"`.
    pub script_type: Option<String>,
    /// Only lists public scripts when `true` (every one), private ones when
    /// `false` (none).
    pub is_public: Option<bool>,
    /// Only lists scripts whose name contains this, ignoring case.
    pub name_contains: Option<String>,
}

impl ListScripts {
    /// Every script, `limit` at a time from `offset`.
    #[cfg(test)]
    pub fn all(offset: u64, limit: u32) -> Self {
        Self {
            offset,
            limit,
            owner_user_id: None,
            script_type: None,
            is_public: None,
            name_contains: None,
        }
    }
}

/// A page of scripts returned by [`super::ScriptsService::list_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptsPage {
    pub scripts: Vec<ScriptMetadata>,
    /// How many scripts match the listing in total, across every page.
    pub total: u64,
}

/// Input to [`super::ScriptsService::delete_all_for_user`]. Not validated:
/// `user_id` is never client-supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteUserScripts {
    pub user_id: Uuid,
}

/// Input to [`super::ScriptsService::count_enabled_for_user`]. Not
/// validated: `user_id` is never client-supplied, only ever the caller's
/// session's or parsed from its request by `admin::AdminService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountUserEnabledScripts {
    pub user_id: Uuid,
}

/// Input to [`super::ScriptsService::count_enabled_by`]. Not validated:
/// only reachable through `admin::AdminService::get_script`, which parses
/// `script_id` from its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountScriptEnabledBy {
    pub script_id: Uuid,
}

/// Server-wide script counters, returned by
/// [`super::ScriptsService::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptsStats {
    pub script_count: u64,
    pub public_script_count: u64,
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
        Self {
            metadata: ScriptMetadata {
                id: Uuid::now_v7(),
                name: crate::testing::random_hex(8),
                description: crate::testing::random_hex(16),
                short_description: crate::testing::random_hex(16),
                is_public: true,
                icon_id: Some(Uuid::now_v7()),
                version: 1,
                settings: ScriptSettings {
                    parameters: HashMap::from([(
                        crate::testing::random_hex(6),
                        ScriptParameter {
                            label: crate::testing::random_hex(6),
                            placeholder: crate::testing::random_hex(8),
                            parameter_type: ScriptParameterType::String,
                            required: crate::testing::random_bool(),
                            secret: crate::testing::random_bool(),
                            choices: Vec::new(),
                        },
                    )]),
                    allowed_domains: vec![format!("{}.example.com", crate::testing::random_hex(6))],
                },
                last_updated: crate::testing::random_past_time(),
                r#type: "parser".to_string(),
                uses_browser: crate::testing::random_bool(),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.metadata.id = id;
        self
    }

    pub(crate) fn with_name(mut self, name: impl Into<String>) -> Self {
        self.metadata.name = name.into();
        self
    }

    pub(crate) fn with_version(mut self, version: u64) -> Self {
        self.metadata.version = version;
        self
    }

    pub(crate) fn with_type(mut self, r#type: impl Into<String>) -> Self {
        self.metadata.r#type = r#type.into();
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
                metadata: FakeScriptMetadata::new().build(),
                script: crate::testing::random_hex(64),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.script.metadata.id = id;
        self
    }

    pub(crate) fn with_script(mut self, script: impl Into<String>) -> Self {
        self.script.script = script.into();
        self
    }

    pub(crate) fn build(self) -> Script {
        self.script
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parameter_without_choices_reads_with_none() {
        let settings: ScriptSettings = serde_json::from_str(
            r#"{"parameters":{"username":{"label":"Identifiant","parameter_type":"string"}}}"#,
        )
        .unwrap();

        assert_eq!(settings.parameters["username"].choices, Vec::new());
    }

    #[test]
    fn fake_script_overrides_defaults() {
        let id = Uuid::now_v7();

        let script = FakeScript::new()
            .with_id(id)
            .with_script("return 1")
            .build();

        assert_eq!(script.id(), id);
        assert_eq!(script.script(), "return 1");
        assert_eq!(script.metadata().id(), id);
        assert!(!script.name().is_empty());
    }

    #[test]
    fn fake_script_metadata_overrides_defaults() {
        let id = Uuid::now_v7();
        let last_updated = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let metadata = FakeScriptMetadata::new()
            .with_id(id)
            .with_name("Ameli")
            .with_version(3)
            .with_type("scraper")
            .with_last_updated(last_updated)
            .build();

        assert_eq!(metadata.id(), id);
        assert_eq!(metadata.name(), "Ameli");
        assert_eq!(metadata.version(), 3);
        assert_eq!(metadata.r#type(), "scraper");
        assert_eq!(metadata.last_updated(), last_updated);
    }
}

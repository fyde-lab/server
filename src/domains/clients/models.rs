use validator::{Validate, ValidationError};

const MAX_ID_LEN: u64 = 64;
const MAX_DISPLAY_NAME_LEN: u64 = 100;
const MAX_SOURCE_URL_LEN: u64 = 2048;
/// The longest address RFC 5321 lets a mail path carry.
const MAX_CONTACT_EMAIL_LEN: u64 = 254;

/// A client application known to talk to this server, e.g. the Android app
/// or the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// A stable identifier, e.g. `"fyde-cli"`, `"fyde-android"`.
    pub(super) id: String,
    /// A human-readable name, e.g. `"Fyde for Android"`.
    pub(super) display_name: String,
    /// Where the client's source code lives.
    pub(super) source_url: String,
    /// The address to reach whoever maintains the client.
    pub(super) contact_email: String,
}

impl Client {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn source_url(&self) -> &str {
        &self.source_url
    }

    pub fn contact_email(&self) -> &str {
        &self.contact_email
    }
}

fn id_charset(id: &str) -> Result<(), ValidationError> {
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ValidationError::new("invalid_character")
            .with_message("must only contain lowercase ASCII letters, digits or '-'".into()));
    }
    Ok(())
}

/// `validator`'s `url` rule accepts any scheme (`ftp:`, `javascript:`, ...);
/// a source URL must be one a browser opens.
fn http_scheme(url: &str) -> Result<(), ValidationError> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(ValidationError::new("invalid_scheme")
            .with_message("must be an http:// or https:// URL".into()));
    }
    Ok(())
}

/// Input to [`super::ClientsService::get`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct GetClient {
    #[validate(length(min = 1, max = MAX_ID_LEN), custom(function = "id_charset"))]
    pub id: String,
}

/// Input to [`super::ClientsService::delete`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct DeleteClient {
    #[validate(length(min = 1, max = MAX_ID_LEN), custom(function = "id_charset"))]
    pub id: String,
}

/// Input to [`super::ClientsService::set`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetClient {
    #[validate(length(min = 1, max = MAX_ID_LEN), custom(function = "id_charset"))]
    pub id: String,
    #[validate(length(min = 1, max = MAX_DISPLAY_NAME_LEN))]
    pub display_name: String,
    #[validate(
        length(min = 1, max = MAX_SOURCE_URL_LEN),
        url,
        custom(function = "http_scheme")
    )]
    pub source_url: String,
    #[validate(length(min = 1, max = MAX_CONTACT_EMAIL_LEN), email)]
    pub contact_email: String,
}

/// Builds a [`Client`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeClient {
    client: Client,
}

#[cfg(test)]
impl FakeClient {
    pub(crate) fn new() -> Self {
        let id = format!("fyde-{}", crate::testing::random_hex(8));
        Self {
            client: Client {
                display_name: format!("Fyde {id}"),
                source_url: format!("https://github.com/fyde-lab/{id}"),
                contact_email: format!("{id}@example.com"),
                id,
            },
        }
    }

    pub(crate) fn with_id(mut self, id: &str) -> Self {
        self.client.id = id.to_string();
        self
    }

    pub(crate) fn with_display_name(mut self, display_name: &str) -> Self {
        self.client.display_name = display_name.to_string();
        self
    }

    pub(crate) fn with_source_url(mut self, source_url: &str) -> Self {
        self.client.source_url = source_url.to_string();
        self
    }

    pub(crate) fn with_contact_email(mut self, contact_email: &str) -> Self {
        self.client.contact_email = contact_email.to_string();
        self
    }

    pub(crate) fn build(self) -> Client {
        self.client
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_set_client() -> SetClient {
        SetClient {
            id: "fyde-cli".to_string(),
            display_name: "Fyde CLI".to_string(),
            source_url: "https://github.com/fyde-lab/cli".to_string(),
            contact_email: "cli@example.com".to_string(),
        }
    }

    #[test]
    fn with_methods_override_defaults() {
        let client = FakeClient::new()
            .with_id("fyde-cli")
            .with_display_name("Fyde CLI")
            .with_source_url("https://github.com/fyde-lab/cli")
            .with_contact_email("cli@example.com")
            .build();

        assert_eq!(
            client,
            Client {
                id: "fyde-cli".to_string(),
                display_name: "Fyde CLI".to_string(),
                source_url: "https://github.com/fyde-lab/cli".to_string(),
                contact_email: "cli@example.com".to_string(),
            }
        );
    }

    #[test]
    fn a_well_formed_client_is_valid() {
        assert!(valid_set_client().validate().is_ok());
    }

    #[test]
    fn an_id_outside_the_charset_is_invalid() {
        for id in ["", "Fyde-CLI", "fyde_cli", "fyde cli", "fydé"] {
            let input = SetClient {
                id: id.to_string(),
                ..valid_set_client()
            };
            assert!(input.validate().is_err(), "{id:?} should be invalid");
            assert!(GetClient { id: id.to_string() }.validate().is_err());
        }
    }

    #[test]
    fn an_overlong_id_is_invalid() {
        let input = SetClient {
            id: "a".repeat(MAX_ID_LEN as usize + 1),
            ..valid_set_client()
        };
        assert!(input.validate().is_err());
    }

    #[test]
    fn an_empty_or_overlong_display_name_is_invalid() {
        for display_name in [String::new(), "a".repeat(MAX_DISPLAY_NAME_LEN as usize + 1)] {
            let input = SetClient {
                display_name,
                ..valid_set_client()
            };
            assert!(input.validate().is_err());
        }
    }

    #[test]
    fn a_source_url_must_be_an_http_url() {
        for source_url in [
            "",
            "not a url",
            "ftp://example.com/cli",
            "javascript:alert(1)",
        ] {
            let input = SetClient {
                source_url: source_url.to_string(),
                ..valid_set_client()
            };
            assert!(
                input.validate().is_err(),
                "{source_url:?} should be invalid"
            );
        }
    }

    #[test]
    fn a_contact_email_must_be_an_email_address() {
        for contact_email in ["", "not-an-email", "a@"] {
            let input = SetClient {
                contact_email: contact_email.to_string(),
                ..valid_set_client()
            };
            assert!(
                input.validate().is_err(),
                "{contact_email:?} should be invalid"
            );
        }
    }
}

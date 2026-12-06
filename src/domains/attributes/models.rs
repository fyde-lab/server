use std::fmt;
use std::str::FromStr;

use uuid::Uuid;
use validator::{Validate, ValidationError};

/// The longest an attribute name can be, in bytes.
pub const MAX_NAME_LEN: u64 = 64;
/// The longest an attribute description can be, in bytes.
pub const MAX_DESCRIPTION_LEN: u64 = 1024;
/// The most attributes a user can define on top of the default ones.
pub const MAX_USER_ATTRIBUTES: u64 = 100;

/// The type an attribute's values must have, mirroring the value types a
/// document's (client-encrypted) metadata can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeType {
    String,
    Integer,
    Float,
    Boolean,
    Date,
    Amount,
    Select,
}

impl AttributeType {
    /// The name this type is persisted under.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Float => "float",
            Self::Boolean => "boolean",
            Self::Date => "date",
            Self::Amount => "amount",
            Self::Select => "select",
        }
    }
}

impl fmt::Display for AttributeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AttributeType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        [
            Self::String,
            Self::Integer,
            Self::Float,
            Self::Boolean,
            Self::Date,
            Self::Amount,
            Self::Select,
        ]
        .into_iter()
        .find(|r#type| r#type.as_str() == s)
        .ok_or_else(|| format!("unknown attribute type {s:?}"))
    }
}

/// The definition of an attribute documents can carry: the name its values
/// are stored under, the type they must have, and what it means. Default
/// definitions (`user_id` of `None`, seeded by
/// `migrations/0012_create_attributes.sql`) are shared by every user; the
/// others belong to the user who defined them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub(super) id: Uuid,
    pub(super) user_id: Option<Uuid>,
    pub(super) name: String,
    pub(super) r#type: AttributeType,
    pub(super) description: String,
}

impl Attribute {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// The user who defined it, `None` for a default.
    pub fn user_id(&self) -> Option<Uuid> {
        self.user_id
    }

    /// Whether this is a default attribute, shared by every user, rather
    /// than one a user defined.
    pub fn is_default(&self) -> bool {
        self.user_id.is_none()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn r#type(&self) -> AttributeType {
        self.r#type
    }

    pub fn description(&self) -> &str {
        &self.description
    }
}

/// Input to [`super::AttributesService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAttributes {
    /// From the caller's authenticated session.
    pub user_id: Uuid,
}

/// Input to [`super::AttributesService::set`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetAttribute {
    /// From the caller's authenticated session.
    pub user_id: Uuid,
    #[validate(
        length(min = 1, max = MAX_NAME_LEN),
        custom(function = "snake_case")
    )]
    pub name: String,
    /// `None` when the caller didn't pick one, which the service rejects.
    pub r#type: Option<AttributeType>,
    #[validate(length(max = MAX_DESCRIPTION_LEN))]
    pub description: String,
}

/// Input to [`super::AttributesService::set_default`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetDefaultAttribute {
    #[validate(
        length(min = 1, max = MAX_NAME_LEN),
        custom(function = "snake_case")
    )]
    pub name: String,
    /// `None` when the caller didn't pick one, which the service rejects.
    pub r#type: Option<AttributeType>,
    #[validate(length(max = MAX_DESCRIPTION_LEN))]
    pub description: String,
}

/// Input to [`super::AttributesService::list_own`]. Not validated: only
/// `admin` calls it, with an id it validated itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListOwnAttributes {
    pub user_id: Uuid,
}

/// Input to [`super::AttributesService::delete_all_for_user`]. Not
/// validated: only `admin` calls it, with an id it validated itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteUserAttributes {
    pub user_id: Uuid,
}

/// Checks `name` is snake_case ASCII: a lowercase letter, then lowercase
/// letters, digits or underscores.
fn snake_case(name: &str) -> Result<(), ValidationError> {
    let mut bytes = name.bytes();
    let is_snake_case = bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !is_snake_case {
        return Err(ValidationError::new("not_snake_case").with_message(
            "must be a lowercase ASCII letter, then lowercase letters, digits or underscores"
                .into(),
        ));
    }
    Ok(())
}

/// Builds an [`Attribute`] filled with random-but-plausible data, overridable
/// field by field, for use in tests. Defaults to a user's own attribute.
#[cfg(test)]
pub(crate) struct FakeAttribute {
    attribute: Attribute,
}

#[cfg(test)]
impl FakeAttribute {
    pub(crate) fn new() -> Self {
        Self {
            attribute: Attribute {
                id: Uuid::new_v4(),
                user_id: Some(Uuid::new_v4()),
                name: format!("attribute_{}", crate::testing::random_hex(8)),
                r#type: AttributeType::String,
                description: crate::testing::random_hex(16),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.attribute.id = id;
        self
    }

    pub(crate) fn with_user_id(mut self, user_id: Option<Uuid>) -> Self {
        self.attribute.user_id = user_id;
        self
    }

    pub(crate) fn with_name(mut self, name: &str) -> Self {
        self.attribute.name = name.to_string();
        self
    }

    pub(crate) fn with_type(mut self, r#type: AttributeType) -> Self {
        self.attribute.r#type = r#type;
        self
    }

    pub(crate) fn with_description(mut self, description: &str) -> Self {
        self.attribute.description = description.to_string();
        self
    }

    pub(crate) fn build(self) -> Attribute {
        self.attribute
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_attribute(name: &str) -> SetAttribute {
        SetAttribute {
            user_id: Uuid::new_v4(),
            name: name.to_string(),
            r#type: Some(AttributeType::Date),
            description: String::new(),
        }
    }

    #[test]
    fn attribute_types_round_trip_through_their_name() {
        for name in [
            "string", "integer", "float", "boolean", "date", "amount", "select",
        ] {
            assert_eq!(AttributeType::from_str(name).unwrap().as_str(), name);
        }
        assert!(AttributeType::from_str("money").is_err());
    }

    #[test]
    fn set_attribute_accepts_a_snake_case_name() {
        assert!(set_attribute("insurance_claim_2").validate().is_ok());
    }

    #[test]
    fn set_attribute_rejects_a_name_that_isnt_snake_case() {
        for name in ["", "Price", "net-pay", "2nd", "_price", "prix_été"] {
            assert!(set_attribute(name).validate().is_err(), "{name:?}");
        }
    }

    #[test]
    fn set_attribute_rejects_a_name_longer_than_the_limit() {
        let name = "a".repeat(MAX_NAME_LEN as usize + 1);

        assert!(set_attribute(&name).validate().is_err());
    }

    #[test]
    fn set_attribute_rejects_a_description_longer_than_the_limit() {
        let mut input = set_attribute("price");
        input.description = "a".repeat(MAX_DESCRIPTION_LEN as usize + 1);

        assert!(input.validate().is_err());
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::new_v4();

        let attribute = FakeAttribute::new()
            .with_id(id)
            .with_user_id(None)
            .with_name("net_pay")
            .with_type(AttributeType::Amount)
            .with_description("The pay")
            .build();

        assert_eq!(
            attribute,
            Attribute {
                id,
                user_id: None,
                name: "net_pay".to_string(),
                r#type: AttributeType::Amount,
                description: "The pay".to_string(),
            }
        );
        assert!(attribute.is_default());
    }
}

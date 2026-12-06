use std::sync::Arc;

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use crate::tools::{transactor::Transactor, uuid::UuidProvider};

use super::storage_postgres::AttributesStorage;
use super::{
    Attribute, AttributesError, AttributesService, DeleteUserAttributes, ListAttributes,
    ListOwnAttributes, MAX_USER_ATTRIBUTES, Result, SetAttribute, SetDefaultAttribute,
};

fn invalid_input(errors: ValidationErrors) -> AttributesError {
    AttributesError::InvalidInput(errors.to_string())
}

/// The default [`AttributesService`] implementation, persisting through an
/// injected [`AttributesStorage`] (inside an injected [`Transactor`] where
/// several storage calls must see each other's writes).
pub struct DefaultAttributesService {
    storage: Arc<dyn AttributesStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultAttributesService {
    pub fn new(
        storage: Arc<dyn AttributesStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            transactor,
        }
    }
}

#[async_trait]
impl AttributesService for DefaultAttributesService {
    async fn list(&self, input: ListAttributes) -> Result<Vec<Attribute>> {
        let ListAttributes { user_id } = input;

        self.storage.list_for_user(user_id).await
    }

    async fn set(&self, input: SetAttribute) -> Result<Attribute> {
        input.validate().map_err(invalid_input)?;
        let SetAttribute {
            user_id,
            name,
            r#type,
            description,
        } = input;
        let r#type = r#type.ok_or_else(|| {
            AttributesError::InvalidInput("an attribute type is required".to_string())
        })?;

        // Look-up, count-check and write in one unit of work, so two
        // concurrent calls can't both pass the check against the same state.
        self.transactor
            .transaction(async {
                // A user can't shadow a default: every document carrying
                // `name` must keep meaning the same thing, whoever reads it.
                if self.storage.fetch_default_by_name(&name).await?.is_some() {
                    return Err(AttributesError::AlreadyExists(format!(
                        "{name:?} is already a default attribute"
                    )));
                }

                if let Some(existing) = self.storage.fetch_for_user_by_name(user_id, &name).await? {
                    let attribute = Attribute {
                        r#type,
                        description,
                        ..existing
                    };
                    self.storage.update(&attribute).await?;
                    return Ok(attribute);
                }

                let count = self.storage.count_for_user(user_id).await?;
                if count >= MAX_USER_ATTRIBUTES {
                    return Err(AttributesError::QuotaExceeded(format!(
                        "user {user_id} already has {count} attributes, the most a user may define"
                    )));
                }

                let attribute = Attribute {
                    id: self.uuid_provider.generate(),
                    user_id: Some(user_id),
                    name,
                    r#type,
                    description,
                };
                self.storage.insert(&attribute).await?;
                Ok(attribute)
            })
            .await
    }

    async fn delete_all_for_user(&self, input: DeleteUserAttributes) -> Result<u64> {
        let DeleteUserAttributes { user_id } = input;

        self.storage.delete_all_for_user(user_id).await
    }

    async fn list_own(&self, input: ListOwnAttributes) -> Result<Vec<Attribute>> {
        self.storage.list_own(input.user_id).await
    }

    async fn set_default(&self, input: SetDefaultAttribute) -> Result<Attribute> {
        input.validate().map_err(invalid_input)?;
        let SetDefaultAttribute {
            name,
            r#type,
            description,
        } = input;
        let r#type = r#type.ok_or_else(|| {
            AttributesError::InvalidInput("an attribute type is required".to_string())
        })?;

        self.transactor
            .transaction(async {
                if let Some(existing) = self.storage.fetch_default_by_name(&name).await? {
                    // Documents' encrypted metadata, which the server can't
                    // see, may hold values of the current type.
                    if existing.r#type != r#type {
                        return Err(AttributesError::FailedPrecondition(format!(
                            "the default attribute {name:?} is a {}: its type can't change",
                            existing.r#type
                        )));
                    }
                    let attribute = Attribute {
                        description,
                        ..existing
                    };
                    self.storage.update(&attribute).await?;
                    return Ok(attribute);
                }

                // A default must mean the same thing to every user: one who
                // already gave the name its own meaning would see it change.
                let users = self.storage.count_users_defining(&name).await?;
                if users > 0 {
                    return Err(AttributesError::FailedPrecondition(format!(
                        "{users} user(s) already defined an attribute named {name:?}"
                    )));
                }

                let attribute = Attribute {
                    id: self.uuid_provider.generate(),
                    user_id: None,
                    name,
                    r#type,
                    description,
                };
                self.storage.insert(&attribute).await?;
                Ok(attribute)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::attributes::storage_postgres::MockAttributesStorage;
    use crate::domains::attributes::{AttributeType, FakeAttribute};
    use crate::tools::transactor::FakeTransactor;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use uuid::Uuid;

    fn service(
        storage: MockAttributesStorage,
        uuid_provider: MockUuidProvider,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultAttributesService {
        DefaultAttributesService::new(Arc::new(storage), Arc::new(uuid_provider), transactor)
    }

    fn set_input(user_id: Uuid, name: &str) -> SetAttribute {
        SetAttribute {
            user_id,
            name: name.to_string(),
            r#type: Some(AttributeType::Date),
            description: "When the warranty ends".to_string(),
        }
    }

    #[tokio::test]
    async fn lists_the_users_attributes() {
        // Init
        let mut storage = MockAttributesStorage::new();

        // Variables
        let user_id = Uuid::new_v4();
        let attributes = vec![
            FakeAttribute::new().with_user_id(None).build(),
            FakeAttribute::new().with_user_id(Some(user_id)).build(),
        ];

        // Mocks
        let returned = attributes.clone();
        storage
            .expect_list_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = service(
            storage,
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .list(ListAttributes { user_id })
        .await
        .unwrap();

        // Asserts
        assert_eq!(listed, attributes);
    }

    #[tokio::test]
    async fn defines_a_new_attribute_for_the_user() {
        // Init
        let mut storage = MockAttributesStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user_id = Uuid::new_v4();
        let id = Uuid::new_v4();
        let expected = FakeAttribute::new()
            .with_id(id)
            .with_user_id(Some(user_id))
            .with_name("warranty_end")
            .with_type(AttributeType::Date)
            .with_description("When the warranty ends")
            .build();

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .with(eq("warranty_end"))
            .times(1)
            .return_once(|_| Ok(None));
        storage
            .expect_fetch_for_user_by_name()
            .with(eq(user_id), eq("warranty_end"))
            .times(1)
            .return_once(|_, _| Ok(None));
        storage
            .expect_count_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(3));
        uuid_provider.expect_generate().times(1).return_const(id);
        storage
            .expect_insert()
            .with(eq(expected.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let attribute = service(storage, uuid_provider, transactor.clone())
            .set(set_input(user_id, "warranty_end"))
            .await
            .unwrap();

        // Asserts
        assert_eq!(attribute, expected);
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn redefines_the_users_attribute_of_the_same_name_without_counting_it() {
        // Init
        let mut storage = MockAttributesStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user_id = Uuid::new_v4();
        let existing = FakeAttribute::new()
            .with_user_id(Some(user_id))
            .with_name("warranty_end")
            .with_type(AttributeType::String)
            .with_description("old")
            .build();
        let expected = FakeAttribute::new()
            .with_id(existing.id())
            .with_user_id(Some(user_id))
            .with_name("warranty_end")
            .with_type(AttributeType::Date)
            .with_description("When the warranty ends")
            .build();

        // Mocks — no `expect_count_for_user`/`expect_insert`: a redefinition
        // neither counts against the quota nor inserts anything.
        storage
            .expect_fetch_default_by_name()
            .times(1)
            .return_once(|_| Ok(None));
        storage
            .expect_fetch_for_user_by_name()
            .times(1)
            .return_once(move |_, _| Ok(Some(existing)));
        storage
            .expect_update()
            .with(eq(expected.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let attribute = service(storage, MockUuidProvider::new(), transactor)
            .set(set_input(user_id, "warranty_end"))
            .await
            .unwrap();

        // Asserts
        assert_eq!(attribute, expected);
    }

    #[tokio::test]
    async fn refuses_to_shadow_a_default_attribute() {
        // Init
        let mut storage = MockAttributesStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .with(eq("net_pay"))
            .times(1)
            .return_once(|_| Ok(Some(FakeAttribute::new().with_user_id(None).build())));

        // Run
        let err = service(storage, MockUuidProvider::new(), transactor.clone())
            .set(set_input(Uuid::new_v4(), "net_pay"))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AttributesError::AlreadyExists(_)), "{err}");
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn refuses_a_new_attribute_past_the_users_quota() {
        // Init
        let mut storage = MockAttributesStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .return_once(|_| Ok(None));
        storage
            .expect_fetch_for_user_by_name()
            .return_once(|_, _| Ok(None));
        storage
            .expect_count_for_user()
            .return_once(|_| Ok(MAX_USER_ATTRIBUTES));

        // Run
        let err = service(storage, MockUuidProvider::new(), transactor)
            .set(set_input(Uuid::new_v4(), "warranty_end"))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AttributesError::QuotaExceeded(_)), "{err}");
    }

    #[tokio::test]
    async fn rejects_invalid_input_before_touching_storage() {
        // Init — no storage expectations: storage must never be reached.
        let transactor = Arc::new(FakeTransactor::new());
        let mut missing_type = set_input(Uuid::new_v4(), "warranty_end");
        missing_type.r#type = None;

        for input in [set_input(Uuid::new_v4(), "Warranty End"), missing_type] {
            // Run
            let err = service(
                MockAttributesStorage::new(),
                MockUuidProvider::new(),
                transactor.clone(),
            )
            .set(input)
            .await
            .unwrap_err();

            // Asserts
            assert!(matches!(err, AttributesError::InvalidInput(_)), "{err}");
        }
        assert_eq!(transactor.commits() + transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn deletes_every_attribute_of_a_user() {
        // Init
        let mut storage = MockAttributesStorage::new();

        // Variables
        let user_id = Uuid::new_v4();

        // Mocks
        storage
            .expect_delete_all_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(4));

        // Run
        let deleted = service(
            storage,
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .delete_all_for_user(DeleteUserAttributes { user_id })
        .await
        .unwrap();

        // Asserts
        assert_eq!(deleted, 4);
    }

    fn set_default_input(name: &str, r#type: AttributeType) -> SetDefaultAttribute {
        SetDefaultAttribute {
            name: name.to_string(),
            r#type: Some(r#type),
            description: "When the warranty ends".to_string(),
        }
    }

    #[tokio::test]
    async fn sets_a_new_default_attribute() {
        // Init
        let mut storage = MockAttributesStorage::new();
        let mut uuids = MockUuidProvider::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let id = Uuid::new_v4();

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .with(eq("warranty_end"))
            .times(1)
            .return_once(|_| Ok(None));
        storage
            .expect_count_users_defining()
            .with(eq("warranty_end"))
            .times(1)
            .return_once(|_| Ok(0));
        uuids.expect_generate().times(1).return_const(id);
        let expected = FakeAttribute::new()
            .with_id(id)
            .with_user_id(None)
            .with_name("warranty_end")
            .with_type(AttributeType::Date)
            .with_description("When the warranty ends")
            .build();
        storage
            .expect_insert()
            .with(eq(expected.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let attribute = service(storage, uuids, transactor.clone())
            .set_default(set_default_input("warranty_end", AttributeType::Date))
            .await
            .unwrap();

        // Asserts
        assert_eq!(attribute, expected);
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn changes_the_description_of_an_existing_default() {
        // Init
        let mut storage = MockAttributesStorage::new();

        // Variables
        let existing = FakeAttribute::new()
            .with_user_id(None)
            .with_name("issued_on")
            .with_type(AttributeType::Date)
            .with_description("old")
            .build();
        let expected = Attribute {
            description: "When the warranty ends".to_string(),
            ..existing.clone()
        };

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .times(1)
            .return_once(move |_| Ok(Some(existing)));
        storage
            .expect_update()
            .with(eq(expected.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let attribute = service(
            storage,
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .set_default(set_default_input("issued_on", AttributeType::Date))
        .await
        .unwrap();

        // Asserts
        assert_eq!(attribute, expected);
    }

    #[tokio::test]
    async fn refuses_to_change_a_defaults_type() {
        // Init
        let mut storage = MockAttributesStorage::new();

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .times(1)
            .return_once(|_| {
                Ok(Some(
                    FakeAttribute::new()
                        .with_user_id(None)
                        .with_type(AttributeType::String)
                        .build(),
                ))
            });

        // Run
        let err = service(
            storage,
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .set_default(set_default_input("issuer", AttributeType::Date))
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AttributesError::FailedPrecondition(_)));
    }

    #[tokio::test]
    async fn refuses_a_default_a_user_already_defined() {
        // Init
        let mut storage = MockAttributesStorage::new();

        // Mocks
        storage
            .expect_fetch_default_by_name()
            .times(1)
            .return_once(|_| Ok(None));
        storage
            .expect_count_users_defining()
            .times(1)
            .return_once(|_| Ok(2));

        // Run
        let err = service(
            storage,
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .set_default(set_default_input("net_pay", AttributeType::Amount))
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AttributesError::FailedPrecondition(_)));
    }

    #[tokio::test]
    async fn set_default_rejects_a_missing_type_or_a_bad_name() {
        // No expectations: nothing must be read or written.
        let service = service(
            MockAttributesStorage::new(),
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        );

        let untyped = service
            .set_default(SetDefaultAttribute {
                r#type: None,
                ..set_default_input("net_pay", AttributeType::Amount)
            })
            .await
            .unwrap_err();
        let misnamed = service
            .set_default(set_default_input("Net Pay", AttributeType::Amount))
            .await
            .unwrap_err();

        assert!(matches!(untyped, AttributesError::InvalidInput(_)));
        assert!(matches!(misnamed, AttributesError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn lists_a_users_own_attributes() {
        // Init
        let mut storage = MockAttributesStorage::new();

        // Variables
        let user_id = Uuid::new_v4();
        let attributes = vec![FakeAttribute::new().with_user_id(Some(user_id)).build()];

        // Mocks
        let returned = attributes.clone();
        storage
            .expect_list_own()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = service(
            storage,
            MockUuidProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .list_own(ListOwnAttributes { user_id })
        .await
        .unwrap();

        // Asserts
        assert_eq!(listed, attributes);
    }
}

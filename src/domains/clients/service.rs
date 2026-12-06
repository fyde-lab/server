use std::sync::Arc;

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use super::{
    Client, ClientsError, ClientsService, DeleteClient, GetClient, Result, SetClient,
    storage_postgres::ClientsStorage,
};

fn invalid_input(errors: ValidationErrors) -> ClientsError {
    ClientsError::InvalidInput(errors.to_string())
}

/// The default [`ClientsService`] implementation: validates each request,
/// delegating persistence to an injected [`ClientsStorage`].
pub struct DefaultClientsService {
    storage: Arc<dyn ClientsStorage>,
}

impl DefaultClientsService {
    pub fn new(storage: Arc<dyn ClientsStorage>) -> Self {
        Self { storage }
    }
}

#[async_trait]
impl ClientsService for DefaultClientsService {
    async fn list(&self) -> Result<Vec<Client>> {
        self.storage.list().await
    }

    async fn get(&self, input: GetClient) -> Result<Client> {
        input.validate().map_err(invalid_input)?;

        self.storage
            .fetch_by_id(&input.id)
            .await?
            .ok_or_else(|| ClientsError::NotFound("client not found".to_string()))
    }

    async fn set(&self, input: SetClient) -> Result<Client> {
        input.validate().map_err(invalid_input)?;
        let SetClient {
            id,
            display_name,
            source_url,
            contact_email,
        } = input;

        let client = Client {
            id,
            display_name,
            source_url,
            contact_email,
        };
        self.storage.upsert(&client).await?;
        Ok(client)
    }

    async fn delete(&self, input: DeleteClient) -> Result<()> {
        input.validate().map_err(invalid_input)?;

        if self.storage.delete(&input.id).await? {
            Ok(())
        } else {
            Err(ClientsError::NotFound("client not found".to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::clients::FakeClient;
    use crate::domains::clients::storage_postgres::MockClientsStorage;
    use mockall::predicate::*;

    fn set_client(client: &Client) -> SetClient {
        SetClient {
            id: client.id().to_string(),
            display_name: client.display_name().to_string(),
            source_url: client.source_url().to_string(),
            contact_email: client.contact_email().to_string(),
        }
    }

    #[tokio::test]
    async fn lists_every_client() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Variables
        let clients = vec![FakeClient::new().build(), FakeClient::new().build()];

        // Mocks
        let returned = clients.clone();
        storage
            .expect_list()
            .times(1)
            .return_once(move || Ok(returned));

        // Run
        let listed = DefaultClientsService::new(Arc::new(storage))
            .list()
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, clients);
    }

    #[tokio::test]
    async fn gets_a_client_by_id() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Variables
        let client = FakeClient::new().build();

        // Mocks
        let returned = client.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(client.id().to_string()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        // Run
        let fetched = DefaultClientsService::new(Arc::new(storage))
            .get(GetClient {
                id: client.id().to_string(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, client);
    }

    #[tokio::test]
    async fn getting_an_unknown_client_fails_with_not_found() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Mocks
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = DefaultClientsService::new(Arc::new(storage))
            .get(GetClient {
                id: "fyde-tv".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ClientsError::NotFound(_)));
    }

    #[tokio::test]
    async fn getting_a_malformed_id_fails_before_reaching_storage() {
        // Init
        let storage = MockClientsStorage::new();

        // Run
        let err = DefaultClientsService::new(Arc::new(storage))
            .get(GetClient {
                id: "Not An Id".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ClientsError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn sets_a_client() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Variables
        let client = FakeClient::new().build();

        // Mocks
        storage
            .expect_upsert()
            .with(eq(client.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let set = DefaultClientsService::new(Arc::new(storage))
            .set(set_client(&client))
            .await
            .unwrap();

        // Asserts
        assert_eq!(set, client);
    }

    #[tokio::test]
    async fn setting_a_malformed_client_fails_before_reaching_storage() {
        // Init
        let storage = MockClientsStorage::new();

        // Variables
        let client = FakeClient::new().with_contact_email("not-an-email").build();

        // Run
        let err = DefaultClientsService::new(Arc::new(storage))
            .set(set_client(&client))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ClientsError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn set_propagates_a_storage_failure() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Mocks
        storage
            .expect_upsert()
            .times(1)
            .return_once(|_| Err(ClientsError::Storage("boom".to_string())));

        // Run
        let err = DefaultClientsService::new(Arc::new(storage))
            .set(set_client(&FakeClient::new().build()))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ClientsError::Storage(_)));
    }

    #[tokio::test]
    async fn deletes_a_client() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Mocks
        storage
            .expect_delete()
            .with(eq("fyde-tv"))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        DefaultClientsService::new(Arc::new(storage))
            .delete(DeleteClient {
                id: "fyde-tv".to_string(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deleting_an_unknown_client_fails_with_not_found() {
        // Init
        let mut storage = MockClientsStorage::new();

        // Mocks
        storage.expect_delete().times(1).return_once(|_| Ok(false));

        // Run
        let err = DefaultClientsService::new(Arc::new(storage))
            .delete(DeleteClient {
                id: "fyde-tv".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ClientsError::NotFound(_)));
    }

    #[tokio::test]
    async fn delete_rejects_a_malformed_id() {
        // No expectations: nothing must be deleted.
        let err = DefaultClientsService::new(Arc::new(MockClientsStorage::new()))
            .delete(DeleteClient {
                id: "Not An Id".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, ClientsError::InvalidInput(_)));
    }
}

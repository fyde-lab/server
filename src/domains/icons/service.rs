use std::sync::Arc;

use async_trait::async_trait;

use crate::tools::store::StoreClient;

use super::{FetchIcon, Icon, IconsError, IconsService, Result};

/// The default [`IconsService`] implementation, reading icons from the
/// injected [`StoreClient`].
pub struct DefaultIconsService {
    store: Arc<dyn StoreClient>,
}

impl DefaultIconsService {
    pub fn new(store: Arc<dyn StoreClient>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl IconsService for DefaultIconsService {
    async fn fetch(&self, input: FetchIcon) -> Result<Icon> {
        let FetchIcon { icon_id } = input;

        let content = self
            .store
            .fetch_icon(icon_id)
            .await?
            .ok_or(IconsError::NotFound)?;
        Ok(Icon {
            id: icon_id,
            content,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::store::{MockStoreClient, StoreError};
    use mockall::predicate::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn fetches_an_icon_from_the_store() {
        let icon_id = Uuid::now_v7();
        let mut store = MockStoreClient::new();
        store
            .expect_fetch_icon()
            .with(eq(icon_id))
            .times(1)
            .return_once(|_| Ok(Some(vec![1, 2, 3])));

        let icon = DefaultIconsService::new(Arc::new(store))
            .fetch(FetchIcon { icon_id })
            .await
            .unwrap();

        assert_eq!(
            icon,
            Icon {
                id: icon_id,
                content: vec![1, 2, 3],
            }
        );
    }

    #[tokio::test]
    async fn fetching_an_icon_the_store_doesnt_have_fails_with_not_found() {
        let mut store = MockStoreClient::new();
        store.expect_fetch_icon().return_once(|_| Ok(None));

        let err = DefaultIconsService::new(Arc::new(store))
            .fetch(FetchIcon {
                icon_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, IconsError::NotFound), "{err:?}");
    }

    #[tokio::test]
    async fn a_store_failure_is_a_storage_error() {
        let mut store = MockStoreClient::new();
        store
            .expect_fetch_icon()
            .return_once(|_| Err(StoreError("unreachable".to_string())));

        let err = DefaultIconsService::new(Arc::new(store))
            .fetch(FetchIcon {
                icon_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, IconsError::Storage(_)), "{err:?}");
    }
}

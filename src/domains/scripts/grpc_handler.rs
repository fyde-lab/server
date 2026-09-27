use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{NewScript, Script, ScriptsService};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("scripts.v1");
}

use proto::{
    CreateScriptRequest, CreateScriptResponse, DisableScriptRequest, DisableScriptResponse,
    EnableScriptRequest, EnableScriptResponse, FetchScriptRequest, FetchScriptResponse,
    ListUserScriptsRequest, ListUserScriptsResponse,
    scripts_service_server::{ScriptsService as ScriptsServiceTrait, ScriptsServiceServer},
};

/// Builds the gRPC server for the scripts API. `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `main.rs` — not here.
pub fn server(service: Arc<dyn ScriptsService>) -> ScriptsServiceServer<impl ScriptsServiceTrait> {
    ScriptsServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn ScriptsService>,
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|err| Status::invalid_argument(format!("invalid {field}: {err}")))
}

#[tonic::async_trait]
impl ScriptsServiceTrait for GrpcService {
    /// Creates a new script owned by the authenticated user, at version 1.
    async fn create_script(
        &self,
        request: Request<CreateScriptRequest>,
    ) -> Result<Response<CreateScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        let script = self
            .service
            .create(NewScript {
                user_id,
                name: request.name,
                is_public: request.is_public,
                icon: (!request.icon.is_empty()).then_some(request.icon),
                script: request.script,
            })
            .await
            .map_err(|err| {
                tracing::error!("failed to create script: {err}");
                Status::internal("failed to create script")
            })?;

        Ok(Response::new(CreateScriptResponse {
            script: Some(script.into()),
        }))
    }

    /// Fetches the script matching `id`. Fails with NOT_FOUND if it
    /// doesn't exist.
    async fn fetch_script(
        &self,
        request: Request<FetchScriptRequest>,
    ) -> Result<Response<FetchScriptResponse>, Status> {
        auth::session(&request)?;
        let id = parse_uuid("id", &request.into_inner().id)?;

        let script = self.service.fetch_by_id(id).await.map_err(|err| {
            tracing::error!("failed to fetch script {id}: {err}");
            Status::internal("failed to fetch script")
        })?;

        let script = script.ok_or_else(|| Status::not_found("script not found"))?;

        Ok(Response::new(FetchScriptResponse {
            script: Some(script.into()),
        }))
    }

    /// Enables `script_id` for the authenticated user. Enabling an
    /// already-enabled script is a no-op.
    async fn enable_script(
        &self,
        request: Request<EnableScriptRequest>,
    ) -> Result<Response<EnableScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        self.service
            .enable(user_id, script_id)
            .await
            .map_err(|err| {
                tracing::error!("failed to enable script {script_id} for user {user_id}: {err}");
                Status::internal("failed to enable script")
            })?;

        Ok(Response::new(EnableScriptResponse {}))
    }

    /// Disables `script_id` for the authenticated user. Disabling a
    /// script that isn't enabled is a no-op.
    async fn disable_script(
        &self,
        request: Request<DisableScriptRequest>,
    ) -> Result<Response<DisableScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        self.service
            .disable(user_id, script_id)
            .await
            .map_err(|err| {
                tracing::error!("failed to disable script {script_id} for user {user_id}: {err}");
                Status::internal("failed to disable script")
            })?;

        Ok(Response::new(DisableScriptResponse {}))
    }

    /// Lists the scripts currently enabled for the authenticated user.
    async fn list_user_scripts(
        &self,
        request: Request<ListUserScriptsRequest>,
    ) -> Result<Response<ListUserScriptsResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();

        let scripts = self.service.list_enabled(user_id).await.map_err(|err| {
            tracing::error!("failed to list enabled scripts for user {user_id}: {err}");
            Status::internal("failed to list scripts")
        })?;

        Ok(Response::new(ListUserScriptsResponse {
            scripts: scripts.into_iter().map(Into::into).collect(),
        }))
    }
}

impl From<Script> for proto::Script {
    fn from(script: Script) -> Self {
        let last_updated = script
            .last_updated()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        Self {
            id: script.id().to_string(),
            name: script.name().to_string(),
            is_public: script.is_public(),
            icon: script.icon().map(|icon| icon.to_vec()).unwrap_or_default(),
            version: script.version(),
            script: script.script().to_string(),
            last_updated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::scripts::{DefaultScriptsService, SqliteScriptsStorage};
    use crate::domains::sessions::FakeSession;
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn grpc_service() -> (GrpcService, sqlx::SqlitePool) {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();

        let storage = SqliteScriptsStorage::new(pool.clone(), Arc::new(DefaultUuidProvider));
        let service: Arc<dyn ScriptsService> = Arc::new(DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultClockProvider),
        ));

        (GrpcService { service }, pool)
    }

    async fn insert_user(pool: &sqlx::SqlitePool, id: Uuid) {
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(format!("user-{id}"))
        .bind(vec![1u8, 2, 3])
        .bind(1_700_000_000_i64)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn creates_a_script_for_the_authenticated_user() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: true,
            icon: vec![1, 2, 3],
            script: "echo hello".to_string(),
        });
        request.extensions_mut().insert(session.clone());

        let response = grpc.create_script(request).await.unwrap().into_inner();
        let script = response.script.unwrap();

        assert_eq!(script.name, "My Script");
        assert!(script.is_public);
        assert_eq!(script.icon, vec![1, 2, 3]);
        assert_eq!(script.version, 1);
        assert!(Uuid::parse_str(&script.id).is_ok());
    }

    #[tokio::test]
    async fn fetches_an_existing_script() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
        });
        create_request.extensions_mut().insert(session.clone());
        let created = grpc
            .create_script(create_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        let mut fetch_request = Request::new(FetchScriptRequest {
            id: created.id.clone(),
        });
        fetch_request.extensions_mut().insert(session);

        let fetched = grpc
            .fetch_script(fetch_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert_eq!(fetched, created);
    }

    #[tokio::test]
    async fn fetching_an_unknown_script_returns_not_found() {
        let (grpc, _pool) = grpc_service().await;
        let mut request = Request::new(FetchScriptRequest {
            id: Uuid::now_v7().to_string(),
        });
        request.extensions_mut().insert(FakeSession::new().build());

        let err = grpc.fetch_script(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn fetching_with_a_malformed_id_is_rejected() {
        let (grpc, _pool) = grpc_service().await;
        let mut request = Request::new(FetchScriptRequest {
            id: "not-a-uuid".to_string(),
        });
        request.extensions_mut().insert(FakeSession::new().build());

        let err = grpc.fetch_script(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn enables_and_disables_a_script_for_the_authenticated_user() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
        });
        create_request.extensions_mut().insert(session.clone());
        let script_id = grpc
            .create_script(create_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap()
            .id;

        let mut enable_request = Request::new(EnableScriptRequest {
            script_id: script_id.clone(),
        });
        enable_request.extensions_mut().insert(session.clone());
        grpc.enable_script(enable_request).await.unwrap();

        let mut disable_request = Request::new(DisableScriptRequest {
            script_id: script_id.clone(),
        });
        disable_request.extensions_mut().insert(session);
        grpc.disable_script(disable_request).await.unwrap();
    }

    #[tokio::test]
    async fn lists_the_scripts_enabled_for_the_authenticated_user() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
        });
        create_request.extensions_mut().insert(session.clone());
        let script_id = grpc
            .create_script(create_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap()
            .id;

        let mut enable_request = Request::new(EnableScriptRequest {
            script_id: script_id.clone(),
        });
        enable_request.extensions_mut().insert(session.clone());
        grpc.enable_script(enable_request).await.unwrap();

        let mut list_request = Request::new(ListUserScriptsRequest {});
        list_request.extensions_mut().insert(session);
        let listed = grpc
            .list_user_scripts(list_request)
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, script_id);
    }

    #[tokio::test]
    async fn listing_scripts_for_a_user_with_none_enabled_returns_empty() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut list_request = Request::new(ListUserScriptsRequest {});
        list_request.extensions_mut().insert(session);
        let listed = grpc
            .list_user_scripts(list_request)
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert!(listed.is_empty());
    }
}

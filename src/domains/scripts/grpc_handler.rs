use std::collections::BTreeMap;
use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{
    NewScript, Script, ScriptParameter, ScriptParameterType, ScriptSettings, ScriptsError,
    ScriptsService, UpdateScript,
};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("scripts.v1");
}

use proto::{
    CreateScriptRequest, CreateScriptResponse, DisableScriptRequest, DisableScriptResponse,
    EnableScriptRequest, EnableScriptResponse, FetchScriptRequest, FetchScriptResponse,
    ListPublicScriptsRequest, ListPublicScriptsResponse, ListUserScriptsRequest,
    ListUserScriptsResponse, UpdateScriptRequest, UpdateScriptResponse,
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

fn parse_parameter_type(value: i32) -> Result<ScriptParameterType, Status> {
    match proto::script_parameter::Type::try_from(value) {
        Ok(proto::script_parameter::Type::String) => Ok(ScriptParameterType::String),
        Ok(proto::script_parameter::Type::Number) => Ok(ScriptParameterType::Number),
        Ok(proto::script_parameter::Type::Boolean) => Ok(ScriptParameterType::Boolean),
        Ok(proto::script_parameter::Type::Unspecified) | Err(_) => {
            Err(Status::invalid_argument("invalid parameter type"))
        }
    }
}

fn parse_parameters(
    parameters: std::collections::HashMap<String, proto::ScriptParameter>,
) -> Result<BTreeMap<String, ScriptParameter>, Status> {
    parameters
        .into_iter()
        .map(|(key, value)| {
            Ok((
                key,
                ScriptParameter {
                    label: value.label,
                    placeholder: value.placeholder,
                    parameter_type: parse_parameter_type(value.r#type)?,
                    required: value.required,
                    secret: value.secret,
                },
            ))
        })
        .collect()
}

impl From<ScriptParameterType> for proto::script_parameter::Type {
    fn from(parameter_type: ScriptParameterType) -> Self {
        match parameter_type {
            ScriptParameterType::String => proto::script_parameter::Type::String,
            ScriptParameterType::Number => proto::script_parameter::Type::Number,
            ScriptParameterType::Boolean => proto::script_parameter::Type::Boolean,
        }
    }
}

impl From<ScriptParameter> for proto::ScriptParameter {
    fn from(parameter: ScriptParameter) -> Self {
        Self {
            label: parameter.label,
            placeholder: parameter.placeholder,
            r#type: proto::script_parameter::Type::from(parameter.parameter_type) as i32,
            required: parameter.required,
            secret: parameter.secret,
        }
    }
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
        let parameters = parse_parameters(request.parameters)?;

        let script = self
            .service
            .create(NewScript {
                user_id,
                name: request.name,
                description: request.description,
                short_description: request.short_description,
                is_public: request.is_public,
                icon: (!request.icon.is_empty()).then_some(request.icon),
                script: request.script,
                settings: ScriptSettings {
                    allowed_domains: request.allowed_domains,
                    parameters,
                },
                r#type: request.r#type,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::InvalidInput(message) => Status::invalid_argument(message),
                err => {
                    tracing::error!("failed to create script: {err}");
                    Status::internal("failed to create script")
                }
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

    /// Updates a script owned by the authenticated user, incrementing its
    /// version. Fails with NOT_FOUND if it doesn't exist, and
    /// PERMISSION_DENIED if the authenticated user isn't its owner.
    async fn update_script(
        &self,
        request: Request<UpdateScriptRequest>,
    ) -> Result<Response<UpdateScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();
        let id = parse_uuid("id", &request.id)?;
        let parameters = parse_parameters(request.parameters)?;

        let script = self
            .service
            .update(UpdateScript {
                id,
                user_id,
                name: request.name,
                description: request.description,
                short_description: request.short_description,
                is_public: request.is_public,
                icon: (!request.icon.is_empty()).then_some(request.icon),
                script: request.script,
                settings: ScriptSettings {
                    allowed_domains: request.allowed_domains,
                    parameters,
                },
                r#type: request.r#type,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::NotFound => Status::not_found("script not found"),
                ScriptsError::Forbidden => {
                    Status::permission_denied("user is not the owner of this script")
                }
                ScriptsError::InvalidInput(message) => Status::invalid_argument(message),
                ScriptsError::Storage(err) => {
                    tracing::error!("failed to update script {id}: {err}");
                    Status::internal("failed to update script")
                }
            })?;

        Ok(Response::new(UpdateScriptResponse {
            script: Some(script.into()),
        }))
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

    /// Lists every script marked public, regardless of who owns it or
    /// whether the authenticated user has it enabled.
    async fn list_public_scripts(
        &self,
        request: Request<ListPublicScriptsRequest>,
    ) -> Result<Response<ListPublicScriptsResponse>, Status> {
        auth::session(&request)?;

        let scripts = self.service.list_public().await.map_err(|err| {
            tracing::error!("failed to list public scripts: {err}");
            Status::internal("failed to list scripts")
        })?;

        Ok(Response::new(ListPublicScriptsResponse {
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
            description: script.description().to_string(),
            short_description: script.short_description().to_string(),
            allowed_domains: script.allowed_domains().to_vec(),
            r#type: script.r#type().to_string(),
            parameters: script
                .parameters()
                .iter()
                .map(|(key, parameter)| (key.clone(), parameter.clone().into()))
                .collect(),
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
            description: "Does something useful".to_string(),
            short_description: "Does something".to_string(),
            allowed_domains: vec!["example.com".to_string()],
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        request.extensions_mut().insert(session.clone());

        let response = grpc.create_script(request).await.unwrap().into_inner();
        let script = response.script.unwrap();

        assert_eq!(script.name, "My Script");
        assert!(script.is_public);
        assert_eq!(script.icon, vec![1, 2, 3]);
        assert_eq!(script.version, 1);
        assert!(Uuid::parse_str(&script.id).is_ok());
        assert_eq!(script.description, "Does something useful");
        assert_eq!(script.short_description, "Does something");
        assert_eq!(script.allowed_domains, vec!["example.com".to_string()]);
    }

    #[tokio::test]
    async fn creates_a_script_with_parameters() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::from([(
                "password".to_string(),
                proto::ScriptParameter {
                    label: "Mot de passe".to_string(),
                    placeholder: "••••••••".to_string(),
                    r#type: proto::script_parameter::Type::String as i32,
                    required: true,
                    secret: true,
                },
            )]),
        });
        request.extensions_mut().insert(session.clone());

        let response = grpc.create_script(request).await.unwrap().into_inner();
        let script = response.script.unwrap();

        assert_eq!(script.parameters.len(), 1);
        let parameter = &script.parameters["password"];
        assert_eq!(parameter.label, "Mot de passe");
        assert_eq!(parameter.placeholder, "••••••••");
        assert_eq!(
            parameter.r#type,
            proto::script_parameter::Type::String as i32
        );
        assert!(parameter.required);
        assert!(parameter.secret);
    }

    #[tokio::test]
    async fn creating_a_script_with_an_invalid_parameter_type_is_rejected() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::from([(
                "password".to_string(),
                proto::ScriptParameter {
                    label: "Mot de passe".to_string(),
                    placeholder: "••••••••".to_string(),
                    r#type: proto::script_parameter::Type::Unspecified as i32,
                    required: true,
                    secret: true,
                },
            )]),
        });
        request.extensions_mut().insert(session);

        let err = grpc.create_script(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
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
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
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
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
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
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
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
    async fn lists_only_the_public_scripts() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut public_request = Request::new(CreateScriptRequest {
            name: "Public Script".to_string(),
            is_public: true,
            icon: vec![],
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        public_request.extensions_mut().insert(session.clone());
        let public_script = grpc
            .create_script(public_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        let mut private_request = Request::new(CreateScriptRequest {
            name: "Private Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        private_request.extensions_mut().insert(session.clone());
        grpc.create_script(private_request).await.unwrap();

        let mut list_request = Request::new(ListPublicScriptsRequest {});
        list_request.extensions_mut().insert(session);
        let listed = grpc
            .list_public_scripts(list_request)
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, public_script.id);
    }

    #[tokio::test]
    async fn listing_public_scripts_with_none_returns_empty() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut list_request = Request::new(ListPublicScriptsRequest {});
        list_request.extensions_mut().insert(session);
        let listed = grpc
            .list_public_scripts(list_request)
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn updates_a_script_and_increments_its_version() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        create_request.extensions_mut().insert(session.clone());
        let created = grpc
            .create_script(create_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        let mut update_request = Request::new(UpdateScriptRequest {
            id: created.id.clone(),
            name: "New Name".to_string(),
            is_public: true,
            icon: vec![9, 9, 9],
            script: "echo updated".to_string(),
            description: "New description".to_string(),
            short_description: "New short description".to_string(),
            allowed_domains: vec!["updated.example.com".to_string()],
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        update_request.extensions_mut().insert(session);

        let updated = grpc
            .update_script(update_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert_eq!(updated.id, created.id);
        assert_eq!(updated.name, "New Name");
        assert!(updated.is_public);
        assert_eq!(updated.icon, vec![9, 9, 9]);
        assert_eq!(updated.script, "echo updated");
        assert_eq!(updated.description, "New description");
        assert_eq!(updated.short_description, "New short description");
        assert_eq!(
            updated.allowed_domains,
            vec!["updated.example.com".to_string()]
        );
        assert_eq!(updated.version, 2);
    }

    #[tokio::test]
    async fn updating_an_unknown_script_returns_not_found() {
        let (grpc, _pool) = grpc_service().await;
        let mut request = Request::new(UpdateScriptRequest {
            id: Uuid::now_v7().to_string(),
            name: "New Name".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo updated".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        request.extensions_mut().insert(FakeSession::new().build());

        let err = grpc.update_script(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn updating_a_script_owned_by_another_user_is_forbidden() {
        let (grpc, pool) = grpc_service().await;
        let owner = FakeSession::new().build();
        let other_user = FakeSession::new().build();
        insert_user(&pool, owner.user_id()).await;
        insert_user(&pool, other_user.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        create_request.extensions_mut().insert(owner);
        let created = grpc
            .create_script(create_request)
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        let mut update_request = Request::new(UpdateScriptRequest {
            id: created.id.clone(),
            name: "New Name".to_string(),
            is_public: false,
            icon: vec![],
            script: "echo updated".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: std::collections::HashMap::new(),
        });
        update_request.extensions_mut().insert(other_user);

        let err = grpc.update_script(update_request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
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

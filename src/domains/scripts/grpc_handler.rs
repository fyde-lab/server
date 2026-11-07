use std::collections::HashMap;
use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::models::{ScriptParameter, ScriptParameterType};
use super::{
    ListPublicScripts, ListUserScripts, NewScript, Script, ScriptMetadata, ScriptSettings,
    ScriptsError, ScriptsService, UpdateScript,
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
/// transport server in `lib.rs` — not here.
pub fn server(service: Arc<dyn ScriptsService>) -> ScriptsServiceServer<impl ScriptsServiceTrait> {
    ScriptsServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn ScriptsService>,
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
        let icon_id = parse_optional_uuid("icon_id", &request.icon_id)?;

        let script = self
            .service
            .create(NewScript {
                user_id,
                name: request.name,
                description: request.description,
                short_description: request.short_description,
                is_public: request.is_public,
                icon_id,
                script: request.script,
                settings: ScriptSettings {
                    parameters: parameters_into_domain(request.parameters),
                    allowed_domains: request.allowed_domains,
                },
                r#type: request.r#type,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::InvalidInput(message) => Status::invalid_argument(message),
                ScriptsError::PublishForbidden => {
                    Status::permission_denied("only an admin may publish a script")
                }
                err => {
                    tracing::error!(error = %err, "failed to create script");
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
            tracing::error!(error = %err, script_id = %id, "failed to fetch script");
            Status::internal("failed to fetch script")
        })?;

        let script = script.ok_or_else(|| Status::not_found("script not found"))?;

        Ok(Response::new(FetchScriptResponse {
            script: Some(script.into()),
        }))
    }

    /// Enables `script_id` for the authenticated user. Enabling an
    /// already-enabled script is a no-op. Fails with RESOURCE_EXHAUSTED if
    /// the user's account already has as many scripts enabled as its plan
    /// allows.
    async fn enable_script(
        &self,
        request: Request<EnableScriptRequest>,
    ) -> Result<Response<EnableScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        self.service
            .enable(user_id, script_id)
            .await
            .map_err(|err| match err {
                ScriptsError::QuotaExceeded(message) => Status::resource_exhausted(message),
                err => {
                    tracing::error!(
                        error = %err,
                        %script_id,
                        %user_id,
                        "failed to enable script"
                    );
                    Status::internal("failed to enable script")
                }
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
                tracing::error!(error = %err, %script_id, %user_id, "failed to disable script");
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
        let icon_id = parse_optional_uuid("icon_id", &request.icon_id)?;

        let script = self
            .service
            .update(UpdateScript {
                id,
                user_id,
                name: request.name,
                description: request.description,
                short_description: request.short_description,
                is_public: request.is_public,
                icon_id,
                script: request.script,
                settings: ScriptSettings {
                    parameters: parameters_into_domain(request.parameters),
                    allowed_domains: request.allowed_domains,
                },
                r#type: request.r#type,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::NotFound => Status::not_found("script not found"),
                ScriptsError::Forbidden => {
                    Status::permission_denied("user is not the owner of this script")
                }
                ScriptsError::PublishForbidden => {
                    Status::permission_denied("only an admin may publish a script")
                }
                ScriptsError::InvalidInput(message) => Status::invalid_argument(message),
                err @ (ScriptsError::Storage(_) | ScriptsError::QuotaExceeded(_)) => {
                    tracing::error!(error = %err, script_id = %id, "failed to update script");
                    Status::internal("failed to update script")
                }
            })?;

        Ok(Response::new(UpdateScriptResponse {
            script: Some(script.into()),
        }))
    }

    /// Lists the metadata of the scripts currently enabled for the
    /// authenticated user, a page at a time.
    async fn list_user_scripts(
        &self,
        request: Request<ListUserScriptsRequest>,
    ) -> Result<Response<ListUserScriptsResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        let page = self
            .service
            .list_enabled(ListUserScripts {
                user_id,
                page_size: request.page_size,
                page_token: request.page_token,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::InvalidInput(message) => Status::invalid_argument(message),
                err => {
                    tracing::error!(error = %err, %user_id, "failed to list enabled scripts");
                    Status::internal("failed to list scripts")
                }
            })?;

        Ok(Response::new(ListUserScriptsResponse {
            scripts: page.scripts.into_iter().map(Into::into).collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        }))
    }

    /// Lists the metadata of every script marked public, regardless of who
    /// owns it or whether the authenticated user has it enabled, a page at
    /// a time.
    async fn list_public_scripts(
        &self,
        request: Request<ListPublicScriptsRequest>,
    ) -> Result<Response<ListPublicScriptsResponse>, Status> {
        auth::session(&request)?;
        let request = request.into_inner();

        let page = self
            .service
            .list_public(ListPublicScripts {
                page_size: request.page_size,
                page_token: request.page_token,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::InvalidInput(message) => Status::invalid_argument(message),
                err => {
                    tracing::error!(error = %err, "failed to list public scripts");
                    Status::internal("failed to list scripts")
                }
            })?;

        Ok(Response::new(ListPublicScriptsResponse {
            scripts: page.scripts.into_iter().map(Into::into).collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        }))
    }
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|err| Status::invalid_argument(format!("invalid {field}: {err}")))
}

/// Like [`parse_uuid`], but an empty `value` (an unset optional field)
/// reads as `None`.
fn parse_optional_uuid(field: &str, value: &str) -> Result<Option<Uuid>, Status> {
    if value.is_empty() {
        return Ok(None);
    }

    parse_uuid(field, value).map(Some)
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
            version: script.version(),
            script: script.script().to_string(),
            last_updated,
            description: script.description().to_string(),
            short_description: script.short_description().to_string(),
            allowed_domains: script.allowed_domains().to_vec(),
            r#type: script.r#type().to_string(),
            parameters: parameters_into_proto(script.parameters()),
            icon_id: script
                .icon_id()
                .map(|icon_id| icon_id.to_string())
                .unwrap_or_default(),
        }
    }
}

impl From<ScriptMetadata> for proto::ScriptMetadata {
    fn from(metadata: ScriptMetadata) -> Self {
        let last_updated = metadata
            .last_updated()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        Self {
            id: metadata.id().to_string(),
            name: metadata.name().to_string(),
            is_public: metadata.is_public(),
            version: metadata.version(),
            last_updated,
            description: metadata.description().to_string(),
            short_description: metadata.short_description().to_string(),
            allowed_domains: metadata.allowed_domains().to_vec(),
            r#type: metadata.r#type().to_string(),
            parameters: parameters_into_proto(metadata.parameters()),
            icon_id: metadata
                .icon_id()
                .map(|icon_id| icon_id.to_string())
                .unwrap_or_default(),
        }
    }
}

/// Converts a request's proto parameters into the domain's. An unspecified
/// (or unknown) type reads as a string, the most permissive form control,
/// rather than failing the whole request.
fn parameters_into_domain(
    parameters: HashMap<String, proto::ScriptParameter>,
) -> HashMap<String, ScriptParameter> {
    parameters
        .into_iter()
        .map(|(key, parameter)| {
            let parameter_type = match proto::script_parameter::Type::try_from(parameter.r#type) {
                Ok(proto::script_parameter::Type::Number) => ScriptParameterType::Number,
                Ok(proto::script_parameter::Type::Boolean) => ScriptParameterType::Boolean,
                _ => ScriptParameterType::String,
            };
            (
                key,
                ScriptParameter {
                    label: parameter.label,
                    placeholder: parameter.placeholder,
                    parameter_type,
                    required: parameter.required,
                    secret: parameter.secret,
                },
            )
        })
        .collect()
}

fn parameters_into_proto(
    parameters: &HashMap<String, ScriptParameter>,
) -> HashMap<String, proto::ScriptParameter> {
    parameters
        .iter()
        .map(|(key, parameter)| {
            let r#type = match parameter.parameter_type {
                ScriptParameterType::String => proto::script_parameter::Type::String,
                ScriptParameterType::Number => proto::script_parameter::Type::Number,
                ScriptParameterType::Boolean => proto::script_parameter::Type::Boolean,
            };
            (
                key.clone(),
                proto::ScriptParameter {
                    label: parameter.label.clone(),
                    placeholder: parameter.placeholder.clone(),
                    r#type: r#type as i32,
                    required: parameter.required,
                    secret: parameter.secret,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::{DefaultAccountsService, PostgresAccountsStorage};
    use crate::domains::icons::{DefaultIconsService, PostgresIconsStorage};
    use crate::domains::plans::{DefaultPlansService, PostgresPlansStorage};
    use crate::domains::scripts::{DefaultScriptsService, PostgresScriptsStorage};
    use crate::domains::sessions::{FakeSession, Session};
    use crate::domains::users::{FakeUser, MockUsersService, Role};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::postgres::TestDatabase;
    use crate::tools::transactor::{PostgresTransactor, Transactor};
    use crate::tools::uuid::DefaultUuidProvider;

    /// A service whose every user is an admin, so the tests publishing
    /// scripts may — see [`grpc_service_as`].
    async fn grpc_service() -> (GrpcService, TestDatabase) {
        grpc_service_as(Role::Admin).await
    }

    /// A service resolving every user to one with `role`.
    async fn grpc_service_as(role: Role) -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let transactor: Arc<dyn Transactor> = Arc::new(PostgresTransactor::new(pool.clone()));

        // Real accounts and plans, so quotas come from the seeded plans. A
        // mocked `UsersService` stands in for the real one (which would
        // drag in OPAQUE setup), resolving every user to the fixture
        // account `insert_user` gives it, sharing its id.
        let mut users = MockUsersService::new();
        users.expect_fetch_by_id().returning(move |input| {
            Ok(Some(
                FakeUser::new()
                    .with_id(input.user_id)
                    .with_account_id(input.user_id)
                    .with_role(role)
                    .build(),
            ))
        });
        let accounts = DefaultAccountsService::new(
            Arc::new(PostgresAccountsStorage::new(pool.clone())),
            Arc::new(DefaultPlansService::new(Arc::new(
                PostgresPlansStorage::new(pool.clone()),
            ))),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultClockProvider),
            transactor.clone(),
        );

        let icons = DefaultIconsService::new(
            Arc::new(PostgresIconsStorage::new(pool.clone())),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultClockProvider),
            transactor.clone(),
        );

        let storage = PostgresScriptsStorage::new(pool.clone());
        let service: Arc<dyn ScriptsService> = Arc::new(DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(users),
            Arc::new(accounts),
            Arc::new(icons),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultClockProvider),
            transactor,
        ));

        (GrpcService { service }, pool)
    }

    async fn insert_user(pool: &sqlx::PgPool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    /// Inserts a fixture icon, returning its id as a request carries it.
    async fn insert_icon(pool: &sqlx::PgPool) -> String {
        let id = Uuid::now_v7();
        let created_by = Uuid::now_v7();
        crate::testing::insert_fixture_user(pool, created_by).await;
        sqlx::query(
            "INSERT INTO icons (id, content, checksum, created_at, created_by) VALUES ($1, $2, $3, 1700000000, $4)",
        )
        .bind(id)
        .bind(vec![1u8, 2, 3])
        .bind(id.to_string())
        .bind(created_by)
        .execute(pool)
        .await
        .unwrap();
        id.to_string()
    }

    #[tokio::test]
    async fn creates_a_script_for_the_authenticated_user() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let icon_id = insert_icon(&pool).await;

        let mut request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: true,
            icon_id: icon_id.clone(),
            script: "echo hello".to_string(),
            description: "Does something useful".to_string(),
            short_description: "Does something".to_string(),
            allowed_domains: vec!["example.com".to_string()],
            r#type: "parser".to_string(),
            parameters: Default::default(),
        });
        request.extensions_mut().insert(session.clone());

        let response = grpc.create_script(request).await.unwrap().into_inner();
        let script = response.script.unwrap();

        assert_eq!(script.name, "My Script");
        assert!(script.is_public);
        assert_eq!(script.icon_id, icon_id);
        assert_eq!(script.version, 1);
        assert!(Uuid::parse_str(&script.id).is_ok());
        assert_eq!(script.description, "Does something useful");
        assert_eq!(script.short_description, "Does something");
        assert_eq!(script.allowed_domains, vec!["example.com".to_string()]);
    }

    #[tokio::test]
    async fn keeps_a_scripts_parameters_through_create_and_fetch() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let parameters = HashMap::from([
            (
                "username".to_string(),
                proto::ScriptParameter {
                    label: "Identifiant".to_string(),
                    placeholder: "email@example.com".to_string(),
                    r#type: proto::script_parameter::Type::String as i32,
                    required: true,
                    secret: false,
                },
            ),
            (
                "password".to_string(),
                proto::ScriptParameter {
                    label: "Mot de passe".to_string(),
                    placeholder: String::new(),
                    r#type: proto::script_parameter::Type::String as i32,
                    required: true,
                    secret: true,
                },
            ),
            (
                "retries".to_string(),
                proto::ScriptParameter {
                    label: "Retries".to_string(),
                    placeholder: String::new(),
                    r#type: proto::script_parameter::Type::Number as i32,
                    required: false,
                    secret: false,
                },
            ),
        ]);

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Scraper".to_string(),
            is_public: true,
            icon_id: String::new(),
            script: "return { run = function(parameters) end }".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: vec!["example.com".to_string()],
            r#type: "scraper".to_string(),
            parameters: parameters.clone(),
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

        assert_eq!(created.parameters, parameters);
        assert_eq!(fetched.parameters, parameters);
    }

    #[tokio::test]
    async fn fetches_an_existing_script() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
    async fn lists_scripts_with_their_icon_id() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let icon_id = insert_icon(&pool).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: true,
            icon_id: icon_id.clone(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
        });
        create_request.extensions_mut().insert(session.clone());
        grpc.create_script(create_request).await.unwrap();

        let mut list_request = Request::new(ListPublicScriptsRequest::default());
        list_request.extensions_mut().insert(session);
        let scripts = grpc
            .list_public_scripts(list_request)
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].icon_id, icon_id);
    }

    #[tokio::test]
    async fn creating_a_script_with_an_unknown_or_malformed_icon_id_is_rejected() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        for icon_id in [Uuid::now_v7().to_string(), "not-a-uuid".to_string()] {
            let mut request = Request::new(CreateScriptRequest {
                name: "My Script".to_string(),
                is_public: true,
                icon_id,
                script: "echo hello".to_string(),
                description: String::new(),
                short_description: String::new(),
                allowed_domains: Vec::new(),
                r#type: "parser".to_string(),
                parameters: Default::default(),
            });
            request.extensions_mut().insert(session.clone());

            let err = grpc.create_script(request).await.unwrap_err();

            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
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
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
    async fn enabling_more_scripts_than_the_free_plan_allows_is_resource_exhausted() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut script_ids = Vec::new();
        for _ in 0..6 {
            let mut create_request = Request::new(CreateScriptRequest {
                name: "My Script".to_string(),
                is_public: false,
                icon_id: String::new(),
                script: "echo hello".to_string(),
                description: String::new(),
                short_description: String::new(),
                allowed_domains: Vec::new(),
                r#type: "parser".to_string(),
                parameters: Default::default(),
            });
            create_request.extensions_mut().insert(session.clone());
            script_ids.push(
                grpc.create_script(create_request)
                    .await
                    .unwrap()
                    .into_inner()
                    .script
                    .unwrap()
                    .id,
            );
        }

        let enable = |script_id: String| {
            let mut request = Request::new(EnableScriptRequest { script_id });
            request.extensions_mut().insert(session.clone());
            request
        };

        // The free plan allows 5 enabled scripts.
        for script_id in &script_ids[..5] {
            grpc.enable_script(enable(script_id.clone())).await.unwrap();
        }
        let status = grpc
            .enable_script(enable(script_ids[5].clone()))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);

        // Re-enabling one already enabled is still a no-op, not refused.
        grpc.enable_script(enable(script_ids[0].clone()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn lists_the_scripts_enabled_for_the_authenticated_user() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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

        let mut list_request = Request::new(ListUserScriptsRequest::default());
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
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
        });
        private_request.extensions_mut().insert(session.clone());
        grpc.create_script(private_request).await.unwrap();

        let mut list_request = Request::new(ListPublicScriptsRequest::default());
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
    async fn pages_through_the_public_scripts() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        for name in ["First", "Second", "Third"] {
            let mut create_request = Request::new(CreateScriptRequest {
                name: name.to_string(),
                is_public: true,
                icon_id: String::new(),
                script: "echo hello".to_string(),
                description: String::new(),
                short_description: String::new(),
                allowed_domains: Vec::new(),
                r#type: "parser".to_string(),
                parameters: Default::default(),
            });
            create_request.extensions_mut().insert(session.clone());
            grpc.create_script(create_request).await.unwrap();
        }

        let mut listed = Vec::new();
        let mut page_token = String::new();
        let mut pages = 0;
        loop {
            let mut list_request = Request::new(ListPublicScriptsRequest {
                page_size: 2,
                page_token,
            });
            list_request.extensions_mut().insert(session.clone());
            let page = grpc
                .list_public_scripts(list_request)
                .await
                .unwrap()
                .into_inner();
            pages += 1;
            listed.extend(page.scripts.into_iter().map(|script| script.name));
            if page.next_page_token.is_empty() {
                break;
            }
            page_token = page.next_page_token;
        }

        listed.sort();
        assert_eq!(listed, vec!["First", "Second", "Third"]);
        assert_eq!(pages, 2);
    }

    #[tokio::test]
    async fn listing_public_scripts_with_a_malformed_page_token_is_rejected() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut list_request = Request::new(ListPublicScriptsRequest {
            page_size: 0,
            page_token: "not-a-token".to_string(),
        });
        list_request.extensions_mut().insert(session);
        let err = grpc.list_public_scripts(list_request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn listing_public_scripts_with_none_returns_empty() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut list_request = Request::new(ListPublicScriptsRequest::default());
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
        let icon_id = insert_icon(&pool).await;

        let mut create_request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public: false,
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
            icon_id: icon_id.clone(),
            script: "echo updated".to_string(),
            description: "New description".to_string(),
            short_description: "New short description".to_string(),
            allowed_domains: vec!["updated.example.com".to_string()],
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
        assert_eq!(updated.icon_id, icon_id);
        assert_eq!(updated.script, "echo updated");
        assert_eq!(updated.description, "New description");
        assert_eq!(updated.short_description, "New short description");
        assert_eq!(
            updated.allowed_domains,
            vec!["updated.example.com".to_string()]
        );
        assert_eq!(updated.version, 2);
    }

    fn create_request(session: &Session, is_public: bool) -> Request<CreateScriptRequest> {
        let mut request = Request::new(CreateScriptRequest {
            name: "My Script".to_string(),
            is_public,
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "scraper".to_string(),
            parameters: Default::default(),
        });
        request.extensions_mut().insert(session.clone());
        request
    }

    fn update_request(
        session: &Session,
        id: &str,
        is_public: bool,
        script: &str,
    ) -> Request<UpdateScriptRequest> {
        let mut request = Request::new(UpdateScriptRequest {
            id: id.to_string(),
            name: "My Script".to_string(),
            is_public,
            icon_id: String::new(),
            script: script.to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "scraper".to_string(),
            parameters: Default::default(),
        });
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn a_regular_user_cant_create_a_public_script() {
        let (grpc, pool) = grpc_service_as(Role::User).await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let err = grpc
            .create_script(create_request(&session, true))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scripts")
            .fetch_one(&*pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn a_regular_user_still_creates_and_updates_private_scripts() {
        let (grpc, pool) = grpc_service_as(Role::User).await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let created = grpc
            .create_script(create_request(&session, false))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();
        let updated = grpc
            .update_script(update_request(&session, &created.id, false, "echo v2"))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert!(!created.is_public);
        assert!(!updated.is_public);
        assert_eq!(updated.version, 2);
    }

    #[tokio::test]
    async fn a_regular_user_cant_publish_its_script_through_an_update() {
        let (grpc, pool) = grpc_service_as(Role::User).await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let created = grpc
            .create_script(create_request(&session, false))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        let err = grpc
            .update_script(update_request(&session, &created.id, true, "echo v2"))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        let (is_public, version): (bool, i64) =
            sqlx::query_as("SELECT is_public, version FROM scripts WHERE id = $1")
                .bind(Uuid::parse_str(&created.id).unwrap())
                .fetch_one(&*pool)
                .await
                .unwrap();
        assert_eq!((is_public, version), (false, 1));
    }

    /// An owner who isn't an admin can still edit a script an admin
    /// published for it, but only by taking it out of the public listing:
    /// its new code isn't offered to anyone until an admin publishes it
    /// again.
    #[tokio::test]
    async fn a_regular_users_update_of_a_published_script_leaves_it_private() {
        let (grpc, pool) = grpc_service_as(Role::User).await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let created = grpc
            .create_script(create_request(&session, false))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();
        // Published by an admin, through `admin::AdminService`.
        sqlx::query("UPDATE scripts SET is_public = TRUE WHERE id = $1")
            .bind(Uuid::parse_str(&created.id).unwrap())
            .execute(&*pool)
            .await
            .unwrap();

        let updated = grpc
            .update_script(update_request(&session, &created.id, false, "echo v2"))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert!(!updated.is_public);
        let mut list = Request::new(ListPublicScriptsRequest::default());
        list.extensions_mut().insert(session);
        let public = grpc
            .list_public_scripts(list)
            .await
            .unwrap()
            .into_inner()
            .scripts;
        assert!(public.is_empty());
    }

    #[tokio::test]
    async fn updating_an_unknown_script_returns_not_found() {
        let (grpc, _pool) = grpc_service().await;
        let mut request = Request::new(UpdateScriptRequest {
            id: Uuid::now_v7().to_string(),
            name: "New Name".to_string(),
            is_public: false,
            icon_id: String::new(),
            script: "echo updated".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
            icon_id: String::new(),
            script: "echo hello".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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
            icon_id: String::new(),
            script: "echo updated".to_string(),
            description: String::new(),
            short_description: String::new(),
            allowed_domains: Vec::new(),
            r#type: "parser".to_string(),
            parameters: Default::default(),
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

        let mut list_request = Request::new(ListUserScriptsRequest::default());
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

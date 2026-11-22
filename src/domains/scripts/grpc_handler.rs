use std::collections::HashMap;
use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::models::{ScriptParameter, ScriptParameterType};
use super::{
    EnableScript, FetchScript, ListPublicScripts, ListUserScripts, Script, ScriptMetadata,
    ScriptsError, ScriptsService,
};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("scripts.v1");
}

use proto::{
    DisableScriptRequest, DisableScriptResponse, EnableScriptRequest, EnableScriptResponse,
    FetchScriptRequest, FetchScriptResponse, ListPublicScriptsRequest, ListPublicScriptsResponse,
    ListUserScriptsRequest, ListUserScriptsResponse,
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
    /// Fetches the script matching `id`. Fails with NOT_FOUND if it
    /// doesn't exist or isn't visible to the authenticated user (see
    /// [`ScriptsService::fetch_for_user`]).
    async fn fetch_script(
        &self,
        request: Request<FetchScriptRequest>,
    ) -> Result<Response<FetchScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let id = parse_uuid("id", &request.into_inner().id)?;

        let script = self
            .service
            .fetch_for_user(FetchScript {
                user_id,
                script_id: id,
            })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, script_id = %id, %user_id, "failed to fetch script");
                Status::internal("failed to fetch script")
            })?;

        let script = script.ok_or_else(|| Status::not_found("script not found"))?;

        Ok(Response::new(FetchScriptResponse {
            script: Some(script.into()),
        }))
    }

    /// Enables `script_id` for the authenticated user. Enabling an
    /// already-enabled script is a no-op. Fails with NOT_FOUND if the
    /// script doesn't exist or is neither public nor the user's own, and
    /// with RESOURCE_EXHAUSTED if
    /// the user's account already has as many scripts enabled as its plan
    /// allows.
    async fn enable_script(
        &self,
        request: Request<EnableScriptRequest>,
    ) -> Result<Response<EnableScriptResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        self.service
            .enable(EnableScript { user_id, script_id })
            .await
            .map_err(|err| match err {
                ScriptsError::NotFound => Status::not_found("script not found"),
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
            uses_browser: script.uses_browser(),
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
            uses_browser: metadata.uses_browser(),
        }
    }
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
                    choices: parameter
                        .choices
                        .iter()
                        .map(|choice| proto::script_parameter::Choice {
                            value: choice.value.clone(),
                            label: choice.label.clone(),
                        })
                        .collect(),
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
    use crate::domains::scripts::ScriptParameterChoice;
    use crate::domains::scripts::{
        DefaultScriptsService, NewScript, PostgresScriptsStorage, ScriptSettings,
        SetScriptVisibility,
    };
    use crate::domains::sessions::FakeSession;
    use crate::domains::users::{FakeUser, MockUsersService};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::postgres::TestDatabase;
    use crate::tools::transactor::{PostgresTransactor, Transactor};
    use crate::tools::uuid::DefaultUuidProvider;

    async fn grpc_service() -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let transactor: Arc<dyn Transactor> = Arc::new(PostgresTransactor::new(pool.clone()));

        // Real accounts and plans, so quotas come from the seeded plans. A
        // mocked `UsersService` stands in for the real one (which would
        // drag in OPAQUE setup), resolving every user to the fixture
        // account `insert_user` gives it, sharing its id.
        let mut users = MockUsersService::new();
        users.expect_fetch_by_id().returning(|input| {
            Ok(Some(
                FakeUser::new()
                    .with_id(input.user_id)
                    .with_account_id(input.user_id)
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

    /// Inserts a fixture icon, returning its id.
    async fn insert_icon(pool: &sqlx::PgPool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO icons (id, content, checksum, created_at) VALUES ($1, $2, $3, 1700000000)",
        )
        .bind(id)
        .bind(vec![1u8, 2, 3])
        .bind(id.to_string())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    /// Creates a script owned by `owner` straight through the domain
    /// service — this API has no RPC writing scripts (admins write them,
    /// through `admin.v1.AdminService`) — returning it as `FetchScript`
    /// would.
    async fn create_script(
        grpc: &GrpcService,
        owner: Uuid,
        name: &str,
        is_public: bool,
        icon_id: Option<Uuid>,
        parameters: HashMap<String, ScriptParameter>,
    ) -> proto::Script {
        grpc.service
            .create(NewScript {
                user_id: owner,
                name: name.to_string(),
                description: String::new(),
                short_description: String::new(),
                is_public,
                icon_id,
                script: "echo hello".to_string(),
                settings: ScriptSettings {
                    parameters,
                    allowed_domains: vec!["example.com".to_string()],
                },
                r#type: "parser".to_string(),
                uses_browser: false,
            })
            .await
            .unwrap()
            .into()
    }

    fn authorized<T>(message: T, session: &crate::domains::sessions::Session) -> Request<T> {
        let mut request = Request::new(message);
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn fetches_a_script_with_its_parameters() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let parameters = HashMap::from([
            (
                "username".to_string(),
                ScriptParameter {
                    label: "Identifiant".to_string(),
                    placeholder: "email@example.com".to_string(),
                    parameter_type: ScriptParameterType::String,
                    required: true,
                    secret: false,
                    choices: vec![
                        ScriptParameterChoice {
                            value: "email".to_string(),
                            label: "E-mail".to_string(),
                        },
                        ScriptParameterChoice {
                            value: "sms".to_string(),
                            label: "SMS".to_string(),
                        },
                    ],
                },
            ),
            (
                "retries".to_string(),
                ScriptParameter {
                    label: "Retries".to_string(),
                    placeholder: String::new(),
                    parameter_type: ScriptParameterType::Number,
                    required: false,
                    secret: true,
                    choices: Vec::new(),
                },
            ),
        ]);
        let created = create_script(
            &grpc,
            session.user_id(),
            "My Script",
            false,
            None,
            parameters,
        )
        .await;

        let fetched = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: created.id.clone(),
                },
                &session,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert_eq!(fetched, created);
        assert_eq!(
            fetched.parameters["retries"],
            proto::ScriptParameter {
                label: "Retries".to_string(),
                placeholder: String::new(),
                r#type: proto::script_parameter::Type::Number as i32,
                required: false,
                secret: true,
                choices: Vec::new(),
            }
        );
        assert_eq!(
            fetched.parameters["username"].choices,
            vec![
                proto::script_parameter::Choice {
                    value: "email".to_string(),
                    label: "E-mail".to_string(),
                },
                proto::script_parameter::Choice {
                    value: "sms".to_string(),
                    label: "SMS".to_string(),
                },
            ]
        );
        assert_eq!(fetched.allowed_domains, vec!["example.com".to_string()]);
    }

    #[tokio::test]
    async fn fetching_an_unknown_script_returns_not_found() {
        let (grpc, _pool) = grpc_service().await;
        let request = authorized(
            FetchScriptRequest {
                id: Uuid::now_v7().to_string(),
            },
            &FakeSession::new().build(),
        );

        let err = grpc.fetch_script(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn another_users_private_script_can_be_neither_fetched_nor_enabled() {
        let (grpc, pool) = grpc_service().await;
        let owner = FakeSession::new().build();
        let other = FakeSession::new().build();
        insert_user(&pool, owner.user_id()).await;
        insert_user(&pool, other.user_id()).await;
        let script_id = create_script(
            &grpc,
            owner.user_id(),
            "Private Script",
            false,
            None,
            HashMap::new(),
        )
        .await
        .id;

        let fetched = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: script_id.clone(),
                },
                &other,
            ))
            .await
            .unwrap_err();
        let enabled = grpc
            .enable_script(authorized(EnableScriptRequest { script_id }, &other))
            .await
            .unwrap_err();

        assert_eq!(fetched.code(), tonic::Code::NotFound);
        assert_eq!(enabled.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn a_script_unpublished_after_being_enabled_can_still_be_fetched() {
        let (grpc, pool) = grpc_service().await;
        let owner = FakeSession::new().build();
        let user = FakeSession::new().build();
        insert_user(&pool, owner.user_id()).await;
        insert_user(&pool, user.user_id()).await;
        let script_id = create_script(
            &grpc,
            owner.user_id(),
            "My Script",
            true,
            None,
            HashMap::new(),
        )
        .await
        .id;
        grpc.enable_script(authorized(
            EnableScriptRequest {
                script_id: script_id.clone(),
            },
            &user,
        ))
        .await
        .unwrap();
        grpc.service
            .set_public(SetScriptVisibility {
                script_id: Uuid::parse_str(&script_id).unwrap(),
                is_public: false,
            })
            .await
            .unwrap();

        let fetched = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: script_id.clone(),
                },
                &user,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert_eq!(fetched.id, script_id);
    }

    #[tokio::test]
    async fn enabling_an_unknown_script_returns_not_found() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let err = grpc
            .enable_script(authorized(
                EnableScriptRequest {
                    script_id: Uuid::now_v7().to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn fetching_with_a_malformed_id_is_rejected() {
        let (grpc, _pool) = grpc_service().await;
        let request = authorized(
            FetchScriptRequest {
                id: "not-a-uuid".to_string(),
            },
            &FakeSession::new().build(),
        );

        let err = grpc.fetch_script(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn lists_scripts_with_their_icon_id() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let icon_id = insert_icon(&pool).await;
        create_script(
            &grpc,
            session.user_id(),
            "My Script",
            true,
            Some(icon_id),
            HashMap::new(),
        )
        .await;

        let scripts = grpc
            .list_public_scripts(authorized(ListPublicScriptsRequest::default(), &session))
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].icon_id, icon_id.to_string());
    }

    #[tokio::test]
    async fn fetches_and_lists_whether_a_script_uses_the_browser() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let created: proto::Script = grpc
            .service
            .create(NewScript {
                user_id: session.user_id(),
                name: "Browser Script".to_string(),
                description: String::new(),
                short_description: String::new(),
                is_public: true,
                icon_id: None,
                script: "echo hello".to_string(),
                settings: ScriptSettings::default(),
                r#type: "scraper".to_string(),
                uses_browser: true,
            })
            .await
            .unwrap()
            .into();
        grpc.enable_script(authorized(
            EnableScriptRequest {
                script_id: created.id.clone(),
            },
            &session,
        ))
        .await
        .unwrap();

        let fetched = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: created.id.clone(),
                },
                &session,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();
        let public = grpc
            .list_public_scripts(authorized(ListPublicScriptsRequest::default(), &session))
            .await
            .unwrap()
            .into_inner()
            .scripts;
        let enabled = grpc
            .list_user_scripts(authorized(ListUserScriptsRequest::default(), &session))
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert!(created.uses_browser);
        assert!(fetched.uses_browser);
        assert_eq!(
            public.iter().map(|s| s.uses_browser).collect::<Vec<_>>(),
            vec![true]
        );
        assert_eq!(
            enabled.iter().map(|s| s.uses_browser).collect::<Vec<_>>(),
            vec![true]
        );
    }

    #[tokio::test]
    async fn enables_and_disables_a_script_for_the_authenticated_user() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let script_id = create_script(
            &grpc,
            session.user_id(),
            "My Script",
            true,
            None,
            HashMap::new(),
        )
        .await
        .id;

        grpc.enable_script(authorized(
            EnableScriptRequest {
                script_id: script_id.clone(),
            },
            &session,
        ))
        .await
        .unwrap();
        grpc.disable_script(authorized(DisableScriptRequest { script_id }, &session))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn enabling_more_scripts_than_the_free_plan_allows_is_resource_exhausted() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut script_ids = Vec::new();
        for _ in 0..6 {
            script_ids.push(
                create_script(
                    &grpc,
                    session.user_id(),
                    "My Script",
                    true,
                    None,
                    HashMap::new(),
                )
                .await
                .id,
            );
        }

        let enable = |script_id: String| authorized(EnableScriptRequest { script_id }, &session);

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
        let script_id = create_script(
            &grpc,
            session.user_id(),
            "My Script",
            true,
            None,
            HashMap::new(),
        )
        .await
        .id;

        grpc.enable_script(authorized(
            EnableScriptRequest {
                script_id: script_id.clone(),
            },
            &session,
        ))
        .await
        .unwrap();
        let listed = grpc
            .list_user_scripts(authorized(ListUserScriptsRequest::default(), &session))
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

        let listed = grpc
            .list_user_scripts(authorized(ListUserScriptsRequest::default(), &session))
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn lists_only_the_public_scripts() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;
        let public_script = create_script(
            &grpc,
            session.user_id(),
            "Public Script",
            true,
            None,
            HashMap::new(),
        )
        .await;
        create_script(
            &grpc,
            session.user_id(),
            "Private Script",
            false,
            None,
            HashMap::new(),
        )
        .await;

        let listed = grpc
            .list_public_scripts(authorized(ListPublicScriptsRequest::default(), &session))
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
            create_script(&grpc, session.user_id(), name, true, None, HashMap::new()).await;
        }

        let mut listed = Vec::new();
        let mut page_token = String::new();
        let mut pages = 0;
        loop {
            let page = grpc
                .list_public_scripts(authorized(
                    ListPublicScriptsRequest {
                        page_size: 2,
                        page_token,
                    },
                    &session,
                ))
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

        let err = grpc
            .list_public_scripts(authorized(
                ListPublicScriptsRequest {
                    page_size: 0,
                    page_token: "not-a-token".to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn listing_public_scripts_with_none_returns_empty() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let listed = grpc
            .list_public_scripts(authorized(ListPublicScriptsRequest::default(), &session))
            .await
            .unwrap()
            .into_inner()
            .scripts;

        assert!(listed.is_empty());
    }
}

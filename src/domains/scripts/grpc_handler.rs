use std::collections::HashMap;
use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::models::{ScriptParameter, ScriptParameterType};
use super::{
    ListPublicScripts, ListUserScripts, Script, ScriptMetadata, ScriptsError, ScriptsService,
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
    /// already-enabled script is a no-op. Fails with NOT_FOUND if the store
    /// serves no such script, and RESOURCE_EXHAUSTED if the user already
    /// has as many scripts enabled as its quotas allow.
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
                ScriptsError::NotFound => Status::not_found("script not found"),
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

    /// Lists the metadata of every script the store serves, regardless of
    /// whether the authenticated user has it enabled, a page at a time.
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
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::domains::scripts::{DefaultScriptsService, PostgresScriptsStorage};
    use crate::domains::sessions::{FakeSession, Session};
    use crate::domains::users::{DEFAULT_USER_LIMITS, FakeUser, MockUsersService};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::postgres::TestDatabase;
    use crate::tools::store::{
        MockStoreClient, StoreError, StoreParameter, StoreParameterChoice, StoreParameterType,
        StoreScript,
    };
    use crate::tools::transactor::{PostgresTransactor, Transactor};

    const SOURCE: &str = "return fyde.documents()";

    /// A script as the store serves it, updated at `last_updated` (Unix
    /// seconds), with no source (as listed).
    fn store_script(name: &str, last_updated: u64) -> StoreScript {
        StoreScript {
            id: Uuid::now_v7(),
            name: name.to_string(),
            version: 3,
            last_updated: UNIX_EPOCH + Duration::from_secs(last_updated),
            description: format!("{name}, described"),
            short_description: format!("{name}, briefly"),
            allowed_domains: vec!["example.com".to_string()],
            script_type: "scraper".to_string(),
            parameters: HashMap::from([
                (
                    "username".to_string(),
                    StoreParameter {
                        label: "Identifiant".to_string(),
                        placeholder: "email@example.com".to_string(),
                        parameter_type: StoreParameterType::String,
                        required: true,
                        secret: false,
                        choices: vec![
                            StoreParameterChoice {
                                value: "email".to_string(),
                                label: "E-mail".to_string(),
                            },
                            StoreParameterChoice {
                                value: "sms".to_string(),
                                label: "SMS".to_string(),
                            },
                        ],
                    },
                ),
                (
                    "retries".to_string(),
                    StoreParameter {
                        label: "Retries".to_string(),
                        placeholder: String::new(),
                        parameter_type: StoreParameterType::Number,
                        required: false,
                        secret: true,
                        choices: Vec::new(),
                    },
                ),
            ]),
            icon_id: Some(Uuid::now_v7()),
            uses_browser: true,
            source: None,
        }
    }

    /// A store serving `served`, as often as it's asked.
    fn store_serving(served: Vec<StoreScript>) -> MockStoreClient {
        let mut store = MockStoreClient::new();
        let listed = served.clone();
        store
            .expect_list_scripts()
            .returning(move || Ok(listed.clone()));
        store.expect_fetch_script().returning(move |id| {
            Ok(served
                .iter()
                .find(|script| script.id == id)
                .cloned()
                .map(|script| StoreScript {
                    source: Some(SOURCE.to_string()),
                    ..script
                }))
        });
        store
    }

    /// The real service on a throwaway database, reading from `store`.
    async fn grpc_service(store: MockStoreClient) -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let transactor: Arc<dyn Transactor> = Arc::new(PostgresTransactor::new(pool.clone()));

        // A mocked `UsersService` stands in for the real one (which would
        // drag in OPAQUE setup), resolving every user with the default
        // limits a newly registered one has.
        let mut users = MockUsersService::new();
        users.expect_fetch_by_id().returning(|input| {
            Ok(Some(
                FakeUser::new()
                    .with_id(input.user_id)
                    .with_limits(DEFAULT_USER_LIMITS)
                    .build(),
            ))
        });
        let service: Arc<dyn ScriptsService> = Arc::new(DefaultScriptsService::new(
            Arc::new(PostgresScriptsStorage::new(pool.clone())),
            Arc::new(store),
            Arc::new(users),
            Arc::new(DefaultClockProvider),
            transactor,
        ));

        (GrpcService { service }, pool)
    }

    /// A session whose user exists in `pool`.
    async fn session(pool: &sqlx::PgPool) -> Session {
        let session = FakeSession::new().build();
        crate::testing::insert_fixture_user(pool, session.user_id()).await;
        session
    }

    fn authorized<T>(message: T, session: &Session) -> Request<T> {
        let mut request = Request::new(message);
        request.extensions_mut().insert(session.clone());
        request
    }

    async fn enable(grpc: &GrpcService, session: &Session, script_id: Uuid) -> Result<(), Status> {
        grpc.enable_script(authorized(
            EnableScriptRequest {
                script_id: script_id.to_string(),
            },
            session,
        ))
        .await
        .map(|_| ())
    }

    fn names(scripts: &[proto::ScriptMetadata]) -> Vec<&str> {
        scripts.iter().map(|script| script.name.as_str()).collect()
    }

    #[tokio::test]
    async fn fetches_a_script_as_the_store_serves_it() {
        let served = store_script("Ameli", 1_700_000_000);
        let (grpc, pool) = grpc_service(store_serving(vec![served.clone()])).await;
        let session = session(&pool).await;

        let fetched = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: served.id.to_string(),
                },
                &session,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert_eq!(fetched.id, served.id.to_string());
        assert_eq!(fetched.name, "Ameli");
        assert_eq!(fetched.version, 3);
        assert_eq!(fetched.script, SOURCE);
        assert_eq!(fetched.last_updated, 1_700_000_000);
        assert!(fetched.is_public);
        assert!(fetched.uses_browser);
        assert_eq!(fetched.r#type, "scraper");
        assert_eq!(fetched.icon_id, served.icon_id.unwrap().to_string());
        assert_eq!(fetched.allowed_domains, vec!["example.com".to_string()]);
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
    }

    #[tokio::test]
    async fn fetching_a_script_the_store_doesnt_serve_returns_not_found() {
        let (grpc, pool) = grpc_service(store_serving(Vec::new())).await;
        let session = session(&pool).await;

        let status = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: Uuid::now_v7().to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn fetching_with_a_malformed_id_is_rejected() {
        let (grpc, pool) = grpc_service(MockStoreClient::new()).await;
        let session = session(&pool).await;

        let status = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: "nope".to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn an_unreachable_store_is_an_internal_error() {
        let mut store = MockStoreClient::new();
        store
            .expect_fetch_script()
            .returning(|_| Err(StoreError("connection refused".to_string())));
        let (grpc, pool) = grpc_service(store).await;
        let session = session(&pool).await;

        let status = grpc
            .fetch_script(authorized(
                FetchScriptRequest {
                    id: Uuid::now_v7().to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Internal);
        assert!(!status.message().contains("connection refused"));
    }

    #[tokio::test]
    async fn enables_lists_and_disables_a_script_for_the_authenticated_user() {
        let ameli = store_script("Ameli", 1_700_000_000);
        let free = store_script("Free", 1_700_000_100);
        let (grpc, pool) = grpc_service(store_serving(vec![ameli.clone(), free])).await;
        let session = session(&pool).await;
        let other = self::session(&pool).await;
        let list = |session: &Session| {
            grpc.list_user_scripts(authorized(ListUserScriptsRequest::default(), session))
        };

        enable(&grpc, &session, ameli.id).await.unwrap();
        let listed = list(&session).await.unwrap().into_inner();
        let others = list(&other).await.unwrap().into_inner();
        grpc.disable_script(authorized(
            DisableScriptRequest {
                script_id: ameli.id.to_string(),
            },
            &session,
        ))
        .await
        .unwrap();
        let after_disabling = list(&session).await.unwrap().into_inner();

        assert_eq!(names(&listed.scripts), vec!["Ameli"]);
        assert_eq!(listed.scripts[0].id, ameli.id.to_string());
        assert_eq!(listed.next_page_token, "");
        assert!(others.scripts.is_empty());
        assert!(after_disabling.scripts.is_empty());
    }

    #[tokio::test]
    async fn enabling_a_script_the_store_doesnt_serve_returns_not_found() {
        let (grpc, pool) = grpc_service(store_serving(Vec::new())).await;
        let session = session(&pool).await;

        let status = enable(&grpc, &session, Uuid::now_v7()).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn enabling_more_scripts_than_the_users_limit_allows_is_resource_exhausted() {
        let served: Vec<_> = (0..6)
            .map(|i| store_script("Script", 1_700_000_000 + i))
            .collect();
        let (grpc, pool) = grpc_service(store_serving(served.clone())).await;
        let session = session(&pool).await;

        // The default limits allow 5 enabled scripts.
        for script in &served[..5] {
            enable(&grpc, &session, script.id).await.unwrap();
        }
        let status = enable(&grpc, &session, served[5].id).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        // Re-enabling one already enabled is still a no-op, not refused.
        enable(&grpc, &session, served[0].id).await.unwrap();
    }

    #[tokio::test]
    async fn pages_through_every_script_the_store_serves() {
        let served = vec![
            store_script("Oldest", 1_700_000_000),
            store_script("Newest", 1_700_000_200),
            store_script("Middle", 1_700_000_100),
        ];
        let (grpc, pool) = grpc_service(store_serving(served)).await;
        let session = session(&pool).await;
        let list = |page_token: String| {
            grpc.list_public_scripts(authorized(
                ListPublicScriptsRequest {
                    page_size: 2,
                    page_token,
                },
                &session,
            ))
        };

        let page = list(String::new()).await.unwrap().into_inner();
        let next_page = list(page.next_page_token.clone())
            .await
            .unwrap()
            .into_inner();

        assert_eq!(names(&page.scripts), vec!["Newest", "Middle"]);
        assert_eq!(names(&next_page.scripts), vec!["Oldest"]);
        assert_eq!(next_page.next_page_token, "");
        assert!(page.scripts.iter().all(|script| script.is_public));
    }

    #[tokio::test]
    async fn listing_with_a_malformed_page_token_is_rejected() {
        let (grpc, pool) = grpc_service(store_serving(Vec::new())).await;
        let session = session(&pool).await;

        let public = grpc
            .list_public_scripts(authorized(
                ListPublicScriptsRequest {
                    page_size: 0,
                    page_token: "nope".to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();
        let enabled = grpc
            .list_user_scripts(authorized(
                ListUserScriptsRequest {
                    page_size: 0,
                    page_token: "nope".to_string(),
                },
                &session,
            ))
            .await
            .unwrap_err();

        assert_eq!(public.code(), tonic::Code::InvalidArgument);
        assert_eq!(enabled.code(), tonic::Code::InvalidArgument);
    }
}

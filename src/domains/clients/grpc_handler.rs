use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{Client, ClientsError, ClientsService, DeleteClient, GetClient, SetClient};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("clients.v1");
}

use proto::{
    DeleteClientRequest, DeleteClientResponse, GetClientRequest, GetClientResponse,
    ListClientsRequest, ListClientsResponse, SetClientRequest, SetClientResponse,
    clients_service_server::{ClientsService as ClientsServiceTrait, ClientsServiceServer},
};

/// The gRPC path prefix every RPC of this service shares, which
/// `tools::auth::AuthLayer` reserves for admins.
pub const PATH_PREFIX: &str = "/clients.v1.ClientsService/";

/// Builds the gRPC server for the clients registry. `service` is the sole
/// dependency: authentication — and the check that the caller is an admin
/// — is handled once for every RPC by the `tools::auth::AuthLayer`
/// middleware wired into the transport server in `lib.rs`, not here.
pub fn server(service: Arc<dyn ClientsService>) -> ClientsServiceServer<impl ClientsServiceTrait> {
    ClientsServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn ClientsService>,
}

/// Converts `err` into the `tonic::Status` sent back to the caller, logging
/// the detail of a server fault first, since it never reaches the caller.
fn to_status(err: ClientsError, action: &str) -> Status {
    match err {
        ClientsError::NotFound(message) => Status::not_found(message),
        ClientsError::InvalidInput(message) => Status::invalid_argument(message),
        ClientsError::Storage(message) => {
            tracing::error!(error = %message, "failed to {action}");
            Status::internal(format!("failed to {action}"))
        }
    }
}

impl From<&Client> for proto::Client {
    fn from(client: &Client) -> Self {
        proto::Client {
            id: client.id().to_string(),
            display_name: client.display_name().to_string(),
            source_url: client.source_url().to_string(),
            contact_email: client.contact_email().to_string(),
        }
    }
}

#[tonic::async_trait]
impl ClientsServiceTrait for GrpcService {
    async fn list_clients(
        &self,
        _request: Request<ListClientsRequest>,
    ) -> Result<Response<ListClientsResponse>, Status> {
        let clients = self
            .service
            .list()
            .await
            .map_err(|err| to_status(err, "list clients"))?;

        Ok(Response::new(ListClientsResponse {
            clients: clients.iter().map(Into::into).collect(),
        }))
    }

    async fn get_client(
        &self,
        request: Request<GetClientRequest>,
    ) -> Result<Response<GetClientResponse>, Status> {
        let client = self
            .service
            .get(GetClient {
                id: request.into_inner().id,
            })
            .await
            .map_err(|err| to_status(err, "get client"))?;

        Ok(Response::new(GetClientResponse {
            client: Some((&client).into()),
        }))
    }

    async fn set_client(
        &self,
        request: Request<SetClientRequest>,
    ) -> Result<Response<SetClientResponse>, Status> {
        if let Some(client) = &request.get_ref().client {
            auth::audit_target(&request, &client.id);
        }
        let client = request
            .into_inner()
            .client
            .ok_or_else(|| Status::invalid_argument("missing client"))?;

        self.service
            .set(SetClient {
                id: client.id,
                display_name: client.display_name,
                source_url: client.source_url,
                contact_email: client.contact_email,
            })
            .await
            .map_err(|err| to_status(err, "set client"))?;

        Ok(Response::new(SetClientResponse {}))
    }

    async fn delete_client(
        &self,
        request: Request<DeleteClientRequest>,
    ) -> Result<Response<DeleteClientResponse>, Status> {
        auth::audit_target(&request, &request.get_ref().id);

        self.service
            .delete(DeleteClient {
                id: request.into_inner().id,
            })
            .await
            .map_err(|err| to_status(err, "delete client"))?;

        Ok(Response::new(DeleteClientResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::proto::clients_service_client::ClientsServiceClient;
    use super::*;
    use crate::tools::postgres::TestDatabase;
    use sqlx::PgPool;
    use tonic::transport::Channel;
    use uuid::Uuid;

    async fn start_server() -> (String, TestDatabase) {
        let database = TestDatabase::create().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pool = database.pool().clone();
        // Admins are inserted directly: none is made by registering.
        tokio::spawn(async move {
            crate::serve(
                listener,
                pool,
                crate::domains::users::AdminBootstrap::Nobody,
            )
            .await
            .unwrap()
        });
        (url, database)
    }

    async fn client(url: &str) -> ClientsServiceClient<Channel> {
        ClientsServiceClient::connect(url.to_string())
            .await
            .unwrap()
    }

    /// Inserts a user with `role` (and its own account), plus a session for
    /// it, returning the session's token.
    async fn insert_user(pool: &PgPool, username: &str, role: &str) -> String {
        let user_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(pool, user_id).await;
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id, role, language) \
             VALUES ($1, $2, $3, 1700000000, $1, $4, 'en')",
        )
        .bind(user_id)
        .bind(username)
        .bind(vec![1u8, 2, 3])
        .bind(role)
        .execute(pool)
        .await
        .unwrap();

        let token = format!("token-{username}");
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at) VALUES ($1, $2, 'laptop', $3, 1700000000)",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(crate::domains::sessions::token_digest(&token))
        .execute(pool)
        .await
        .unwrap();

        token
    }

    fn authorized<T>(message: T, token: &str) -> Request<T> {
        let mut request = Request::new(message);
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }

    fn proto_client(id: &str) -> proto::Client {
        proto::Client {
            id: id.to_string(),
            display_name: "Fyde for TV".to_string(),
            source_url: "https://github.com/fyde-lab/tv".to_string(),
            contact_email: "tv@example.com".to_string(),
        }
    }

    #[tokio::test]
    async fn an_admin_lists_the_seeded_clients() {
        let (url, database) = start_server().await;
        let token = insert_user(&database, "root", "admin").await;

        let response = client(&url)
            .await
            .list_clients(authorized(ListClientsRequest {}, &token))
            .await
            .unwrap()
            .into_inner();

        let ids: Vec<_> = response.clients.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["fyde-android", "fyde-cli", "fyde-desktop", "fyde-ios"]
        );
    }

    #[tokio::test]
    async fn an_admin_sets_then_gets_a_client() {
        let (url, database) = start_server().await;
        let token = insert_user(&database, "root", "admin").await;
        let mut grpc = client(&url).await;

        grpc.set_client(authorized(
            SetClientRequest {
                client: Some(proto_client("fyde-tv")),
            },
            &token,
        ))
        .await
        .unwrap();
        let response = grpc
            .get_client(authorized(
                GetClientRequest {
                    id: "fyde-tv".to_string(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.client, Some(proto_client("fyde-tv")));
    }

    #[tokio::test]
    async fn an_admin_deletes_a_client() {
        let (url, database) = start_server().await;
        let token = insert_user(&database, "root", "admin").await;
        let mut grpc = client(&url).await;

        grpc.delete_client(authorized(
            DeleteClientRequest {
                id: "fyde-cli".to_string(),
            },
            &token,
        ))
        .await
        .unwrap();
        let again = grpc
            .delete_client(authorized(
                DeleteClientRequest {
                    id: "fyde-cli".to_string(),
                },
                &token,
            ))
            .await
            .unwrap_err();

        assert_eq!(again.code(), tonic::Code::NotFound);
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM clients ORDER BY id")
            .fetch_all(&*database)
            .await
            .unwrap();
        assert_eq!(ids, vec!["fyde-android", "fyde-desktop", "fyde-ios"]);
    }

    #[tokio::test]
    async fn getting_an_unknown_client_is_not_found() {
        let (url, database) = start_server().await;
        let token = insert_user(&database, "root", "admin").await;

        let err = client(&url)
            .await
            .get_client(authorized(
                GetClientRequest {
                    id: "fyde-tv".to_string(),
                },
                &token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn setting_a_malformed_client_is_an_invalid_argument() {
        let (url, database) = start_server().await;
        let token = insert_user(&database, "root", "admin").await;
        let mut grpc = client(&url).await;

        let malformed = grpc
            .set_client(authorized(
                SetClientRequest {
                    client: Some(proto::Client {
                        contact_email: "not-an-email".to_string(),
                        ..proto_client("fyde-tv")
                    }),
                },
                &token,
            ))
            .await
            .unwrap_err();
        let missing = grpc
            .set_client(authorized(SetClientRequest { client: None }, &token))
            .await
            .unwrap_err();

        assert_eq!(malformed.code(), tonic::Code::InvalidArgument);
        assert_eq!(missing.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn a_non_admin_is_denied_every_rpc() {
        let (url, database) = start_server().await;
        let token = insert_user(&database, "alice", "account_holder").await;
        let mut grpc = client(&url).await;

        let list = grpc
            .list_clients(authorized(ListClientsRequest {}, &token))
            .await
            .unwrap_err();
        let get = grpc
            .get_client(authorized(
                GetClientRequest {
                    id: "fyde-cli".to_string(),
                },
                &token,
            ))
            .await
            .unwrap_err();
        let set = grpc
            .set_client(authorized(
                SetClientRequest {
                    client: Some(proto_client("fyde-cli")),
                },
                &token,
            ))
            .await
            .unwrap_err();

        let delete = grpc
            .delete_client(authorized(
                DeleteClientRequest {
                    id: "fyde-cli".to_string(),
                },
                &token,
            ))
            .await
            .unwrap_err();

        assert_eq!(list.code(), tonic::Code::PermissionDenied);
        assert_eq!(get.code(), tonic::Code::PermissionDenied);
        assert_eq!(set.code(), tonic::Code::PermissionDenied);
        assert_eq!(delete.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn a_call_without_a_session_is_unauthenticated() {
        let (url, _database) = start_server().await;

        let err = client(&url)
            .await
            .list_clients(ListClientsRequest {})
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }
}

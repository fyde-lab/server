use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{
    Attribute, AttributeType, AttributesError, AttributesService, ListAttributes, SetAttribute,
};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("attributes.v1");
}

use proto::{
    ListAttributesRequest, ListAttributesResponse, SetAttributeRequest, SetAttributeResponse,
    attribute::Type as ProtoType,
    attributes_service_server::{
        AttributesService as AttributesServiceTrait, AttributesServiceServer,
    },
};

/// Builds the gRPC server for the attributes API. `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `lib.rs` — not here.
pub fn server(
    service: Arc<dyn AttributesService>,
) -> AttributesServiceServer<impl AttributesServiceTrait> {
    AttributesServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn AttributesService>,
}

#[tonic::async_trait]
impl AttributesServiceTrait for GrpcService {
    /// Lists every attribute definition the authenticated user can use: the
    /// default ones, then its own.
    async fn list_attributes(
        &self,
        request: Request<ListAttributesRequest>,
    ) -> Result<Response<ListAttributesResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();

        let attributes = self
            .service
            .list(ListAttributes { user_id })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, %user_id, "failed to list attributes");
                Status::internal("failed to list attributes")
            })?;

        Ok(Response::new(ListAttributesResponse {
            attributes: attributes.into_iter().map(Into::into).collect(),
        }))
    }

    /// Defines (or redefines) an attribute for the authenticated user.
    async fn set_attribute(
        &self,
        request: Request<SetAttributeRequest>,
    ) -> Result<Response<SetAttributeResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        let attribute = self
            .service
            .set(SetAttribute {
                user_id,
                name: request.name,
                r#type: type_into_domain(request.r#type),
                description: request.description,
            })
            .await
            .map_err(|err| match err {
                AttributesError::InvalidInput(message) => Status::invalid_argument(message),
                AttributesError::AlreadyExists(message) => Status::already_exists(message),
                AttributesError::QuotaExceeded(message) => Status::resource_exhausted(message),
                err => {
                    tracing::error!(error = %err, %user_id, "failed to set attribute");
                    Status::internal("failed to set attribute")
                }
            })?;

        Ok(Response::new(SetAttributeResponse {
            attribute: Some(attribute.into()),
        }))
    }
}

/// Maps a proto type to the domain's, `None` for `TYPE_UNSPECIFIED` or a
/// value this server doesn't know — left to the service to reject.
fn type_into_domain(r#type: i32) -> Option<AttributeType> {
    match ProtoType::try_from(r#type).ok()? {
        ProtoType::Unspecified => None,
        ProtoType::String => Some(AttributeType::String),
        ProtoType::Integer => Some(AttributeType::Integer),
        ProtoType::Float => Some(AttributeType::Float),
        ProtoType::Boolean => Some(AttributeType::Boolean),
        ProtoType::Date => Some(AttributeType::Date),
        ProtoType::Amount => Some(AttributeType::Amount),
        ProtoType::Select => Some(AttributeType::Select),
    }
}

fn type_into_proto(r#type: AttributeType) -> ProtoType {
    match r#type {
        AttributeType::String => ProtoType::String,
        AttributeType::Integer => ProtoType::Integer,
        AttributeType::Float => ProtoType::Float,
        AttributeType::Boolean => ProtoType::Boolean,
        AttributeType::Date => ProtoType::Date,
        AttributeType::Amount => ProtoType::Amount,
        AttributeType::Select => ProtoType::Select,
    }
}

impl From<Attribute> for proto::Attribute {
    fn from(attribute: Attribute) -> Self {
        Self {
            id: attribute.id().to_string(),
            is_default: attribute.is_default(),
            r#type: type_into_proto(attribute.r#type()) as i32,
            name: attribute.name().to_string(),
            description: attribute.description().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::attributes::{DefaultAttributesService, PostgresAttributesStorage};
    use crate::domains::sessions::FakeSession;
    use crate::tools::postgres::TestDatabase;
    use crate::tools::transactor::PostgresTransactor;
    use crate::tools::uuid::DefaultUuidProvider;

    /// Every default attribute the migrations seed, with its type.
    const DEFAULTS: [(&str, ProtoType); 45] = [
        ("issued_on", ProtoType::Date),
        ("issuer", ProtoType::String),
        ("reference", ProtoType::String),
        ("period_start", ProtoType::Date),
        ("period_end", ProtoType::Date),
        ("total_amount", ProtoType::Amount),
        ("due_on", ProtoType::Date),
        ("gross_pay", ProtoType::Amount),
        ("net_pay", ProtoType::Amount),
        ("tax_year", ProtoType::Integer),
        ("tax_amount", ProtoType::Amount),
        ("reimbursed_amount", ProtoType::Amount),
        ("care_date", ProtoType::Date),
        ("reference_tax_income", ProtoType::Amount),
        ("balance", ProtoType::Amount),
        ("rent_amount", ProtoType::Amount),
        ("benefit_amount", ProtoType::Amount),
        ("donation_amount", ProtoType::Amount),
        ("holder", ProtoType::String),
        ("employer", ProtoType::String),
        ("account", ProtoType::String),
        ("valid_until", ProtoType::Date),
        ("paid_on", ProtoType::Date),
        ("amount_excl_tax", ProtoType::Amount),
        ("vat_amount", ProtoType::Amount),
        ("instalment_amount", ProtoType::Amount),
        ("frequency", ProtoType::Select),
        ("contract_reference", ProtoType::String),
        ("property", ProtoType::String),
        ("vehicle", ProtoType::String),
        ("pet", ProtoType::String),
        ("taxable_net_pay", ProtoType::Amount),
        ("withholding_tax", ProtoType::Amount),
        ("worked_days", ProtoType::Float),
        ("worked_hours", ProtoType::Float),
        ("tax_shares", ProtoType::Float),
        ("practitioner", ProtoType::String),
        ("employment_contract_type", ProtoType::Select),
        ("principal_amount", ProtoType::Amount),
        ("interest_rate", ProtoType::Float),
        ("departure_on", ProtoType::Date),
        ("return_on", ProtoType::Date),
        ("destination", ProtoType::String),
        ("consumption_kwh", ProtoType::Float),
        ("consumption_m3", ProtoType::Float),
    ];

    async fn grpc_service() -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let service: Arc<dyn AttributesService> = Arc::new(DefaultAttributesService::new(
            Arc::new(PostgresAttributesStorage::new(pool.clone())),
            Arc::new(DefaultUuidProvider),
            Arc::new(PostgresTransactor::new(pool.clone())),
        ));

        (GrpcService { service }, pool)
    }

    fn set_request(
        session: &crate::domains::sessions::Session,
        name: &str,
        r#type: ProtoType,
    ) -> Request<SetAttributeRequest> {
        let mut request = Request::new(SetAttributeRequest {
            name: name.to_string(),
            r#type: r#type as i32,
            description: "When the warranty ends".to_string(),
        });
        request.extensions_mut().insert(session.clone());
        request
    }

    fn list_request(session: &crate::domains::sessions::Session) -> Request<ListAttributesRequest> {
        let mut request = Request::new(ListAttributesRequest {});
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn a_user_lists_the_defaults_and_the_attributes_it_set() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let other_session = FakeSession::new().build();
        crate::testing::insert_fixture_user(&pool, session.user_id()).await;
        crate::testing::insert_fixture_user(&pool, other_session.user_id()).await;

        let set = grpc
            .set_attribute(set_request(&session, "warranty_end", ProtoType::Date))
            .await
            .unwrap()
            .into_inner()
            .attribute
            .unwrap();
        grpc.set_attribute(set_request(&other_session, "not_mine", ProtoType::String))
            .await
            .unwrap();
        let attributes = grpc
            .list_attributes(list_request(&session))
            .await
            .unwrap()
            .into_inner()
            .attributes;

        assert_eq!(set.name, "warranty_end");
        assert_eq!(set.r#type, ProtoType::Date as i32);
        assert!(!set.is_default);
        assert_eq!(attributes.len(), DEFAULTS.len() + 1);
        let (defaults, own) = attributes.split_at(DEFAULTS.len());
        assert!(defaults.iter().all(|attribute| attribute.is_default));
        assert!(
            defaults
                .iter()
                .all(|attribute| !attribute.description.is_empty())
        );
        let mut listed: Vec<(&str, i32)> = defaults
            .iter()
            .map(|attribute| (attribute.name.as_str(), attribute.r#type))
            .collect();
        listed.sort();
        let mut expected: Vec<(&str, i32)> = DEFAULTS
            .iter()
            .map(|(name, r#type)| (*name, *r#type as i32))
            .collect();
        expected.sort();
        assert_eq!(listed, expected);
        assert_eq!(own, [set]);
    }

    #[tokio::test]
    async fn setting_an_attribute_again_redefines_it() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        crate::testing::insert_fixture_user(&pool, session.user_id()).await;

        let first = grpc
            .set_attribute(set_request(&session, "warranty_end", ProtoType::String))
            .await
            .unwrap()
            .into_inner()
            .attribute
            .unwrap();
        let second = grpc
            .set_attribute(set_request(&session, "warranty_end", ProtoType::Date))
            .await
            .unwrap()
            .into_inner()
            .attribute
            .unwrap();
        let attributes = grpc
            .list_attributes(list_request(&session))
            .await
            .unwrap()
            .into_inner()
            .attributes;

        assert_eq!(second.id, first.id);
        assert_eq!(second.r#type, ProtoType::Date as i32);
        assert_eq!(attributes.len(), DEFAULTS.len() + 1);
    }

    #[tokio::test]
    async fn setting_a_default_attributes_name_fails_with_already_exists() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        crate::testing::insert_fixture_user(&pool, session.user_id()).await;

        for (name, r#type) in DEFAULTS {
            let status = grpc
                .set_attribute(set_request(&session, name, r#type))
                .await
                .unwrap_err();

            assert_eq!(status.code(), tonic::Code::AlreadyExists, "{name}");
        }
    }

    #[tokio::test]
    async fn setting_an_attribute_without_a_type_fails_with_invalid_argument() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        crate::testing::insert_fixture_user(&pool, session.user_id()).await;

        let status = grpc
            .set_attribute(set_request(
                &session,
                "warranty_end",
                ProtoType::Unspecified,
            ))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn setting_an_attribute_without_a_session_fails_with_unauthenticated() {
        let (grpc, _pool) = grpc_service().await;

        let status = grpc
            .set_attribute(Request::new(SetAttributeRequest {
                name: "warranty_end".to_string(),
                r#type: ProtoType::Date as i32,
                description: String::new(),
            }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}

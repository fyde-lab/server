use std::sync::Arc;

use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};
use serde::Deserialize;

use super::{NewUser, UsersError, UsersService};

#[derive(Clone)]
struct UsersState {
    service: Arc<dyn UsersService>,
}

/// Builds the router for the users HTTP API, with `service` injected as the
/// sole dependency.
pub fn router(service: Arc<dyn UsersService>) -> Router {
    Router::new()
        .route("/users", post(create_user))
        .route("/users/login", post(login))
        .with_state(UsersState { service })
}

#[derive(Deserialize)]
struct UserCredentials {
    username: String,
    password: String,
}

/// Creates a new user account. Responds with `409 Conflict` if the
/// username is already taken.
async fn create_user(
    State(state): State<UsersState>,
    Json(credentials): Json<UserCredentials>,
) -> impl IntoResponse {
    let new_user = NewUser {
        username: credentials.username,
        password: credentials.password,
    };

    match state.service.create(new_user).await {
        Ok(user) => (StatusCode::CREATED, Json(user)).into_response(),
        Err(UsersError::UsernameTaken) => StatusCode::CONFLICT.into_response(),
        Err(err) => {
            tracing::error!("failed to create user: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Verifies a username/password pair. Responds with `401 Unauthorized` if
/// the credentials are invalid.
async fn login(
    State(state): State<UsersState>,
    Json(credentials): Json<UserCredentials>,
) -> impl IntoResponse {
    match state
        .service
        .verify_password(&credentials.username, &credentials.password)
        .await
    {
        Ok(user) => Json(user).into_response(),
        Err(UsersError::InvalidCredentials) => StatusCode::UNAUTHORIZED.into_response(),
        Err(err) => {
            tracing::error!("failed to verify credentials: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

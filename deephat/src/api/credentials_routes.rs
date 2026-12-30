//! Read-only credential endpoint for the dashboard.

use std::sync::Arc;

use axum::{extract::State, routing::get, Json, Router};

use crate::analysis::credential_vault::Credential;
use crate::api::server::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/credentials", get(list_handler))
}

async fn list_handler(State(state): State<Arc<AppState>>) -> Json<Vec<Credential>> {
    Json(state.credentials.all())
}
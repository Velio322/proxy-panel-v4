use crate::state::AppState;
use axum::Router;
use utoipa::OpenApi;
use utoipa_scalar::{Scalar, Servable};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Sable API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Control plane HTTP API for Sable"
    ),
    paths()
)]
pub struct ApiDoc;

pub fn router() -> Router<AppState> {
    Router::new().merge(Scalar::with_url("/docs", ApiDoc::openapi()))
}

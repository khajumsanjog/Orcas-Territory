use std::sync::Arc;

use async_graphql::http::GraphiQLSource;
use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::{
    extract::State,
    response::{Html, IntoResponse},
    routing::get,
    Router,
};

use super::server::AppState;

// ─── GraphQL Types ───────────────────────────────────────────────────────────

#[derive(SimpleObject)]
struct GqlCaptureStats {
    packets_captured: u64,
    packets_dropped: u64,
    bytes_captured: u64,
    active_flows: u64,
    anomalies_detected: u64,
    uptime_secs: f64,
}

#[derive(SimpleObject)]
struct GqlFlowRecord {
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: String,
    packet_count: u64,
    byte_count: u64,
    application_protocol: Option<String>,
    dns_queries: Vec<String>,
    http_hosts: Vec<String>,
    tls_sni: Option<String>,
}

#[derive(SimpleObject)]
struct GqlAnomaly {
    id: String,
    severity: String,
    category: String,
    description: String,
    evidence: Vec<String>,
    timestamp: String,
}

// ─── Query Root ──────────────────────────────────────────────────────────────

struct QueryRoot;

#[Object]
impl QueryRoot {
    /// Current capture statistics.
    async fn stats(&self, ctx: &Context<'_>) -> GqlCaptureStats {
        let state = ctx.data_unchecked::<Arc<AppState>>();
        let stats = state.stats.read().await;
        GqlCaptureStats {
            packets_captured: stats.packets_captured,
            packets_dropped: stats.packets_dropped,
            bytes_captured: stats.bytes_captured,
            active_flows: stats.active_flows,
            anomalies_detected: stats.anomalies_detected,
            uptime_secs: stats.uptime_secs,
        }
    }

    /// List all active flows.
    async fn flows(&self, ctx: &Context<'_>) -> Vec<GqlFlowRecord> {
        let state = ctx.data_unchecked::<Arc<AppState>>();
        let flows = state.flow_records.read().await;
        flows
            .iter()
            .map(|f| GqlFlowRecord {
                src_ip: f.key.src_ip.to_string(),
                dst_ip: f.key.dst_ip.to_string(),
                src_port: f.key.src_port,
                dst_port: f.key.dst_port,
                protocol: crate::types::protocol_name(f.key.protocol).to_string(),
                packet_count: f.packet_count,
                byte_count: f.byte_count,
                application_protocol: f.application_protocol.clone(),
                dns_queries: f.metadata.dns_queries.clone(),
                http_hosts: f.metadata.http_hosts.clone(),
                tls_sni: f.metadata.tls_sni.clone(),
            })
            .collect()
    }

    /// List detected anomalies.
    async fn anomalies(&self, ctx: &Context<'_>) -> Vec<GqlAnomaly> {
        let state = ctx.data_unchecked::<Arc<AppState>>();
        let anomalies = state.anomalies.read().await;
        anomalies
            .iter()
            .map(|a| GqlAnomaly {
                id: a.id.to_string(),
                severity: a.severity.to_string(),
                category: a.category.clone(),
                description: a.description.clone(),
                evidence: a.evidence.clone(),
                timestamp: a.timestamp.to_rfc3339(),
            })
            .collect()
    }
}

// ─── Schema & Routes ─────────────────────────────────────────────────────────

type DeepHatSchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;

pub fn build_graphql_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    let schema = Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .data(state)
        .finish();

    Router::new()
        .route("/graphql", get(graphiql_handler).post(graphql_handler))
        .with_state(schema)
}

async fn graphiql_handler() -> impl IntoResponse {
    Html(GraphiQLSource::build().endpoint("/graphql").finish())
}

async fn graphql_handler(
    State(schema): State<DeepHatSchema>,
    req: GraphQLRequest,
) -> GraphQLResponse {
    schema.execute(req.into_inner()).await.into()
}

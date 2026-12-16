use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::TokioAsyncResolver;
use tokio::net::UdpSocket;

use super::providers::Provider;
use super::Protocol;
use crate::error::DnsError;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);

pub fn build_resolver(provider: &Provider, protocol: Protocol) -> TokioAsyncResolver {
    let servers = match protocol {
        Protocol::Doh => NameServerConfigGroup::from_ips_https(
            provider.ips,
            443,
            provider.doh_host().to_string(),
            true,
        ),
        Protocol::Dot => NameServerConfigGroup::from_ips_tls(
            provider.ips,
            provider.dot_port,
            provider.dot_host.to_string(),
            true,
        ),
    };
    let config = ResolverConfig::from_parts(None, Vec::new(), servers);
    let mut opts = ResolverOpts::default();
    opts.timeout = UPSTREAM_TIMEOUT;
    opts.attempts = 2;
    TokioAsyncResolver::tokio(config, opts)
}

pub async fn answer(resolver: &TokioAsyncResolver, request: &[u8]) -> Option<Vec<u8>> {
    let incoming = Message::from_vec(request).ok()?;
    if incoming.message_type() != MessageType::Query || incoming.op_code() != OpCode::Query {
        return None;
    }
    let query = incoming.queries().first()?.clone();
    let name = query.name().clone();
    let record_type = query.query_type();
    let mut response = Message::new();
    response.set_id(incoming.id());
    response.set_message_type(MessageType::Response);
    response.set_op_code(OpCode::Query);
    response.set_recursion_desired(incoming.recursion_desired());
    response.set_recursion_available(true);
    response.add_query(query);
    match resolver.lookup(name, record_type).await {
        Ok(found) => {
            for record in found.records() {
                response.add_answer(record.clone());
            }
        }
        Err(err) => {
            let code = match err.kind() {
                ResolveErrorKind::NoRecordsFound { response_code, .. } => *response_code,
                ResolveErrorKind::Timeout | ResolveErrorKind::NoConnections => {
                    ResponseCode::ServFail
                }
                _ => ResponseCode::ServFail,
            };
            response.set_response_code(code);
        }
    }
    response.to_vec().ok()
}

pub async fn serve_with(resolver: TokioAsyncResolver, socket: UdpSocket) -> Result<(), DnsError> {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = socket
            .recv_from(&mut buf)
            .await
            .map_err(|err| DnsError::CommandFailed(format!("proxy recv: {err}")))?;
        if len == 0 {
            continue;
        }
        let packet = buf[..len].to_vec();
        let resolver = resolver.clone();
        let sender = Arc::clone(&socket);
        tokio::spawn(async move {
            if let Some(reply) = answer(&resolver, &packet).await {
                let _ = sender.send_to(&reply, peer).await;
            }
        });
    }
}

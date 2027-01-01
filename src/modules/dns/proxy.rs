use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::TokioAsyncResolver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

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

pub async fn serve_with(
    resolver: TokioAsyncResolver,
    socket: UdpSocket,
    listener: TcpListener,
) -> Result<(), DnsError> {
    tokio::try_join!(
        serve_udp(resolver.clone(), socket),
        serve_tcp(resolver, listener)
    )
    .map(|_| ())
}

async fn serve_udp(resolver: TokioAsyncResolver, socket: UdpSocket) -> Result<(), DnsError> {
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

async fn serve_tcp(resolver: TokioAsyncResolver, listener: TcpListener) -> Result<(), DnsError> {
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|err| DnsError::CommandFailed(format!("proxy accept: {err}")))?;
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _ = handle_tcp(resolver, stream).await;
        });
    }
}

async fn handle_tcp(resolver: TokioAsyncResolver, mut stream: TcpStream) -> std::io::Result<()> {
    loop {
        let mut size = [0u8; 2];
        let read = tokio::time::timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut size)).await;
        if !matches!(read, Ok(Ok(_))) {
            return Ok(());
        }
        let length = usize::from(u16::from_be_bytes(size));
        if length == 0 {
            return Ok(());
        }
        let mut packet = vec![0u8; length];
        let body = tokio::time::timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut packet)).await;
        if !matches!(body, Ok(Ok(_))) {
            return Ok(());
        }
        let Some(reply) = answer(&resolver, &packet).await else {
            return Ok(());
        };
        if reply.len() > usize::from(u16::MAX) {
            return Ok(());
        }
        let mut framed = Vec::with_capacity(2 + reply.len());
        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
        framed.extend_from_slice(&reply);
        let written = tokio::time::timeout(UPSTREAM_TIMEOUT, stream.write_all(&framed)).await;
        if !matches!(written, Ok(Ok(()))) {
            return Ok(());
        }
    }
}

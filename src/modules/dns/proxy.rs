use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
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
            &provider.ips,
            provider.doh_port,
            provider.doh_host().to_string(),
            true,
        ),
        Protocol::Dot => NameServerConfigGroup::from_ips_tls(
            &provider.ips,
            provider.dot_port,
            provider.dot_host.clone(),
            true,
        ),
    };
    let config = ResolverConfig::from_parts(None, Vec::new(), servers);
    let mut opts = ResolverOpts::default();
    opts.timeout = UPSTREAM_TIMEOUT;
    opts.attempts = 2;
    opts.edns0 = true;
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
    response.set_checking_disabled(incoming.checking_disabled());
    response.add_query(query);
    if let Some(edns) = incoming.extensions() {
        let mut reply_edns = Edns::new();
        reply_edns.set_version(0);
        reply_edns.set_max_payload(4096);
        if edns.version() != 0 {
            response.set_response_code(ResponseCode::BADVERS);
            response.set_edns(reply_edns);
            return response.to_vec().ok();
        }
        response.set_edns(reply_edns);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    use hickory_proto::op::Query;
    use hickory_proto::rr::{rdata::A, Name, RData, Record, RecordType};
    use hickory_resolver::config::NameServerConfigGroup;

    fn resolver_that_fails() -> TokioAsyncResolver {
        let servers = NameServerConfigGroup::from_ips_clear(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            1,
            false,
        );
        let config = ResolverConfig::from_parts(None, Vec::new(), servers);
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_millis(50);
        opts.attempts = 1;
        opts.use_hosts_file = false;
        TokioAsyncResolver::tokio(config, opts)
    }

    fn query_with_edns(version: u8) -> Vec<u8> {
        let mut message = Message::new();
        message.set_id(0x4242);
        message.set_message_type(MessageType::Query);
        message.set_op_code(OpCode::Query);
        message.set_recursion_desired(true);
        message.set_checking_disabled(true);
        message.add_query(Query::query(
            Name::from_str("example.test.").expect("name"),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.set_version(version);
        edns.set_max_payload(1232);
        message.set_edns(edns);
        message.to_vec().expect("encoded query")
    }

    #[test]
    fn tcp_query_roundtrip_reaches_upstream() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream");
            let upstream_addr = upstream.local_addr().expect("upstream addr");
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = upstream.recv_from(&mut buf).await.expect("query");
                let incoming = Message::from_vec(&buf[..len]).expect("query decode");
                let mut reply = Message::new();
                reply.set_id(incoming.id());
                reply.set_message_type(MessageType::Response);
                reply.set_op_code(OpCode::Query);
                reply.set_recursion_desired(true);
                reply.set_recursion_available(true);
                reply.add_query(incoming.queries()[0].clone());
                reply.add_answer(Record::from_rdata(
                    Name::from_str("example.test.").expect("name"),
                    60,
                    RData::A(A::new(1, 2, 3, 4)),
                ));
                let data = reply.to_vec().expect("reply encode");
                upstream.send_to(&data, peer).await.expect("send reply");
            });
            let servers = NameServerConfigGroup::from_ips_clear(
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                upstream_addr.port(),
                false,
            );
            let config = ResolverConfig::from_parts(None, Vec::new(), servers);
            let mut opts = ResolverOpts::default();
            opts.timeout = Duration::from_millis(500);
            opts.attempts = 1;
            opts.use_hosts_file = false;
            let resolver = TokioAsyncResolver::tokio(config, opts);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener");
            let proxy_addr = listener.local_addr().expect("proxy addr");
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                let _ = handle_tcp(resolver, stream).await;
            });
            let mut client = TcpStream::connect(proxy_addr).await.expect("client");
            let request = query_with_edns(0);
            client
                .write_all(&(request.len() as u16).to_be_bytes())
                .await
                .expect("size");
            client.write_all(&request).await.expect("query bytes");
            let mut size = [0u8; 2];
            client.read_exact(&mut size).await.expect("reply size");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(size))];
            client.read_exact(&mut body).await.expect("reply bytes");
            let parsed = Message::from_vec(&body).expect("reply decode");
            assert_eq!(parsed.response_code(), ResponseCode::NoError);
            assert!(parsed.answers().iter().any(|record| {
                matches!(record.data(), Some(RData::A(address)) if address.0 == Ipv4Addr::new(1, 2, 3, 4))
            }));
        });
    }

    #[test]
    fn answer_preserves_edns_and_checking_disabled_on_failure() {
        let request = query_with_edns(0);
        let reply = tokio_test::block_on(answer(&resolver_that_fails(), &request)).expect("reply");
        let parsed = Message::from_vec(&reply).expect("decoded reply");
        assert_eq!(parsed.id(), 0x4242);
        assert_eq!(parsed.response_code(), ResponseCode::ServFail);
        assert!(parsed.checking_disabled());
        assert_eq!(parsed.extensions().as_ref().map(Edns::max_payload), Some(4096));
    }

    #[test]
    fn answer_rejects_unsupported_edns_version() {
        let request = query_with_edns(1);
        let resolver =
            TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
        let reply = tokio_test::block_on(answer(&resolver, &request)).expect("reply");
        let parsed = Message::from_vec(&reply).expect("decoded reply");
        assert_eq!(u16::from(parsed.response_code()), 16);
        assert_eq!(parsed.extensions().as_ref().map(Edns::version), Some(0));
    }
}

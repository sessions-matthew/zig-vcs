// Included inside upstream endpoint.rs; the ABI stays confined to the transport wrapper.
#[ffi_export(executor=tokio_executor)]
pub async fn zig_vcs_endpoint_accept_timeout(
    ep: &repr_c::Box<Endpoint>, expected_alpn: slice::slice_ref<'_, u8>,
    out: &repr_c::Box<Connection>, timeout_ms: u64,
) -> EndpointResult {
    ffi_await!(async move {
        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), accept_conn(ep)).await {
            Ok(Ok((alpn, connection))) if alpn == expected_alpn.as_slice() => {
                out.connection.write().await.replace(connection); EndpointResult::Ok
            }
            Ok(_) => EndpointResult::AcceptFailed,
            Err(_) => EndpointResult::Timeout,
        }
    })
}

#[ffi_export(executor=tokio_executor)]
pub async fn zig_vcs_endpoint_connect_timeout(
    ep: &repr_c::Box<Endpoint>, alpn: slice::slice_ref<'_, u8>,
    address: &EndpointAddr, out: &repr_c::Box<Connection>, timeout_ms: u64,
) -> EndpointResult {
    ffi_await!(async move {
        let guard = ep.ep.read().await;
        let Some(endpoint) = guard.as_ref() else { return EndpointResult::ConnectError; };
        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), endpoint.connect(address.clone(), alpn.as_ref())).await {
            Ok(Ok(connection)) => { out.connection.write().await.replace(connection); EndpointResult::Ok }
            Ok(Err(_)) => EndpointResult::ConnectError,
            Err(_) => EndpointResult::Timeout,
        }
    })
}

#[ffi_export(executor=tokio_executor)]
pub async fn zig_vcs_accept_bi_timeout(
    conn: &repr_c::Box<Connection>,
    send: &mut repr_c::Box<SendStream>,
    recv: &mut repr_c::Box<RecvStream>,
    timeout_ms: u64,
) -> EndpointResult {
    ffi_await!(async move {
        let guard = conn.connection.read().await;
        let Some(connection) = guard.as_ref() else { return EndpointResult::AcceptBiFailed; };
        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), connection.accept_bi()).await {
            Ok(Ok((s, r))) => { send.stream.replace(s); recv.stream.replace(r); EndpointResult::Ok }
            Ok(Err(_)) => EndpointResult::AcceptBiFailed,
            Err(_) => EndpointResult::Timeout,
        }
    })
}

// TLS exporter binds application authentication to THIS QUIC session, including
// when a malicious endpoint forwards protocol messages between connections.
#[ffi_export(executor=tokio_executor)]
pub async fn zig_vcs_channel_binding(
    conn: &repr_c::Box<Connection>,
    mut output: slice::slice_mut<'_, u8>,
) -> EndpointResult {
    ffi_await!(async move {
        let guard = conn.connection.read().await;
        let Some(connection) = guard.as_ref() else { return EndpointResult::ReadError; };
        match connection.export_keying_material(&mut output, b"zig-vcs/p2p/auth/1", b"") {
            Ok(()) => EndpointResult::Ok,
            Err(_) => EndpointResult::ReadError,
        }
    })
}

#[ffi_export(executor=tokio_executor)]
pub async fn zig_vcs_wait_closed_timeout(
    conn: &repr_c::Box<Connection>, timeout_ms: u64,
) -> EndpointResult {
    ffi_await!(async move {
        let guard = conn.connection.read().await;
        let Some(connection) = guard.as_ref() else { return EndpointResult::ReadError; };
        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), connection.closed()).await {
            Ok(_) => EndpointResult::Ok,
            Err(_) => EndpointResult::Timeout,
        }
    })
}

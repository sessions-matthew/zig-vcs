#include "irohnet.h"
EndpointResult_t zig_vcs_endpoint_accept_timeout(Endpoint_t * const *ep,
    slice_ref_uint8_t alpn, Connection_t * const *out, uint64_t timeout_ms);
EndpointResult_t zig_vcs_endpoint_connect_timeout(Endpoint_t * const *ep,
    slice_ref_uint8_t alpn, EndpointAddr_t const *address, Connection_t * const *out, uint64_t timeout_ms);
EndpointResult_t zig_vcs_accept_bi_timeout(Connection_t * const *conn,
    SendStream_t **send, RecvStream_t **recv, uint64_t timeout_ms);
EndpointResult_t zig_vcs_channel_binding(Connection_t * const *conn,
    slice_mut_uint8_t output);
EndpointResult_t zig_vcs_wait_closed_timeout(Connection_t * const *conn, uint64_t timeout_ms);

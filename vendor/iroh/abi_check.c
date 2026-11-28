/* Compile-only checks for the small hand-written Zig 0.17 C ABI surface. */
#include "zig_vcs_iroh.h"
#include <stddef.h>
_Static_assert(ENDPOINT_RESULT_TIMEOUT == 11, "timeout ABI changed");
_Static_assert(DISCOVERY_CONFIG_D_N_S == 1, "discovery ABI changed");
_Static_assert(RELAY_MODE_DISABLED == 0, "relay ABI changed");
_Static_assert(sizeof(EndpointResult_t) == 1, "result ABI changed");
_Static_assert(sizeof(PublicKey_t) == 32, "key ABI changed");
_Static_assert(sizeof(EndpointAddr_t) == 32 + 6 * sizeof(void *), "address ABI changed");
_Static_assert(sizeof(EndpointConfig_t) == 5 * sizeof(void *), "config ABI changed");
_Static_assert(offsetof(EndpointConfig_t, alpn_protocols) == sizeof(void *), "config layout changed");
_Static_assert(sizeof(slice_ref_uint8_t) == 2 * sizeof(void *), "slice ABI changed");

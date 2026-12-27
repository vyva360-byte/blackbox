// SPDX-License-Identifier: Apache-2.0
//! BLACKBOX proxy crate: local LLM SSE reverse proxy, MCP stdio shim and
//! optional cloud approval bridge.

pub mod cloud;
pub mod error;
pub mod mcp;
pub mod proxy;
pub mod redact_stream;
pub mod sse;
pub mod state;

pub use cloud::{CloudConfig, CloudV2Client, CloudV2Config};
pub use error::ProxyError;
pub use mcp::{run_mcp_shim, McpShimOptions};
pub use proxy::proxy_router;
pub use state::{BusEvent, EventBus, ProxyState, ProxyStateInner, RuntimeOptions, Upstreams};

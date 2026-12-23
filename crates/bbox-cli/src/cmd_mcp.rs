// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use anyhow::{bail, Result};
use bbox_policy::PolicyConfig;
use bbox_proxy::{run_mcp_shim, McpShimOptions};

use crate::McpShimArgs;

pub async fn run(args: McpShimArgs) -> Result<i32> {
    if args.command.is_empty() {
        bail!("mcp-shim requires an MCP server command after `--`");
    }
    if let Some(budget) = args.budget {
        if !budget.is_finite() || budget < 0.0 {
            bail!("--budget must be a finite non-negative number");
        }
    }
    let policy_config = match &args.policy {
        Some(spec) => Some(
            PolicyConfig::load_spec(spec)
                .map_err(|e| anyhow::anyhow!("cannot load policy `{spec}`: {e}"))?
                .0,
        ),
        None => None, // the shim reads BBOX_POLICY_FILE or falls back to the balanced preset
    };
    let opts = McpShimOptions {
        command: args.command,
        policy_config,
        budget_override: args.budget,
        approval_timeout: args.timeout_secs.map(Duration::from_secs),
    };
    let code = run_mcp_shim(opts).await?;
    Ok(code)
}

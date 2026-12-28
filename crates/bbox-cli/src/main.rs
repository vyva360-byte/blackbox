// SPDX-License-Identifier: Apache-2.0
//! BLACKBOX (`bbox`) — single binary entrypoint.

mod cmd_cloud;
mod cmd_inspect;
mod cmd_mcp;
mod cmd_mock;
mod cmd_policy;
mod cmd_serve;
mod cmd_wrap;
mod helpers;
mod tty_prompt;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "bbox",
    version,
    about = "BLACKBOX — local-first flight recorder, policy firewall and atomic rollback for AI agents",
    long_about = "BLACKBOX records every LLM and MCP call an AI agent makes, redacts secrets before egress,\n\
blocks or pauses destructive actions, caps runaway spend and rewinds broken sessions atomically.\n\
Zero telemetry by default. Apache-2.0.",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Wrap an agent harness or any command with proxy, policy gates and workspace snapshots
    Wrap(WrapArgs),
    /// Run the local LLM proxy (with the embedded Web Inspector unless --no-ui)
    Proxy(ProxyArgs),
    /// Manage and verify the optional cloud control plane
    Cloud(CloudArgs),
    /// Show recent ledger events
    Log(LogArgs),
    /// Show workspace changes recorded in a session
    Diff(DiffArgs),
    /// Restore workspace files to their pre-session state (new files are moved to a trash folder)
    Rewind(RewindArgs),
    /// Manage policies: init, validate, test
    Policy(PolicyArgs),
    /// Run the embedded Local Web Inspector
    Ui(UiArgs),
    /// Check ledger health, hash chains and local egress
    Doctor(DoctorArgs),
    /// Export a session summary JSON (schema blackbox.session.v1)
    Export(ExportArgs),
    /// Decide a pending human-approval request
    Approve(ApproveArgs),
    /// MCP stdio proxy that gates, redacts and logs tool calls
    McpShim(McpShimArgs),
    /// Mock MCP stdio server (used by tests and demos)
    #[command(hide = true)]
    MockMcp,
    /// Mock CLI agent (used by end-to-end tests and demos)
    #[command(hide = true)]
    MockAgent(MockAgentArgs),
}

#[derive(Args, Debug, Clone)]
pub struct WrapArgs {
    /// Policy preset (observe, balanced, strict) or path to a blackbox.yaml file
    #[arg(long, default_value = "balanced")]
    pub policy: String,
    /// Hard session spend cap in USD (overrides policy budget.max_session_usd)
    #[arg(long, value_name = "USD")]
    pub budget: Option<f64>,
    /// Local proxy/Web Inspector port (0 picks a free port)
    #[arg(long, default_value_t = 4242)]
    pub port: u16,
    /// Do not serve the embedded Web Inspector (proxy routes only)
    #[arg(long)]
    pub no_ui: bool,
    /// Workspace directory to snapshot and guard (defaults to the current directory)
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Optional label stored as the session harness name
    #[arg(long)]
    pub session_name: Option<String>,
    /// Skip workspace snapshotting and rewind tracking
    #[arg(long)]
    pub no_snapshot: bool,
    /// Harness name or command to run, followed by its arguments
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        required = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<String>,
}

#[derive(Args, Debug, Clone)]
pub struct ProxyArgs {
    /// Address to bind (localhost only by default)
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port to listen on (0 picks a free port)
    #[arg(long, default_value_t = 4242)]
    pub port: u16,
    /// Policy preset (observe, balanced, strict) or path to a blackbox.yaml file
    #[arg(long, default_value = "balanced")]
    pub policy: String,
    /// Hard session spend cap in USD (overrides policy budget.max_session_usd)
    #[arg(long, value_name = "USD")]
    pub budget: Option<f64>,
    /// Optional session harness label
    #[arg(long, default_value = "proxy")]
    pub harness: String,
    /// Workspace directory (defaults to the current directory)
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Do not serve the embedded Web Inspector (proxy routes only)
    #[arg(long)]
    pub no_ui: bool,
    /// Start the server, run an internal /health check, print the result and exit
    #[arg(long)]
    pub dry_run_smoke: bool,
}

#[derive(Args, Debug, Clone)]
pub struct UiArgs {
    /// Address to bind (localhost only by default)
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port to listen on (0 picks a free port)
    #[arg(long, default_value_t = 4242)]
    pub port: u16,
    /// Policy preset or blackbox.yaml path (defaults to the session policy or balanced)
    #[arg(long)]
    pub policy: Option<String>,
    /// Hard session spend cap in USD
    #[arg(long, value_name = "USD")]
    pub budget: Option<f64>,
    /// Session id or `latest` to attach to (defaults to the latest session or a new one)
    #[arg(long)]
    pub session: Option<String>,
    /// Workspace directory for policy rules (defaults to the session cwd)
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Start the server, verify the embedded UI and API, print JSON and exit
    #[arg(long)]
    pub headless_smoke: bool,
}

#[derive(Args, Debug, Clone)]
pub struct LogArgs {
    /// Session id or `latest` (defaults to recent events across all sessions)
    #[arg(long)]
    pub session: Option<String>,
    /// Number of most recent events to show
    #[arg(long, default_value_t = 20)]
    pub last: usize,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct DiffArgs {
    /// Session id or `latest`
    #[arg(default_value = "latest")]
    pub session: String,
    /// Compare against the state as of this event sequence number
    #[arg(long)]
    pub step: Option<i64>,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct RewindArgs {
    /// Session id or `latest`
    #[arg(default_value = "latest")]
    pub session: String,
    /// Restore to the state as of this event sequence number
    #[arg(long)]
    pub step: Option<i64>,
    /// Show planned actions without changing any files
    #[arg(long)]
    pub dry_run: bool,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCmd,
}

#[derive(Subcommand, Debug, Clone)]
pub enum PolicyCmd {
    /// Write a starter blackbox.yaml from a built-in preset
    Init {
        /// Preset profile: observe, balanced, or strict
        #[arg(long, default_value = "balanced")]
        profile: String,
        /// Output file
        #[arg(short, long, default_value = "blackbox.yaml")]
        out: PathBuf,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Validate a blackbox.yaml policy file
    Validate {
        /// Policy file to validate
        #[arg(long)]
        file: PathBuf,
    },
    /// Evaluate a JSON fixture of tool calls against a policy file
    Test {
        /// Policy file
        #[arg(long)]
        file: PathBuf,
        /// Fixture JSON file
        #[arg(long)]
        fixture: PathBuf,
        /// Workspace root used for path rules (fixture workspace_root wins if set)
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Print JSON results
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug, Clone)]
pub struct CloudArgs {
    /// Pinned raw Ed25519 public key (base64, 32 bytes); defaults to BBOX_CLOUD_POLICY_PUBLIC_KEY
    #[arg(long, global = true)]
    pub public_key: Option<String>,
    #[command(subcommand)]
    pub command: CloudCmd,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CloudCmd {
    /// Signed policy bundle operations
    Policy {
        #[command(subcommand)]
        command: CloudPolicyCmd,
    },
    /// Sync a session (strict blackbox.sync.v2) and optionally its encrypted archive
    Sync(CloudSyncArgs),
    /// Re-upload a previously encrypted archive envelope
    Archive(CloudArchiveArgs),
    /// Reconcile local outbox state with the cloud and verify returned receipts
    Reconcile(CloudReconcileArgs),
}

#[derive(Subcommand, Debug, Clone)]
pub enum CloudPolicyCmd {
    /// Fetch and verify the latest org policy bundle
    Fetch(CloudPolicyFetchArgs),
}

#[derive(Args, Debug, Clone)]
pub struct CloudPolicyFetchArgs {
    /// Write the verified envelope + parsed policy to this file
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct CloudSyncArgs {
    /// Session id or `latest`
    #[arg(long, default_value = "latest")]
    pub session: String,
    /// blackbox.session.v1 export created with `bbox export --include-events` (required)
    #[arg(long, value_name = "FILE")]
    pub export: PathBuf,
    /// Also encrypt and upload the redacted session archive
    #[arg(long)]
    pub archive: bool,
    /// Rebuild the encrypted archive envelope with a fresh nonce
    #[arg(long)]
    pub refresh_archive: bool,
    /// Rebuild the strict v2 sync body from the current ledger
    #[arg(long)]
    pub refresh: bool,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CloudArchiveArgs {
    /// Session id or `latest`
    #[arg(long, default_value = "latest")]
    pub session: String,
    /// Upload URL override (normally read from the saved sync/reconcile response)
    #[arg(long)]
    pub upload_url: Option<String>,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CloudReconcileArgs {
    /// Session id or `latest`
    #[arg(long, default_value = "latest")]
    pub session: String,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct DoctorArgs {
    /// Print per-session hash chain verification results
    #[arg(long)]
    pub verify_chain: bool,
    /// Audit the zero-telemetry egress posture and local port bindings
    #[arg(long)]
    pub audit_egress: bool,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ExportArgs {
    /// Session id or `latest`
    #[arg(long, default_value = "latest")]
    pub session: String,
    /// Write JSON to this file instead of stdout
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Include the full event list in the export
    #[arg(long)]
    pub include_events: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ApproveArgs {
    /// Approval id (apr_...)
    pub id: String,
    /// Allow this single call
    #[arg(long)]
    pub allow_once: bool,
    /// Allow this rule for the rest of the session
    #[arg(long)]
    pub allow_session: bool,
    /// Deny the call
    #[arg(long)]
    pub deny: bool,
    /// Also halt the session (only with --deny)
    #[arg(long)]
    pub halt: bool,
    /// Actor name recorded in the ledger
    #[arg(long, default_value = "cli")]
    pub actor: String,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct McpShimArgs {
    /// Policy preset or blackbox.yaml path (defaults to BBOX_POLICY_FILE or balanced)
    #[arg(long)]
    pub policy: Option<String>,
    /// Hard session spend cap in USD (overrides policy)
    #[arg(long, value_name = "USD")]
    pub budget: Option<f64>,
    /// Approval timeout in seconds (overrides policy)
    #[arg(long)]
    pub timeout_secs: Option<u64>,
    /// MCP server command, placed after `--`
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

#[derive(Args, Debug, Clone)]
pub struct MockAgentArgs {
    /// Scenario: e2e (edit files + gated MCP calls) or edit (edit files only)
    #[arg(long, default_value = "e2e")]
    pub mode: String,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Wrap(args) => cmd_wrap::run(args).await,
        Commands::Proxy(args) => cmd_serve::run_proxy(args).await,
        Commands::Ui(args) => cmd_serve::run_ui(args).await,
        Commands::Log(args) => cmd_inspect::run_log(args),
        Commands::Diff(args) => cmd_inspect::run_diff(args),
        Commands::Rewind(args) => cmd_inspect::run_rewind(args),
        Commands::Policy(args) => cmd_policy::run(args),
        Commands::Cloud(args) => cmd_cloud::run(args).await,
        Commands::Doctor(args) => cmd_inspect::run_doctor(args),
        Commands::Export(args) => cmd_inspect::run_export(args),
        Commands::Approve(args) => cmd_inspect::run_approve(args),
        Commands::McpShim(args) => cmd_mcp::run(args).await,
        Commands::MockMcp => cmd_mock::run_mock_mcp(),
        Commands::MockAgent(args) => cmd_mock::run_mock_agent(args),
    };
    let exit_code = match code {
        Ok(code) => code,
        Err(err) => {
            eprintln!("bbox: error: {err:#}");
            1
        }
    };
    std::process::exit(exit_code);
}

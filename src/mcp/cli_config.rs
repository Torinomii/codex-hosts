use super::{
    ActivityResult, CallActivity, CallGates, NormalCallEvent, RemoteFailure, host_limits, ssh, tool,
};
use ssh::cli_config::{Plan, Report};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Params {
    /// Exactly one saved SSH device.
    pub(super) alias: String,
    /// 1–32 exact lines. Start with configure. Use ip vrouter NAME, snatrule/dnatrule,
    /// no snatrule/dnatrule id NUMBER, exit or end. Never include credentials or save.
    commands: Vec<String>,
    /// False previews syntax and modes offline. True runs the exact commands
    /// under the saved SSH target and jump hosts' call approval settings.
    #[serde(default)]
    apply: bool,
    connect_timeout_ms: Option<u64>,
    /// Shared deadline for opening the terminal and executing all steps.
    command_timeout_ms: Option<u64>,
}

pub(super) async fn execute(
    gates: &CallGates,
    params: Params,
    activity: &CallActivity,
) -> Result<Report, RemoteFailure> {
    tool::validate_alias(&params.alias)?;
    let plan = Plan::parse(params.commands)?;
    if !params.apply {
        return Ok(plan.preview(activity.event.id, &params.alias));
    }

    let plan = &plan;
    let alias = params.alias.as_str();
    run_device(
        gates,
        activity,
        alias,
        plan.commands(),
        (params.connect_timeout_ms, params.command_timeout_ms),
        Duration::MAX,
        |chain, budget| async move {
            plan.run(chain.target_handle(), alias, activity.event.id, budget)
                .await
        },
    )
    .await
}

pub(super) async fn run_device<T, F: Future<Output = Result<T, RemoteFailure>> + Send>(
    gates: &CallGates,
    activity: &CallActivity,
    alias: &str,
    commands: &[String],
    (connect_timeout_ms, command_timeout_ms): (Option<u64>, Option<u64>),
    cap: Duration,
    operation: impl Fn(Arc<ssh::ConnectedChain>, Duration) -> F,
) -> Result<T, RemoteFailure> {
    // Use the saved host snapshot and the same immutable command list throughout.
    let (store, host) = tool::load_host(alias).await?;
    let host = &host;
    tool::validate_profile(host)?;
    let review = crate::approval::Review::cli_config(host, &store.hosts, commands)?;
    let approved = activity.authorize(review).await?;
    let _guard = gates
        .single_host(host, &store.hosts, host.advanced.max_channels() as u32)
        .await;
    activity.running();
    let mut limits = host_limits(host, connect_timeout_ms, command_timeout_ms, approved);
    if !host.advanced.network_device {
        // Preserve the isolated per-call transport for unmarked hosts.
        limits.retain_sessions = false;
        limits.keepalive = true;
    }
    let mut chain = Some(Arc::new(
        Box::pin(ssh::open_chain(host, &store.hosts, limits)).await?,
    ));
    let budget = limits
        .command_timeout
        .unwrap_or(super::DEFAULT_COMMAND_TIMEOUT)
        .min(cap);
    let deadline = Instant::now() + budget;
    run_phase(
        host,
        &store.hosts,
        &mut limits,
        &mut chain,
        deadline,
        false,
        operation,
    )
    .await
}

pub(super) async fn run_device_two_phase<
    F1: Future<Output = Result<(), RemoteFailure>> + Send,
    F2: Future<Output = Result<(), RemoteFailure>> + Send,
>(
    gates: &CallGates,
    activity: &CallActivity,
    alias: &str,
    commands: &[String],
    cap: Duration,
    phase1: impl Fn(Arc<ssh::ConnectedChain>, Duration) -> F1,
    phase2: impl Fn(Arc<ssh::ConnectedChain>, Duration) -> F2,
) -> Result<(), RemoteFailure> {
    let (store, host) = tool::load_host(alias).await?;
    let host = &host;
    tool::validate_profile(host)?;
    let review = crate::approval::Review::cli_config(host, &store.hosts, commands)?;
    let approved = activity.authorize(review).await?;
    let _guard = gates
        .single_host(host, &store.hosts, host.advanced.max_channels() as u32)
        .await;
    activity.running();
    let mut limits = host_limits(host, None, None, approved);
    if !host.advanced.network_device {
        limits.retain_sessions = false;
        limits.keepalive = true;
    }
    let mut chain = Some(Arc::new(
        Box::pin(ssh::open_chain(host, &store.hosts, limits)).await?,
    ));
    let budget = limits
        .command_timeout
        .unwrap_or(super::DEFAULT_COMMAND_TIMEOUT)
        .min(cap);
    let deadline = Instant::now() + budget;
    run_phase(
        host,
        &store.hosts,
        &mut limits,
        &mut chain,
        deadline,
        false,
        phase1,
    )
    .await?;
    // Phase 1 already opened and closed a PTY on `chain`, so a single-shell
    // firewall may reject phase 2's fresh PTY even on a newly opened transport.
    run_phase(
        host,
        &store.hosts,
        &mut limits,
        &mut chain,
        deadline,
        true,
        phase2,
    )
    .await
}

async fn run_phase<T, F: Future<Output = Result<T, RemoteFailure>> + Send>(
    host: &crate::model::HostProfile,
    hosts: &[crate::model::HostProfile],
    limits: &mut ssh::OperationLimits,
    chain_slot: &mut Option<Arc<ssh::ConnectedChain>>,
    deadline: Instant,
    allow_fresh_reopen: bool,
    operation: impl Fn(Arc<ssh::ConnectedChain>, Duration) -> F,
) -> Result<T, RemoteFailure> {
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let elapsed = || RemoteFailure::new("COMMAND_TIMEOUT", "The device terminal deadline expired.");
    let mut retried = false;
    loop {
        let chain = match chain_slot.as_ref() {
            Some(chain) => Arc::clone(chain),
            None => {
                limits.command_timeout = Some(remaining());
                let opened = Arc::new(
                    timeout_at(deadline, Box::pin(ssh::open_chain(host, hosts, *limits)))
                        .await
                        .map_err(|_| elapsed())??,
                );
                *chain_slot = Some(Arc::clone(&opened));
                opened
            }
        };
        if host.advanced.network_device {
            let closed = timeout(
                remaining().min(Duration::from_secs(2)),
                chain.close_device_terminal(),
            )
            .await
            .map_err(|_| {
                RemoteFailure::new("CLI_CLOSE_FAILED", "The previous terminal did not close.")
            })
            .and_then(std::convert::identity);
            if let Err(error) = closed {
                chain.evict_target();
                *chain_slot = None;
                return Err(error);
            }
        }
        let budget = remaining();
        let result = if budget.is_zero() {
            Err(elapsed())
        } else {
            operation(Arc::clone(&chain), budget).await
        };
        if result.is_err() || chain.target_handle().is_closed() {
            chain.evict_target();
        }
        // A rejected shell, an incomplete reply or a sent command must never be replayed.
        let reason = result
            .as_ref()
            .err()
            .and_then(|error| error.cli_reconnect.as_deref());
        let reused = chain.reused_target();
        if retried
            || (!reused && !allow_fresh_reopen)
            || !matches!(reason, Some(ssh::CliReconnect::ShellClosedBeforeQuery))
        {
            return result;
        }
        // Release the evicted transport before opening the replacement VTY.
        drop(chain);
        *chain_slot = None;
        retried = true;
    }
}

impl ActivityResult for Report {
    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
        event.detail = Some(if self.status == "preview" {
            "preview".to_owned()
        } else {
            format!("{0}/{0}", self.progress.completed)
        });
    }

    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({ "preview": self.status == "preview", "completed": self.progress.completed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn cli_config_preview_is_offline_by_default_even_for_an_unknown_alias() {
        let params = serde_json::from_value(json!({
            "alias": "offline-fixture",
            "commands": ["configure", "ip vrouter \"test router\"", "end"]
        }))
        .unwrap();
        let activity = CallActivity::new("exec_cli_config", ["offline-fixture"], "configure");
        let outcome = execute(&CallGates::new(), params, &activity).await;
        let result = activity.finish(outcome).structured_content.unwrap();
        assert_eq!(result["status"], "preview");
        assert_eq!(result["completed"], 0);
        assert_eq!(result["total"], 3);
        assert_eq!(
            result["expected_modes"],
            json!(["config", "vrouter", "exec"])
        );
        assert_eq!(result["plan_sha256"].as_str().unwrap().len(), 64);
        assert!(!result.to_string().contains("test router"));
    }

    #[tokio::test]
    async fn cli_config_refuses_invalid_plans_before_approval_or_loading_the_store() {
        for rejected in [
            "save",
            "write memory",
            "commit",
            "reload",
            "end\nsave",
            "show configuration running",
            "no snatrule",
            "no dnatrule id 0",
            "no dnatrule id 1 2",
            "dnatrule from \"open",
            "snatrule from a;save",
            "snatrule from a\rend",
            "snatrule from a?",
            "snatrule from a|save",
            "snatrule from a\tb",
            "dnatrule from \"a\"b",
            "snatrule password abc",
            "snatrule from a\u{1b}",
        ] {
            let params = serde_json::from_value(json!({
                "alias": "offline-fixture", "apply": true,
                "commands": ["configure", "ip vrouter lab", rejected]
            }))
            .unwrap();
            let activity = CallActivity::new("exec_cli_config", ["offline-fixture"], "configure");
            let error = execute(&CallGates::new(), params, &activity)
                .await
                .unwrap_err();
            assert_eq!(error.code, "INVALID_CLI_PLAN", "{rejected:?}");
        }
        for commands in [
            vec![],
            vec!["configure"; 33],
            vec!["configure", "dnatrule from x"],
            vec!["configure", "end", "configure"],
        ] {
            assert!(Plan::parse(commands.into_iter().map(String::from).collect()).is_err());
        }
        for name in [
            "stdin",
            "aliases",
            "continue_on_error",
            "retry",
            "approved",
            "save",
            "ssh_cli",
        ] {
            assert!(
                serde_json::from_value::<Params>(
                    json!({"alias":"offline", "commands":["configure"], name: true})
                )
                .is_err()
            );
        }
        assert_eq!(
            ssh::validate_cli_query("configure").unwrap_err().code,
            "INVALID_CLI_QUERY"
        );
    }
}

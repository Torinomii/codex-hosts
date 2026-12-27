use super::{
    ActivityResult, CallActivity, CallGates, NormalCallEvent, RemoteFailure, cli_config, tool,
};
use crate::ssh::HelpTopic;
use crate::ssh::cli_vpn::{ClearTopic, TIMEOUT, Target, Topic};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct HelpParams {
    pub(super) alias: String,
    /// Fixed execution-mode help or a VPN topic in global configuration mode.
    /// clear_isakmp_sa_after_ip uses only 192.0.2.1 and accepts no target.
    topic: HelpTopic,
    /// The default only renders the fixed keystrokes locally.
    #[serde(default)]
    request: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ClearParams {
    pub(super) alias: String,
    /// Only clear_isakmp_sa, clear_ipsec_sa and clear_session_id accept a target.
    topic: ClearTopic,
    /// One IPv4 peer or a positive 32-bit decimal ID. Explicit 0x hexadecimal is SA-only.
    target: String,
    /// Default false. Inspect the preview and verify firmware syntax before applying.
    #[serde(default)]
    apply: bool,
    /// Set only after checking the firmware's help for the exact target form.
    #[serde(default)]
    syntax_verified: bool,
}

#[derive(Serialize, Debug)]
pub(super) struct Report {
    status: &'static str,
    topic: HelpTopic,
    alias: String,
    /// The question mark is a help key, never followed by a line terminator.
    help_keys: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hints: Vec<String>,
}

impl ActivityResult for Report {
    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
        event.detail = Some(self.status.into());
    }

    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({"topic":self.topic, "preview":self.status == "preview"})
    }
}

pub(super) async fn help(
    gates: &CallGates,
    params: HelpParams,
    activity: &CallActivity,
) -> Result<Report, RemoteFailure> {
    tool::validate_alias(&params.alias)?;
    let mut result = Report {
        status: "preview",
        topic: params.topic,
        alias: params.alias,
        help_keys: params.topic.keys(),
        candidate: None,
        hints: vec![],
    };
    if params.request {
        let lines = params.topic.review();
        result.hints = cli_config::run_device(
            gates,
            activity,
            &result.alias,
            &lines,
            (None, None),
            TIMEOUT,
            |chain, budget| async move {
                tokio::time::timeout(budget, params.topic.read_help(chain.target_handle()))
                    .await
                    .map_err(|_| {
                        RemoteFailure::new(
                            "COMMAND_TIMEOUT",
                            "Timed out reading help. No help text was submitted as a command.",
                        )
                    })?
            },
        )
        .await?;
        result.status = "ok";
    }
    Ok(result)
}

pub(super) async fn clear(
    gates: &CallGates,
    params: ClearParams,
    activity: &CallActivity,
) -> Result<Report, RemoteFailure> {
    tool::validate_alias(&params.alias)?;
    let topic = Topic::from(params.topic);
    let target = Target::new(topic, params.target)?;
    let mut result = Report {
        status: "preview",
        topic: HelpTopic::Config(topic),
        alias: params.alias,
        help_keys: topic.help(),
        candidate: Some(target.command()),
        hints: vec![],
    };
    if !params.apply {
        return Ok(result);
    }
    if !params.syntax_verified {
        return Err(RemoteFailure::new(
            "CLI_SYNTAX_UNVERIFIED",
            "Verify the exact target form using firmware help first. No connection was opened.",
        ));
    }
    let lines = [
        "configure".into(),
        result.help_keys.clone(),
        "configure".into(),
        target.command(),
    ];
    let target = &target;
    cli_config::run_device_two_phase(
        gates,
        activity,
        &result.alias,
        &lines,
        TIMEOUT,
        |chain, budget| async move {
            tokio::time::timeout(budget, target.verify_help(chain.target_handle()))
                .await
                .map_err(|_| {
                    RemoteFailure::new(
                        "COMMAND_TIMEOUT",
                        "The operation timed out. Check state read-only and never automatically replay.",
                    )
                })?
        },
        |chain, budget| async move {
            tokio::time::timeout(budget, target.apply_verified(chain.target_handle()))
                .await
                .map_err(|_| {
                    RemoteFailure::new(
                        "COMMAND_TIMEOUT",
                        "The operation timed out. Check state read-only and never automatically replay.",
                    )
                })?
        },
    )
    .await?;
    result.status = "ok";
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn after_ip_is_fixed_preview_only_by_default_and_cannot_take_arguments() {
        let input =
            serde_json::json!({"alias":"offline-fixture","topic":"clear_isakmp_sa_after_ip"});
        let params: HelpParams = serde_json::from_value(input.clone()).unwrap();
        assert!(!params.request);
        assert_eq!(
            params.topic.review(),
            ["configure", "clear isakmp sa 192.0.2.1 ?"]
        );
        let activity = CallActivity::new("ssh_cli_help", ["offline-fixture"], "help");
        let report = help(&CallGates::new(), params, &activity).await.unwrap();
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::json!({
                "alias":"offline-fixture", "topic":"clear_isakmp_sa_after_ip",
                "status":"preview", "help_keys":"clear isakmp sa 192.0.2.1 ?"
            })
        );
        for key in [
            "target",
            "port",
            "suffix",
            "command",
            "apply",
            "syntax_verified",
        ] {
            let mut attempt = input.clone();
            attempt[key] = serde_json::json!("192.0.2.2");
            assert!(serde_json::from_value::<HelpParams>(attempt).is_err());
        }
        for name in [
            "clear_isakmp_sa_after_ip ?",
            "clear_isakmp_sa_after_ip\r",
            "clear isakmp sa 192.0.2.2 ?",
            "clear_isakmp_sa_after_ip_port",
        ] {
            let mut attempt = input.clone();
            attempt["topic"] = serde_json::json!(name);
            assert!(serde_json::from_value::<HelpParams>(attempt).is_err());
        }
    }

    #[test]
    fn clear_schema_and_parser_only_offer_targeted_operations() {
        let schema = serde_json::to_value(schemars::schema_for!(ClearParams))
            .unwrap()
            .to_string();
        for (name, supported) in [
            ("clear_isakmp_sa", true),
            ("clear_isakmp_sa_after_ip", false),
            ("clear_ipsec_sa", true),
            ("clear_session_id", true),
            ("show_session", false),
            ("show_session_id", false),
            ("clear_session", false),
        ] {
            let params = serde_json::json!({"alias": "lab", "topic": name, "target": "1"});
            assert_eq!(
                serde_json::from_value::<ClearParams>(params).is_ok(),
                supported
            );
            assert_eq!(schema.contains(&format!("\"{name}\"")), supported);
        }
        let err = Target::new(Topic::ClearIpsecSa, "0x".into()).err().unwrap();
        assert!(err.message.contains("0x"));
    }
}

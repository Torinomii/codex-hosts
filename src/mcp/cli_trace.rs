//! No raw commands, filter mutations, log reads or trace-start switch.
use super::{
    ActivityResult, CallActivity, CallGates, NormalCallEvent, RemoteFailure, cli_config,
    ssh::cli_trace, tool,
};
use serde::{Deserialize, Serialize};
use std::{net::Ipv4Addr, time::Duration};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Proto {
    Udp,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Params {
    pub(super) alias: String,
    /// A single unicast IPv4 source. No networks or ranges.
    src_ip: Ipv4Addr,
    /// A single different unicast IPv4 destination.
    dst_ip: Ipv4Addr,
    /// Only the UDP destination ports 500 and 4500 are supported.
    dst_port: u16,
    proto: Proto,
    /// False previews offline. True only checks show debug and show dp filter.
    #[serde(default)]
    verify: bool,
}

impl Params {
    fn validate(&self) -> Result<(), RemoteFailure> {
        tool::validate_alias(&self.alias)?;
        if self.src_ip == self.dst_ip
            || !matches!(self.dst_port, 500 | 4500)
            || [self.src_ip, self.dst_ip]
                .iter()
                .any(|ip| !(1..224).contains(&ip.octets()[0]) || ip.is_loopback())
        {
            return Err(RemoteFailure::new(
                "INVALID_TRACE_FILTER",
                "Use one distinct unicast IPv4 source and destination and UDP destination port 500 or 4500.",
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub(super) struct Report {
    status: &'static str,
    checks: [String; 2],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: Proto,
    dst_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    debug_empty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    filters_empty: Option<bool>,
    can_start: bool,
    can_recover: bool,
    cleanup_verified: bool,
    reason: &'static str,
}

impl ActivityResult for Report {
    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
        event.detail = Some(self.status.into());
    }
    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({"preview":self.status=="preview"})
    }
}

pub(super) async fn check(
    gates: &CallGates,
    params: Params,
    activity: &CallActivity,
) -> Result<Report, RemoteFailure> {
    params.validate()?;
    let checks = cli_trace::review();
    let mut result = Report {
        status: "preview",
        checks,
        src_ip: params.src_ip,
        dst_ip: params.dst_ip,
        dst_port: params.dst_port,
        proto: params.proto,
        debug_empty: None,
        filters_empty: None,
        can_start: false,
        can_recover: false,
        cleanup_verified: false,
        reason: "Readback only. No timed stop or filter removal. Exclusive ownership, payload-free output and guaranteed expiry are not established.",
    };
    if params.verify {
        let (debug, filters) = cli_config::run_device(
            gates,
            activity,
            &params.alias,
            &result.checks,
            (None, None),
            Duration::from_secs(15),
            |chain, budget| async move {
                tokio::time::timeout(budget, cli_trace::baseline(chain.target_handle()))
                    .await
                    .map_err(|_| {
                        RemoteFailure::new(
                            "CLI_TRACE_INCOMPLETE",
                            "Status verification timed out. Cleanup is unverified. Tracing may still be active. Do not replay.",
                        )
                    })?
                    .map_err(|mut error| {
                        error.message = format!(
                            "{} Cleanup is unverified. Tracing may still be active. Do not replay.",
                            error.message
                        )
                        .into();
                        error
                    })
            },
        )
        .await?;
        result.debug_empty = Some(debug);
        result.filters_empty = Some(filters);
        result.status = "checked";
        if !debug || !filters {
            result.reason = "Existing diagnostic state or an unrecognized response. Do not start or remove anything.";
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn strict_tuple_and_preview_never_admit_trace_or_raw_commands() {
        let base = json!({
            "alias":"offline-fixture","src_ip":"192.0.2.1","dst_ip":"198.51.100.2",
            "proto":"udp","dst_port":4500,
        });
        let mut valid = base.clone();
        for port in [500, 4500] {
            valid["dst_port"] = json!(port);
            let params: Params = serde_json::from_value(valid.clone()).unwrap();
            let activity = CallActivity::new("ssh_cli_trace_check", ["offline-fixture"], "check");
            let report = check(&CallGates::new(), params, &activity).await.unwrap();
            assert_eq!(report.status, "preview");
            assert_eq!(report.checks, ["show debug", "show dp filter"]);
            assert!(!report.can_start);
            assert!(!report.can_recover && !report.cleanup_verified);
            assert_eq!(report.filters_empty, None);
            assert_eq!(report.debug_empty, None);
            assert_eq!(report.audit_metrics(), json!({"preview":true}));
        }
        for (key, value) in [
            ("src_ip", json!("0.0.0.0")),
            ("src_ip", json!("*")),
            ("src_ip", json!("192.0.2.1/32")),
            ("dst_ip", json!("224.1.1.1")),
            ("dst_ip", json!("192.0.2.1")),
            ("dst_ip", json!("::1")),
            ("dst_ip", json!("127.0.0.1")),
            ("dst_ip", json!("198.51.100.2\nsave")),
            ("proto", json!("tcp")),
            ("proto", json!(17)),
            ("dst_port", json!("500-4500")),
            ("dst_port", json!(0)),
            ("dst_port", json!(501)),
            ("dst_port", json!([500, 4500])),
            ("apply", json!(true)),
            ("enabled", json!(true)),
            ("approved", json!(true)),
            ("command", json!("debug dp basic")),
            ("filter_id", json!(7)),
        ] {
            let mut invalid = base.clone();
            invalid[key] = value;
            assert!(
                !serde_json::from_value::<Params>(invalid).is_ok_and(|p| p.validate().is_ok()),
                "{key}"
            );
        }
    }
}

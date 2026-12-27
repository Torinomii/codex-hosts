use crate::model::{HostProfile, Protocol};
use crate::ssh::{self, OperationLimits, RemoteFailure, RemoteManyResult, RemoteResult};
use crate::telnet;
use ssh::device::{self, Request};

pub(crate) mod probes;

pub async fn execute_sudo_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    program: &str,
    args: &[String],
    user: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    ssh::execute_sudo_async(profile, hosts, program, args, user, limits).await
}

pub async fn execute_su_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    program: &str,
    args: &[String],
    user: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    ssh::execute_su_async(profile, hosts, program, args, user, limits).await
}

pub async fn probe_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    if profile.advanced.network_device {
        return device::one(profile, hosts, Request::Probe, limits).await;
    }
    execute_with_input_async(profile, hosts, "hostname", None, limits).await
}

pub(crate) fn probe_review(hosts: &[HostProfile]) -> &'static str {
    if hosts.iter().all(|host| host.advanced.network_device) {
        "[Device CLI prompt only]"
    } else if hosts.iter().any(|host| host.advanced.network_device) {
        "hostname (network devices only check their CLI prompt)"
    } else {
        "hostname"
    }
}

pub async fn execute_with_input_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    command: &str,
    stdin: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    ssh::validate_stdin(stdin)?;
    if profile.advanced.network_device {
        device::validate(command, stdin)?;
        return device::one(profile, hosts, Request::Exec(command), limits).await;
    }
    match profile.protocol {
        Protocol::Ssh => {
            ssh::execute_with_input_async(profile, hosts, command, stdin, limits).await
        }
        Protocol::Telnet if stdin.is_some() => Err(RemoteFailure::new(
            "STDIN_UNSUPPORTED",
            "Optional stdin requires an SSH host; Telnet has no separate command input channel.",
        )),
        Protocol::Telnet => telnet::execute_bounded(profile, command, limits).await,
    }
}

pub async fn execute_many_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    commands: &[String],
    max_concurrency: usize,
    limits: OperationLimits,
) -> Result<RemoteManyResult, RemoteFailure> {
    if profile.advanced.network_device {
        return device::execute(profile, hosts, Request::Many(commands), limits).await;
    }
    match profile.protocol {
        Protocol::Ssh => {
            ssh::execute_many_bounded(profile, hosts, commands, max_concurrency, limits).await
        }
        Protocol::Telnet => Err(RemoteFailure::new(
            "SSH_REQUIRED",
            "exec_many is available only for SSH hosts.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provided_telnet_input_fails_before_credentials_or_network() {
        let host = HostProfile {
            protocol: Protocol::Telnet,
            ..Default::default()
        };
        for input in ["", "data"] {
            let error = ssh::runtime()
                .block_on(execute_with_input_async(
                    &host,
                    &[],
                    "cat",
                    Some(input),
                    OperationLimits::default(),
                ))
                .unwrap_err();
            assert_eq!(error.code, "STDIN_UNSUPPORTED");
        }
    }
}

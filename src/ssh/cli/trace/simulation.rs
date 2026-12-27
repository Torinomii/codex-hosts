//! Synthetic acceptance cases for a future firmware adapter. This model has
//! exclusive lease and metadata-only primitives. An SSH prompt proves neither.
//! These types have no SSH transport, arbitrary text input or payload channel.
use super::{Check, parse};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tokio::time::{Duration, Instant, sleep_until};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Udp {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    destination_port: u16,
}

const FLOW: Udp = Udp {
    source: Ipv4Addr::new(192, 0, 2, 4),
    destination: Ipv4Addr::new(198, 51, 100, 8),
    destination_port: 4500,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Filter {
    id: u32,
    generation: u64,
    flow: Udp,
}

#[derive(Default)]
struct Lab {
    filter: Option<Filter>,
    basic_owner: Option<u64>,
    unavailable: bool,
    fail_remove: bool,
    lost_stop_ack: bool,
    lost_readback: bool,
    writes: Vec<String>,
}

impl Lab {
    fn idle(&self) -> bool {
        !self.unavailable && self.basic_owner.is_none() && self.filter.is_none()
    }

    fn install(&mut self, assigned: Filter) -> Option<Filter> {
        if !self.idle() || assigned.id == 0 || assigned.generation == 0 {
            return None;
        }
        self.writes.push("install exact UDP filter".into());
        self.filter = Some(assigned);
        self.filter
    }

    // Compare the entire readback, including the actual ID and lease. A
    // filter which someone else changed cannot be safely claimed or removed.
    fn start(&mut self, lease: Filter, headers_only: bool) -> bool {
        if !headers_only
            || self.unavailable
            || self.basic_owner.is_some()
            || self.filter != Some(lease)
            || lease.flow != FLOW
        {
            return false;
        }
        self.writes.push("debug dp basic".into());
        self.basic_owner = Some(lease.generation);
        true
    }

    fn recover(&mut self, lease: Filter) -> bool {
        if self.unavailable || self.filter != Some(lease) {
            return false;
        }
        if let Some(owner) = self.basic_owner {
            if owner != lease.generation {
                return false;
            }
            self.writes.push("undebug dp basic".into());
            self.basic_owner = None;
            if self.lost_stop_ack {
                // The simulator applied the stop, but its caller cannot tell.
                return false;
            }
        }
        if self.basic_owner.is_some() || self.filter != Some(lease) {
            return false;
        }
        self.writes
            .push(format!("undebug dp filter id {}", lease.id));
        if !self.fail_remove {
            self.filter = None;
        }
        !self.lost_readback && self.idle()
    }
}

fn assigned() -> Filter {
    Filter {
        id: 73,
        generation: 5,
        flow: FLOW,
    }
}

#[test]
fn trailing_crlf_and_bounded_notifications_preserve_the_trace_prompt() {
    let notice = "2026-12-14 17:55:31, Event WARNING@MGMT: signed in\r\n";
    for count in [0, 8, 9] {
        let events = notice.repeat(count);
        let text = format!("{events}lab# show debug\r\nlab# \r\n{events}");
        assert!(super::prompt_received(text.as_bytes(), "lab#").unwrap());
        let result = parse(Check::Debug, "lab#", text.as_bytes());
        if count <= 8 {
            assert!(result.unwrap());
        } else {
            assert_eq!(result.unwrap_err().code, "CLI_TRACE_INCOMPLETE");
        }
    }
}

#[test]
fn truncated_unsupported_and_foreign_status_are_never_an_empty_baseline() {
    for bytes in [
        "show debug\r\n",
        "show debug\r\nlab",
        "lab# ",
        "show debug\r\nother# ",
        "show debug\r\n% invalid input\r\nlab# ",
        "show debug\r\nlab#\r\nlab# ",
    ] {
        assert!(parse(Check::Debug, "lab#", bytes.as_bytes()).is_err());
    }
    for bytes in [
        "show dp filter\r\n---\r\n===\r\n",
        "show dp filter\r\nlab# ",
        "show dp filter\r\n---\r\nlab# ",
        "show dp filter\r\n===\r\nlab# ",
    ] {
        assert!(parse(Check::Filters, "lab#", bytes.as_bytes()).is_err());
    }
    let mut lab = Lab {
        basic_owner: Some(8),
        ..Default::default()
    };
    assert!(lab.install(assigned()).is_none());
    lab.basic_owner = None;
    lab.filter = Some(Filter {
        id: 22,
        ..assigned()
    });
    assert!(lab.install(assigned()).is_none());
    assert!(lab.writes.is_empty());
}

#[test]
fn changed_filter_owner_or_output_contract_blocks_start_and_foreign_cleanup() {
    for changed in [
        Filter {
            id: 74,
            ..assigned()
        },
        Filter {
            generation: 6,
            ..assigned()
        },
        Filter {
            flow: Udp {
                source: FLOW.destination,
                ..FLOW
            },
            ..assigned()
        },
        Filter {
            flow: Udp {
                destination: FLOW.source,
                ..FLOW
            },
            ..assigned()
        },
        Filter {
            flow: Udp {
                destination_port: 500,
                ..FLOW
            },
            ..assigned()
        },
    ] {
        let mut lab = Lab::default();
        let lease = lab.install(assigned()).unwrap();
        assert!(!lab.start(lease, false));
        lab.filter = Some(changed);
        assert!(!lab.start(lease, true));
        assert!(!lab.recover(lease));
        assert_eq!(lab.writes.len(), 1);
    }
}

#[tokio::test]
async fn deadline_survives_observer_cancellation_and_recovers_only_its_assigned_id() {
    let shared = Arc::new(Mutex::new(Lab::default()));
    let lease = shared.lock().unwrap().install(assigned()).unwrap();
    let deadline = Instant::now() + Duration::from_millis(50);
    let watchdog = tokio::spawn({
        let shared = Arc::clone(&shared);
        async move {
            sleep_until(deadline).await;
            shared.lock().unwrap().recover(lease)
        }
    });
    assert!(shared.lock().unwrap().start(lease, true));
    let observer = tokio::spawn(std::future::pending::<()>());
    observer.abort();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), watchdog)
            .await
            .unwrap()
            .unwrap()
    );
    let mut lab = shared.lock().unwrap();
    assert!(lab.idle());
    assert!(!lab.recover(lease));
    assert_eq!(
        lab.writes,
        [
            "install exact UDP filter",
            "debug dp basic",
            "undebug dp basic",
            "undebug dp filter id 73"
        ]
    );
}

#[test]
fn disconnected_or_unconfirmed_removal_never_reports_success_or_retries() {
    let mut lab = Lab::default();
    let lease = lab.install(assigned()).unwrap();
    assert!(lab.start(lease, true));
    lab.unavailable = true;
    assert!(!lab.recover(lease));
    assert_eq!(lab.writes.len(), 2);
    lab.unavailable = false;
    lab.basic_owner = Some(99);
    assert!(!lab.recover(lease));
    assert_eq!(lab.writes.len(), 2);
    lab.basic_owner = Some(lease.generation);
    lab.fail_remove = true;
    assert!(!lab.recover(lease));
    assert_eq!(lab.filter, Some(lease));
    assert_eq!(lab.writes.len(), 4);
}

#[tokio::test]
async fn incomplete_shutdown_or_final_readback_never_claims_recovery() {
    for lost_stop_ack in [true, false] {
        let mut lab = Lab {
            lost_stop_ack,
            lost_readback: !lost_stop_ack,
            ..Lab::default()
        };
        let lease = lab.install(assigned()).unwrap();
        assert!(lab.start(lease, true));
        assert!(!lab.recover(lease));
        assert_eq!(lab.filter.is_some(), lost_stop_ack);
        assert_eq!(lab.writes.len(), if lost_stop_ack { 3 } else { 4 });
        assert_eq!(lab.basic_owner, None);
    }
    let mut lab = Lab::default();
    let lease = lab.install(assigned()).unwrap();
    assert!(lab.start(lease, true));
    let timed = tokio::time::timeout(Duration::from_millis(5), async {
        std::future::pending::<()>().await;
        lab.recover(lease)
    })
    .await;
    assert!(timed.is_err());
    assert!(!lab.idle());
    assert_eq!(lab.writes.len(), 2);
}

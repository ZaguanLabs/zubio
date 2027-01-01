//! Bounded HTTP-only member groups. No recursive groups or implicit discovery.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BalancePolicy {
    #[default]
    RoundRobin,
    LeastConnections,
}

impl BalancePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::LeastConnections => "least_connections",
        }
    }
}

#[derive(Debug)]
pub struct Balancer {
    pub name: String,
    pub policy: BalancePolicy,
    pub members: Vec<BalancerMember>,
    pub failure_statuses: Vec<u16>,
    pub retry_seconds: u32,
    pub passive_fails: u16,
    pub slowstart_seconds: u32,
    pub preserve_state_on_reload: bool,
    pub health: Option<HealthCheck>,
}

#[derive(Debug)]
pub struct BalancerMember {
    pub upstream: String,
    pub weight: u16,
    pub backup: bool,
}

#[derive(Clone, Debug)]
pub struct HealthCheck {
    pub path: String,
    pub method: HealthMethod,
    pub interval_seconds: u32,
    pub fast_interval_seconds: Option<u32>,
    pub timeout_seconds: u32,
    pub passes: u16,
    pub fails: u16,
    pub drain_status: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default)]
pub enum HealthMethod {
    #[default]
    Head,
    Get,
}

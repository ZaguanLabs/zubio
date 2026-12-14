//! Bounded HTTP-only member groups. No recursive groups or implicit discovery.

#[derive(Debug)]
pub struct Balancer {
    pub name: String,
    pub members: Vec<BalancerMember>,
    pub failure_statuses: Vec<u16>,
    pub retry_seconds: u32,
    pub passive_fails: u16,
    pub health: Option<HealthCheck>,
}

#[derive(Debug)]
pub struct BalancerMember {
    pub upstream: String,
    pub weight: u16,
}

#[derive(Clone, Debug)]
pub struct HealthCheck {
    pub path: String,
    pub method: HealthMethod,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    pub passes: u16,
    pub fails: u16,
}

#[derive(Clone, Copy, Debug, Default)]
pub enum HealthMethod {
    #[default]
    Head,
    Get,
}

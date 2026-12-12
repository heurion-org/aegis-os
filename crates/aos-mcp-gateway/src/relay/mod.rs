#[cfg(test)]
mod tests;

pub use aos_relay::*;

impl From<crate::paas::PlanTier> for RelayPlanTier {
    fn from(tier: crate::paas::PlanTier) -> Self {
        match tier {
            crate::paas::PlanTier::Community => Self::Community,
            crate::paas::PlanTier::Pro => Self::Pro,
            crate::paas::PlanTier::Team => Self::Team,
            crate::paas::PlanTier::Enterprise => Self::Enterprise,
        }
    }
}

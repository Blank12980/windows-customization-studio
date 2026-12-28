//! Счётчик доступности профилей VPN (circuit breaker с экспоненциальной паузой)
//! и выбор лучшего рабочего сервера по пингу.

use super::VpnProfileMeta;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const FAILURE_THRESHOLD: u32 = 2;
const BASE_COOLDOWN_SECS: u64 = 60;
const MAX_COOLDOWN_SECS: u64 = 1800;

#[derive(Clone, Debug, Default)]
pub(crate) struct ProfileHealth {
    pub consecutive_failures: u32,
    pub streak: u32,
    pub benched_until: Option<Instant>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HealthTracker {
    map: HashMap<String, ProfileHealth>,
}

impl HealthTracker {
    pub fn record_success(&mut self, id: &str) {
        self.map.insert(id.to_owned(), ProfileHealth::default());
    }

    pub fn record_failure_at(&mut self, id: &str, now: Instant) -> Option<Duration> {
        let entry = self.map.entry(id.to_owned()).or_default();
        // Пока профиль уже на паузе, серия параллельных отказов не удваивает её повторно.
        if entry.benched_until.is_some_and(|until| until > now) {
            return None;
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures < FAILURE_THRESHOLD {
            return None;
        }
        entry.streak = entry.streak.saturating_add(1).min(6);
        let secs = BASE_COOLDOWN_SECS
            .saturating_mul(1u64 << (entry.streak - 1))
            .min(MAX_COOLDOWN_SECS);
        let cooldown = Duration::from_secs(secs);
        entry.benched_until = Some(now + cooldown);
        entry.consecutive_failures = 0;
        Some(cooldown)
    }

    pub fn record_failure(&mut self, id: &str) -> Option<Duration> {
        self.record_failure_at(id, Instant::now())
    }

    pub fn remaining_cooldown_at(&self, id: &str, now: Instant) -> Option<u64> {
        let until = self.map.get(id)?.benched_until?;
        if until <= now {
            return None;
        }
        Some(until.duration_since(now).as_secs().max(1))
    }

    pub fn remaining_cooldown(&self, id: &str) -> Option<u64> {
        self.remaining_cooldown_at(id, Instant::now())
    }

    pub fn is_benched_at(&self, id: &str, now: Instant) -> bool {
        self.remaining_cooldown_at(id, now).is_some()
    }

    /// Выбирает лучший здоровый профиль с минимальным пингом.
    /// Если все профили на паузе — возвращает тот, у которого пауза истекает раньше остальных.
    pub fn pick_best_profile<'a>(
        &self,
        profiles: &'a [VpnProfileMeta],
        now: Instant,
    ) -> Option<&'a VpnProfileMeta> {
        if profiles.is_empty() {
            return None;
        }
        let healthy = profiles
            .iter()
            .enumerate()
            .filter(|(_, p)| !self.is_benched_at(&p.id, now))
            .min_by_key(|(idx, p)| {
                (
                    p.last_ping_ms.is_none(),
                    p.last_ping_ms.unwrap_or(u32::MAX),
                    *idx,
                )
            })
            .map(|(_, p)| p);
        if healthy.is_some() {
            return healthy;
        }
        profiles.iter().min_by_key(|p| {
            self.map
                .get(&p.id)
                .and_then(|h| h.benched_until)
                .unwrap_or(now)
        })
    }

    pub fn retain_ids(&mut self, ids: &HashSet<String>) {
        self.map.retain(|k, _| ids.contains(k));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::VpnProtocol;

    fn meta(id: &str, ping: Option<u32>) -> VpnProfileMeta {
        VpnProfileMeta {
            id: id.into(),
            name: id.into(),
            protocol: VpnProtocol::Vless,
            server: "example.org".into(),
            port: 443,
            security: "reality".into(),
            transport: "tcp".into(),
            last_ping_ms: ping,
        }
    }

    #[test]
    fn circuit_breaker_benches_after_two_failures_and_revives_on_success() {
        let mut tracker = HealthTracker::default();
        let t0 = Instant::now();

        // Первый сбой не ставит на паузу.
        assert_eq!(tracker.record_failure_at("n1", t0), None);
        assert!(!tracker.is_benched_at("n1", t0));

        // Второй сбой подряд ставит паузу 60 с.
        assert_eq!(
            tracker.record_failure_at("n1", t0),
            Some(Duration::from_secs(60))
        );
        assert!(tracker.is_benched_at("n1", t0 + Duration::from_secs(10)));

        // Повторные сбои во время действующей паузы не эскалируют срок.
        assert_eq!(
            tracker.record_failure_at("n1", t0 + Duration::from_secs(10)),
            None
        );

        // После истечения паузы два новых сбоя удваивают срок до 120 с, потом до 240 с и упираются в 1800 с.
        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(tracker.record_failure_at("n1", t1), None);
        assert_eq!(
            tracker.record_failure_at("n1", t1),
            Some(Duration::from_secs(120))
        );

        let mut cursor = t1 + Duration::from_secs(121);
        let mut last = Duration::ZERO;
        for _ in 0..8 {
            let _ = tracker.record_failure_at("n1", cursor);
            if let Some(d) = tracker.record_failure_at("n1", cursor) {
                last = d;
                cursor += d + Duration::from_secs(1);
            }
        }
        assert_eq!(last, Duration::from_secs(MAX_COOLDOWN_SECS));

        // Один успешный ответ мгновенно снимает паузу и сбрасывает серию.
        tracker.record_success("n1");
        assert!(!tracker.is_benched_at("n1", cursor));
        assert_eq!(tracker.record_failure_at("n1", cursor), None);
        assert_eq!(
            tracker.record_failure_at("n1", cursor),
            Some(Duration::from_secs(60))
        );
    }

    #[test]
    fn pick_best_prefers_lowest_ping_healthy_profile() {
        let mut tracker = HealthTracker::default();
        let now = Instant::now();
        let list = vec![
            meta("fast-benched", Some(15)),
            meta("no-ping", None),
            meta("mid", Some(80)),
            meta("best-healthy", Some(42)),
        ];
        assert_eq!(tracker.record_failure_at("fast-benched", now), None);
        assert!(tracker.record_failure_at("fast-benched", now).is_some());

        let best = tracker.pick_best_profile(&list, now).unwrap();
        assert_eq!(best.id, "best-healthy");

        // Если все на паузе, выбирается тот, у кого пауза закончится раньше.
        for id in ["no-ping", "mid", "best-healthy"] {
            let later = now + Duration::from_secs(10);
            let _ = tracker.record_failure_at(id, later);
            let _ = tracker.record_failure_at(id, later);
        }
        let fallback = tracker.pick_best_profile(&list, now).unwrap();
        assert_eq!(fallback.id, "fast-benched");
    }
}

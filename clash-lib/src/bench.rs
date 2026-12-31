//! Internal helpers exposed only for the Criterion/CodSpeed benchmark targets.

use std::{
    cell::Cell,
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use async_trait::async_trait;
use futures::executor::block_on;
use hickory_proto::op;
use prost::Message;
use uuid::Uuid;

use crate::{
    app::{
        dispatcher::proxy_quality::ProxyQualityStats,
        dns::{ClashResolver, DnsError, ResolverKind, ThreadSafeDNSResolver},
        geodata::{
            GeoData,
            geodata_proto::{Domain, GeoSite, GeoSiteList, domain::Type},
        },
        router::{Router, rules::geodata::DomainGroupMatcher},
    },
    config::internal::rule::RuleType,
    proxy::OutboundType,
    session::{ProxyName, Session, SocksAddr},
};

#[derive(Default)]
struct BenchResolver {
    ipv6: AtomicBool,
}

#[async_trait]
impl ClashResolver for BenchResolver {
    async fn resolve(
        &self,
        _host: &str,
        _enhanced: bool,
    ) -> Result<Option<IpAddr>, DnsError> {
        Err(DnsError::NoNameserver)
    }

    async fn resolve_v4(
        &self,
        _host: &str,
        _enhanced: bool,
    ) -> Result<Vec<Ipv4Addr>, DnsError> {
        Err(DnsError::NoNameserver)
    }

    async fn resolve_v6(
        &self,
        _host: &str,
        _enhanced: bool,
    ) -> Result<Vec<Ipv6Addr>, DnsError> {
        Err(DnsError::NoNameserver)
    }

    async fn cached_for(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _message: &op::Message,
    ) -> Result<op::Message, DnsError> {
        Err(DnsError::NoQuery)
    }

    async fn reverse_lookup(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    async fn is_fake_ip(&self, _ip: IpAddr) -> bool {
        false
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(Ordering::Relaxed)
    }

    fn set_ipv6(&self, enable: bool) {
        self.ipv6.store(enable, Ordering::Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }
}

/// Synthetic `geosite.dat` bytes with suffix, exact, plain and regex entries.
pub fn synthetic_geosite(
    categories: usize,
    suffix_domains_per_category: usize,
) -> Vec<u8> {
    let mut entries = Vec::with_capacity(categories);
    for category in 0..categories {
        let mut domains =
            Vec::with_capacity(suffix_domains_per_category.saturating_add(3));
        for index in 0..suffix_domains_per_category {
            domains.push(Domain {
                r#type: Type::Domain.into(),
                value: format!("host{index}.cat{category}.example"),
                attribute: Vec::new(),
            });
        }
        domains.push(Domain {
            r#type: Type::Full.into(),
            value: format!("exact.cat{category}.example"),
            attribute: Vec::new(),
        });
        domains.push(Domain {
            r#type: Type::Plain.into(),
            value: format!("keyword{category}"),
            attribute: Vec::new(),
        });
        domains.push(Domain {
            r#type: Type::Regex.into(),
            value: format!(r"^regex{category}-[0-9]+\.example$"),
            attribute: Vec::new(),
        });
        entries.push(GeoSite {
            country_code: format!("C{category:02}"),
            domain: domains,
        });
    }
    GeoSiteList { entry: entries }.encode_to_vec()
}

pub struct GeositeData {
    inner: GeoData,
}

impl GeositeData {
    pub fn open_verified(path: &Path) -> Result<Self, String> {
        GeoData::open_verified(path)
            .map(|inner| Self { inner })
            .map_err(|err| err.to_string())
    }

    pub fn build_matcher(&self, code: &str) -> Result<GeositeMatcher, String> {
        let matcher = self.inner.compile(code).map_err(|err| err.to_string())?;
        Ok(GeositeMatcher {
            inner: Box::new(matcher),
        })
    }
}

pub struct GeositeMatcher {
    inner: Box<dyn DomainGroupMatcher>,
}

impl GeositeMatcher {
    pub fn apply(&self, domain: &str) -> bool {
        self.inner.apply(domain)
    }
}

pub struct RouterBench {
    router: Router,
}

pub struct RouteProbe {
    session: Session,
}

impl RouterBench {
    fn from_rules(rules: Vec<String>) -> Result<Self, String> {
        let rules = rules
            .into_iter()
            .map(|line| {
                line.parse::<RuleType>()
                    .map_err(|err| format!("invalid rule {line:?}: {err}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let resolver: ThreadSafeDNSResolver = Arc::new(BenchResolver::default());
        Router::new(
            rules,
            HashMap::new(),
            resolver,
            None,
            None,
            None,
            String::new(),
        )
        .map(|router| Self { router })
        .map_err(|err| err.to_string())
    }

    fn single_batch_rules(
        rule_count: usize,
        make_rule: impl Fn(usize) -> String,
    ) -> Result<Self, String> {
        let mut rules = (0..rule_count).map(make_rule).collect::<Vec<_>>();
        rules.push("MATCH,DIRECT".to_owned());
        Self::from_rules(rules)
    }

    pub fn domain_rules(rule_count: usize) -> Result<Self, String> {
        Self::single_batch_rules(rule_count, |index| {
            format!("DOMAIN,host{index}.example.com,RULES")
        })
    }

    pub fn suffix_rules(rule_count: usize) -> Result<Self, String> {
        Self::single_batch_rules(rule_count, |index| {
            format!("DOMAIN-SUFFIX,host{index}.example.com,RULES")
        })
    }

    pub fn ip_cidr_rules(rule_count: usize) -> Result<Self, String> {
        if rule_count > 65_536 {
            return Err("at most 65536 /24 IPv4 rules are supported".to_owned());
        }
        Self::single_batch_rules(rule_count, |index| {
            format!(
                "IP-CIDR,10.{}.{}.0/24,RULES,no-resolve",
                index / 256,
                index % 256
            )
        })
    }

    pub fn probe(&self, destination: &str) -> Result<RouteProbe, String> {
        let destination =
            SocksAddr::from_str(destination).map_err(|err| err.to_string())?;
        Ok(RouteProbe {
            session: Session {
                destination,
                ..Default::default()
            },
        })
    }

    pub fn match_route(&self, probe: &mut RouteProbe) -> String {
        let (target, _) = block_on(self.router.match_route(&mut probe.session));
        target.to_owned()
    }
}

pub struct ProxyQualityBench {
    stats: ProxyQualityStats,
    proxies: Vec<(ProxyName, OutboundType)>,
    run: u64,
    oldest_id: Uuid,
    next_id: Cell<u128>,
}

impl ProxyQualityBench {
    pub fn full() -> Self {
        let stats = ProxyQualityStats::default();
        stats.start_run("codspeed-bench");
        let run = stats.run();
        let proxies = vec![(
            ProxyName::new("bench-proxy", None),
            OutboundType::Shadowsocks,
        )];
        let capacity = stats.report(|_| HashMap::new()).sample_capacity;
        let oldest_id = Uuid::from_u128(1);
        for index in 0..capacity {
            stats.record(
                run,
                &proxies,
                Uuid::from_u128(index as u128 + 1),
                Some(1.0),
                true,
            );
        }
        Self {
            stats,
            proxies,
            run,
            oldest_id,
            next_id: Cell::new(capacity as u128 + 1),
        }
    }

    pub fn record_first_response_oldest(&self) {
        self.stats.record_first_response(
            self.run,
            &self.proxies,
            self.oldest_id,
            2.0,
        );
    }

    pub fn record_next(&self) {
        let id = Uuid::from_u128(self.next_id.get());
        self.next_id.set(self.next_id.get().wrapping_add(1));
        self.stats
            .record(self.run, &self.proxies, id, Some(1.0), true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_inputs_hit_the_intended_paths() -> Result<(), String> {
        let router = RouterBench::domain_rules(1000)?;
        let mut probe = router.probe("host999.example.com:443")?;
        assert_eq!(router.match_route(&mut probe), "RULES");

        let router = RouterBench::suffix_rules(1000)?;
        let mut probe = router.probe("www.host999.example.com:443")?;
        assert_eq!(router.match_route(&mut probe), "RULES");

        let router = RouterBench::ip_cidr_rules(512)?;
        let mut probe = router.probe("10.1.255.5:443")?;
        assert_eq!(router.match_route(&mut probe), "RULES");

        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let path = dir.path().join("geosite.dat");
        std::fs::write(&path, synthetic_geosite(16, 512))
            .map_err(|err| err.to_string())?;
        let data = GeositeData::open_verified(&path)?;
        let matcher = data.build_matcher("C15")?;
        assert!(matcher.apply("sub.host511.cat15.example"));
        assert!(matcher.apply("exact.cat15.example"));
        assert!(matcher.apply("my-keyword15-domain"));
        assert!(matcher.apply("regex15-42.example"));
        assert!(!matcher.apply("unmatched.invalid"));

        let quality = ProxyQualityBench::full();
        quality.record_first_response_oldest();
        quality.record_next();
        Ok(())
    }
}

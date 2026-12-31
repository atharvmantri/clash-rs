use std::fs;

use clash_lib::{ClashConfigDef, Config, bench};
use criterion::{Criterion, black_box, criterion_group, criterion_main};

fn rules_config(rule_count: usize) -> String {
    let mut yaml = String::from("mode: rule\nrules:\n");
    for index in 0..rule_count {
        yaml.push_str("  - DOMAIN-SUFFIX,service");
        yaml.push_str(&index.to_string());
        yaml.push_str(".example.com,DIRECT\n");
    }
    yaml.push_str("  - MATCH,DIRECT\n");
    yaml
}

fn config_parsing(c: &mut Criterion) {
    let minimal = rules_config(0);
    c.bench_function("config/parse_minimal", |b| {
        b.iter(|| black_box(black_box(minimal.as_str()).parse::<ClashConfigDef>()));
    });
    c.bench_function("config/try_parse_minimal", |b| {
        b.iter(|| Config::Str(black_box(minimal.clone())).try_parse());
    });

    let large = rules_config(1000);
    c.bench_function("config/parse_rules_1000", |b| {
        b.iter(|| black_box(black_box(large.as_str()).parse::<ClashConfigDef>()));
    });
    c.bench_function("config/try_parse_rules_1000", |b| {
        b.iter(|| Config::Str(black_box(large.clone())).try_parse());
    });
}

fn geosite_bench(c: &mut Criterion) {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("skipping geosite benchmarks: {err}");
            return;
        }
    };
    let path = dir.path().join("geosite.dat");
    let bytes = bench::synthetic_geosite(16, 512);
    if let Err(err) = fs::write(&path, bytes) {
        eprintln!("skipping geosite benchmarks: {err}");
        return;
    }
    let data = match bench::GeositeData::open_verified(&path) {
        Ok(data) => data,
        Err(err) => {
            eprintln!("skipping geosite benchmarks: {err}");
            return;
        }
    };
    let code = "C15";
    let matcher = match data.build_matcher(code) {
        Ok(matcher) => matcher,
        Err(err) => {
            eprintln!("skipping geosite benchmarks: {err}");
            return;
        }
    };

    c.bench_function("geosite/decode_validate_16x512", |b| {
        b.iter(|| black_box(bench::GeositeData::open_verified(black_box(&path))));
    });
    c.bench_function("geosite/build_matcher", |b| {
        b.iter(|| black_box(data.build_matcher(black_box(code))));
    });
    c.bench_function("geosite/match_hit", |b| {
        b.iter(|| black_box(matcher.apply(black_box("sub.host511.cat15.example"))));
    });
    c.bench_function("geosite/match_miss", |b| {
        b.iter(|| black_box(matcher.apply(black_box("unmatched.invalid"))));
    });
}

fn bench_route(
    c: &mut Criterion,
    name: &str,
    router: Result<bench::RouterBench, String>,
    destination: &str,
) {
    let router = match router {
        Ok(router) => router,
        Err(err) => {
            eprintln!("skipping {name}: {err}");
            return;
        }
    };
    let mut probe = match router.probe(destination) {
        Ok(probe) => probe,
        Err(err) => {
            eprintln!("skipping {name}: {err}");
            return;
        }
    };
    c.bench_function(name, |b| {
        b.iter(|| black_box(router.match_route(&mut probe)));
    });
}

fn router_bench(c: &mut Criterion) {
    bench_route(
        c,
        "router/match_domain_1000",
        bench::RouterBench::domain_rules(1000),
        "host999.example.com:443",
    );
    bench_route(
        c,
        "router/match_suffix_1000",
        bench::RouterBench::suffix_rules(1000),
        "www.host999.example.com:443",
    );
    bench_route(
        c,
        "router/match_ip_cidr_512",
        bench::RouterBench::ip_cidr_rules(512),
        "10.1.255.5:443",
    );
    c.bench_function("router/build_suffix_1000", |b| {
        b.iter(|| black_box(bench::RouterBench::suffix_rules(1000)));
    });
}

fn proxy_quality_bench(c: &mut Criterion) {
    let bench = bench::ProxyQualityBench::full();
    c.bench_function("proxy_quality/record_first_response_oldest", |b| {
        b.iter(|| bench.record_first_response_oldest());
    });
    c.bench_function("proxy_quality/record_at_capacity", |b| {
        b.iter(|| bench.record_next());
    });
}

criterion_group!(
    benches,
    config_parsing,
    geosite_bench,
    router_bench,
    proxy_quality_bench
);
criterion_main!(benches);

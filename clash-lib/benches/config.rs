use clash_lib::{ClashConfigDef, Config};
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

criterion_group!(benches, config_parsing);
criterion_main!(benches);

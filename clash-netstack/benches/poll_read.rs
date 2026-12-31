use std::mem::MaybeUninit;

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use watfaq_netstack::bench::TcpReadBench;

fn poll_read(c: &mut Criterion) {
    let mut bench = match TcpReadBench::new() {
        Ok(bench) => bench,
        Err(err) => {
            eprintln!("skipping netstack benchmarks: {err}");
            return;
        }
    };
    let chunk_4k = vec![0x5au8; 4 * 1024];
    let chunk_64k = vec![0x5au8; 64 * 1024];
    let mut storage = [MaybeUninit::<u8>::uninit(); 64 * 1024];

    c.bench_function("netstack/poll_read_4k_into_64k", |b| {
        b.iter(|| black_box(bench.read_uninit(black_box(&chunk_4k), &mut storage)));
    });
    c.bench_function("netstack/poll_read_64k_into_64k", |b| {
        b.iter(|| black_box(bench.read_uninit(black_box(&chunk_64k), &mut storage)));
    });
}

criterion_group!(benches, poll_read);
criterion_main!(benches);

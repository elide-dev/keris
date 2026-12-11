//! Benchmarks for the compact JWS framing.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use keris_core::{Compact, TokenType};

fn framing(c: &mut Criterion) {
  // The sizes of a real SSH token and a real device token.
  for (name, signature_len) in [("ssh_token", 400), ("device_token", 6255)] {
    let token = format!("{}.{}.{}", "h".repeat(120), "p".repeat(200), "s".repeat(signature_len));
    let mut group = c.benchmark_group("compact_split");
    group.throughput(Throughput::Bytes(token.len() as u64));
    group.bench_function(name, |b| b.iter(|| Compact::split(black_box(&token)).unwrap()));
    group.finish();
  }
  c.bench_function("typ_parse", |b| {
    b.iter(|| black_box("vnd.elide.cloud#sudo+jwt").parse::<TokenType>().unwrap())
  });
}

criterion_group!(benches, framing);
criterion_main!(benches);

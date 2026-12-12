//! Microbenchmarks for reading exchange messages, measured on the keripy credential grant from
//! `fixtures/exchange-keripy/v1.json` (three embeds, each with attachments).

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use keri_protocol::event::exchange::ExchangeMessage;
use keri_protocol::stream::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    stream: String,
}

/// The recorded grant stream, or empty if the fixture changed shape.
fn grant() -> Vec<u8> {
    serde_json::from_str::<Fixture>(include_str!("../fixtures/exchange-keripy/v1.json"))
        .ok()
        .and_then(|fixture| {
            fixture
                .cases
                .into_iter()
                .find(|case| case.name == "grant_with_three_embeds")
        })
        .map(|case| case.stream.into_bytes())
        .unwrap_or_default()
}

fn bench_exchange(c: &mut Criterion) {
    let stream = grant();
    let Ok(message) = Message::from_bytes(&stream) else {
        return;
    };
    let Ok(exchange) = ExchangeMessage::from_serialized(message.event().clone()) else {
        return;
    };

    let mut group = c.benchmark_group("exchange");
    group.throughput(Throughput::Bytes(stream.len() as u64));
    group.bench_function("read/grant", |b| {
        b.iter(|| {
            let message = Message::from_bytes(black_box(&stream)).ok()?;
            let exchange = ExchangeMessage::from_serialized(message.event().clone()).ok()?;
            exchange.embedded(message.attachments().pathed_material()).ok()
        });
    });
    group.bench_function("embedded/grant", |b| {
        b.iter(|| exchange.embedded(black_box(message.attachments().pathed_material())));
    });
    group.finish();
}

criterion_group!(benches, bench_exchange);
criterion_main!(benches);

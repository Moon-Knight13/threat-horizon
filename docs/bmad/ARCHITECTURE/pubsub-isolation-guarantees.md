# Pub/Sub Isolation Guarantees

New source = one adapter file. Register, deploy. Zero changes downstream.

```
Adapter (publisher)          Bus (broker)              Consumer (subscriber)
  ├─ Owns its source         ├─ Schema validation      ├─ Enrichment
  ├─ Owns its poll interval  ├─ Per-topic rate limits   ├─ Store
  ├─ Owns its normalisation  ├─ Dead letter queue       ├─ Correlation
  ├─ Publishes UnifiedEvent  ├─ At-least-once delivery  ├─ I&W
  └─ Fails independently     └─ Backpressure handling   └─ [Future]
```

| Guarantee | Mechanism |
|-----------|-----------|
| Bad data rejected at bus level | Pydantic schema validation on publish |
| Adapter failure is isolated | Other adapters + all consumers unaffected |
| New source zero-touch | New publisher only, consumers auto-receive |
| Source removed gracefully | Publisher stops, existing events persist, triangulation confidence adjusts down |
| Volume spike contained | Per-topic rate limits, GDELT can't starve NVD |
| Poisoned data detected | Source grade + triangulation: single C contradicting 3 A-grades = flagged |
| Consumer failure isolated | Other consumers unaffected, unacked messages retry |

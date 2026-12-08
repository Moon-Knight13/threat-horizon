# Source Lineage (Core Principle)

Every output traces its full chain:

```
Source feed (NVD, GDELT, CERT...)
  → Adapter (fetch + normalise + grade + freshness)
    → Enrichment (entities extracted, framework mapped)
      → Event Store (persisted with full provenance)
        → Correlation (which entities matched, which window)
          → Triangulation (which sources, what weights, what grade)
            → I&W (which indicators, what thresholds, what fired)
              → Countermeasure (which framework, which technique → which defence)
                → Personal Relevance (which profile fields matched)
```

No step hides its inputs. A user viewing a countermeasure recommendation
can click back through: which I&W indicator → which cluster → which events →
which sources → which adapters. This lineage is what the cyber/info ops
community lacks in existing tools.

Dashboard shows lineage: cluster detail view lists every event with source,
grade, freshness, and the entities that caused correlation. Triangulation
breakdown shows each factor. I&W shows which indicators fired and from which
cluster data.

# Glossary

| Term | Definition |
|------|-----------|
| **Event** | A single normalised data point from a source (UnifiedEvent model) |
| **Cluster** | A group of correlated events sharing entities within a time window (ThreatCluster model) |
| **Indicator** | One of 123 Grabo I&W warning signals, each with threshold + decay + domain mapping |
| **Domain** | Intelligence domain: cyber, government, geopolitical, info ops, social, career, financial |
| **Space** | Dashboard view: Personal, Business, or Defence. Same data, different value metric. |
| **Source grade** | Quality rating (A/B/C) determining weight in triangulation |
| **Triangulation** | Multi-source confidence scoring of a cluster |
| **Contradiction** | Opposing signals for same entity across sources. High contradiction = complex situation. |
| **Observable** | An I&W indicator whose required data sources are connected and feeding data |
| **Latent** | An I&W indicator defined in catalog but with no matching data source connected |
| **Profile** | Local `~/.threat-horizon/profile.yaml` containing operator's sectors, skills, technologies |
| **Adapter** | A module implementing BaseAdapter that fetches from one data source and normalises to UnifiedEvent |
| **Freshness** | Staleness tracking: live (within poll interval), stale (>2× interval), fallback (source unreachable) |
| **Tracked Narrative** | A cluster/entity the user has pinned for longitudinal monitoring. Gets per-cycle snapshots. |
| **Narrative Impact** | Ranking formula: contradiction × domain_count × iw_count × log2(1 + volume). Drives suggestions. |
| **Effectiveness** | Pre/post comparison of I&W + tone + contradiction after a countermeasure is applied to a tracked narrative |

# I&W Indicator Strategy

Full 123 Grabo indicator catalog in `data/indicators/grabo_iw.json`.
Each indicator marked observable/partially/latent based on available sources.

- **Observable (~35):** MVP sources can detect. Engine evaluates these.
- **Partially observable (~25):** Some signal available. Lower confidence.
- **Latent (~63):** Defined but dormant. Auto-activate when matching source added.

Catalog is data (JSON), not code. Adding a source post-hackathon activates
latent indicators with zero engine changes.

Catalog versioned: `version` field in JSON root. Threshold changes trigger
re-evaluation of active clusters. No migration needed — engine reads latest
catalog on each cycle. ATT&CK/DISARM/D3FEND framework files refreshed manually
on quarterly cadence (ATT&CK releases quarterly, others less frequently).

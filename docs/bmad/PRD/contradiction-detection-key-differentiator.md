# Contradiction Detection (Key Differentiator)

Contradiction = same entity, opposing signals across sources. Computable:

- **Goldstein polarity:** GDELT event with positive Goldstein score (cooperation)
  concurrent with negative Goldstein event (conflict) for same entity/country
- **Sentiment divergence:** Source A positive tone, Source B negative on same
  topic (measurable from GDELT tone scores only — HN adapter captures metadata,
  not comment text. HN vote count is engagement, not polarity — weak sentiment
  proxy at best. Primary sentiment source is GDELT tone scores.)
- **Factual disagreement:** KEV says "actively exploited" but another source says
  "patched/resolved" for same CVE
- **CAMEO code mismatch:** GDELT CAMEO event codes classify cooperation (01-05)
  vs conflict (13-20) natively. Same actor with cooperation + conflict codes in
  same time window = contradiction. No NLP needed — CAMEO codes are structured.

Score: `contradiction = count(opposing_signal_pairs) / count(total_signal_pairs)`
where opposing = same entity with Goldstein/sentiment polarity flip, or factual
disagreement in structured fields. Guard: if `total_signal_pairs == 0`,
`contradiction_ratio = 0.0` (no division). Minimum 2 opposing pairs required to
register (a single disagreement is noise). Ratio alone insufficient for
importance — absolute count matters: 100/100 opposing is more significant than
2/2. Final formula: `importance = contradiction_ratio * log2(1 + opposing_count)`.
When `opposing_count == 0`, `log2(1) = 0`, importance = 0 — intended behaviour.

Contradiction detection operates on **structured fields only** (CVE-IDs, CAMEO
codes, Goldstein scores, KEV status). Free-text narrative contradictions require
NLP (SHOULD tier with Vertex AI). MVP contradiction is field-based.

High contradiction + high confidence = most valuable signal. It means something
complex is happening that simple aggregation would miss.

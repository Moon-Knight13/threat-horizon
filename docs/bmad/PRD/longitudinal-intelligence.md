# Longitudinal Intelligence

Threat Horizon tracks intelligence over time, not just snapshots.

## Narrative Tracking (User Feature)

The user selects narratives to track from a list. The tool suggests the most
impactful ones. Over time, the user sees how the narrative evolves across
multi-domain open-source indicators — and whether counter-tactics they apply
actually shift the narrative.

**Suggestion ranking:**
```
impact = contradiction_importance × domain_count × iw_active_count × log2(1 + article_volume)
```
Top 3-5 narratives suggested with reason. User pins ones they care about.

**What a tracked narrative shows over time:**
- GDELT tone evolution (cooperation ↔ conflict shift)
- CAMEO code stream (what percentage cooperation vs conflict vs verbal)
- Contradiction score trend (is it growing? stabilising? resolving?)
- Article volume trend (amplifying or fading?)
- I&W indicators firing count trend
- Domain spread (is it staying in one domain or crossing into others?)
- Countermeasures applied + their measured effect

**The engagement loop:**
1. Tool suggests: "Track Iran — contradiction 0.93, 3 domains, rising volume"
2. User pins Iran narrative
3. Dashboard shows daily evolution: tone, CAMEO stream, contradiction, volume
4. User applies countermeasure (e.g. DISARM Blue C00117 pre-bunk)
5. Timeline shows: did the narrative shift? Did contradiction decrease?
   Did cooperation CAMEO codes increase? Did volume drop?
6. If countermeasure worked: confidence in approach grows
7. If not: escalate, try different tactic, or flag for deeper investigation

**Value:** Gives the user understanding of multi-domain narratives from free
open-source data. Not just "what's happening now" but "how is it changing,
and can I influence it?" This is the tool you check daily, not monthly.

## I&W Timeline
Warning levels per domain stored every correlation cycle. Enables:
escalation/de-escalation trend analysis, historical pattern recognition,
"when did Cyber domain last reach HIGH?"

## Countermeasure Effectiveness
Feedback loop: suggest → user marks "applied" → track post-application I&W
levels + cluster confidence decay + narrative tone shift. After 7 days,
measure: did warning level drop? Did contradiction decrease? Did new events
stop? Did narrative tone shift toward resolution?

**MoSCoW:**
- Store snapshots from Day 1: MUST (one row per cycle, cheap, irreplaceable)
- Narrative suggestion ranking: SHOULD (needs ~1 week of data to rank)
- Pin/track UI: SHOULD (simple button, but needs data to show evolution)
- Timeline display with charts: COULD (meaningful after ~2 weeks)
- Effectiveness measurement: Phase 2 (needs ~4 weeks of tracked data)
Historical data not captured is gone forever.

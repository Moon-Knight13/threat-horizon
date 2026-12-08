# Personal Relevance Engine

User profile stored locally (`~/.threat-horizon/profile.yaml`). Never committed,
never sent externally. Contains: sectors, skills, technologies, homelab stack,
location.

A `profile.yaml.example` ships in the repo. First-run: if no profile exists,
personal relevance returns None gracefully and dashboard shows "Set up your
profile to see personal relevance" prompt. No crash, no empty data.

**Scoring algorithm:**
1. **Entity overlap:** `cluster.entities ∩ profile.sectors` + `cluster.entities ∩ profile.technologies`.
   Guard: if `profile.sectors` is empty, skip sector overlap and add "profile incomplete — add sectors" to action_items.
2. **CVE match:** If cluster contains CVE, check affected products (CPE) against `profile.homelab` + `profile.technologies`.
   Guard: if CVE has no CPE/product data (common for new CVEs), set `homelab_risk = "CVE product data unavailable — check manually"`.
3. **Career signal:** Classify Arbeitnow job postings by sector (from tags/title),
   aggregate counts per sector over time. Match cluster sectors against demand
   trend. HN "Who's Hiring" parsed monthly for company + role + skills mentions.
   Rising demand for profile.skills = opportunity signal.
   Guard: if previous period count = 0, emit "new_demand" (not percentage). Require
   minimum sample size ≥20 postings in sector before computing trend percentage.
   Below minimum: emit "insufficient data" not a percentage.
4. **GDELT trend:** Article volume for cluster sector over past 7 days vs 30-day
   average. Spike = signal. **Cold-start:** No baseline until ~30 days of data
   accumulated. First month uses absolute volume thresholds instead of relative.
   Guard: if `volume_30d == 0`, emit "no_coverage" — do not compute ratio.
5. **Action generation:** Template-based: CVE match → "patch X", skill demand rise → "add Y to CV".
   Sector decline: if declining sector is in `profile.sectors`, emit "your sector declining — diversify skills" (not generic "avoid targeting").
   If declining sector is NOT in profile, emit "sector X declining — monitor if relevant".

No ML. Just set intersection + trend comparison. Works with MVP data sources.

# Investigation Tool Handoff (Separate Repo, Post-Hackathon)

Threat Horizon = passive monitoring. Investigation = active OSINT exploration.
Separate tools connected via STIX 2.1 + TAXII.

```
Threat Horizon                        Investigation Tool
  Surfaces cluster                      Receives entities
  [Investigate] button            →     STIX 2.1 bundle with
  GET /api/clusters/{id}/stix           cluster entities pre-loaded
                                  ←
  Receives findings as events           Publishes findings via
  on event bus                          TAXII or REST POST
```

Connection protocols:
- STIX 2.1 export: `GET /api/clusters/{id}/stix` exports cluster bundle
- STIX 2.1 import: investigation tool publishes back to event bus
- MCP server: investigation tool queries Threat Horizon live state
- Shared schema: both tools use same UnifiedEvent Pydantic models

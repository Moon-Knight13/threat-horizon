# Security Considerations (Hackathon Scope)

- No secrets in repo — all MVP sources are zero-auth
- No person-search, no identity resolution
- Headlines + summaries only, no full article text
- Read-only external access (no write-back to any source)
- No auth on demo API (hackathon only — add post-hackathon)
- Input validation on all adapter responses (Pydantic)
- Adapter responses are untrusted data — validate before processing

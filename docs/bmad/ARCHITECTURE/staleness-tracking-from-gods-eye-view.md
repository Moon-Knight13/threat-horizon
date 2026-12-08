# Staleness Tracking (from God's Eye View)

Every UnifiedEvent carries freshness metadata:

```python
class EventFreshness(BaseModel):
    fetched_at: datetime      # When adapter last polled
    source_lag: timedelta     # Known delay in source (GDELT ~15min)
    status: Literal["live", "stale", "fallback"]
    next_poll: datetime       # When adapter polls again
```

Dashboard surfaces staleness: green=live, yellow=stale (>2× poll interval),
red=fallback (source unreachable, using cached data).

# Budget Governors (from God's Eye View)

Per-adapter quota tracking:

```python
class AdapterBudget(BaseModel):
    daily_limit: int | None   # API calls per day (None = unlimited)
    used_today: int
    rate_limit: float         # calls per second
    cost_per_call: float      # For metered APIs (0.0 for free)
```

Adapters self-throttle. Dashboard shows quota consumption. Alert before exhaustion.

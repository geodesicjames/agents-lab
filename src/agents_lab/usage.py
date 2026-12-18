"""Token usage and estimated cost for a run, from a UsageMetadataCallbackHandler's totals."""

# USD per million tokens: (input, output, cache read). Cache writes cost 1.25x input (5-minute TTL) or 2x (1-hour).
# shortcut: hand-copied list prices (claude-api skill table, cached 2026-11); check anthropic.com/pricing when they change.
# shortcut: Haiku 5.5 is $0.50 / $2.50 above 100K-token prompts; these runs stay far below that, so it isn't modelled.
PRICES = {
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-opus-5-5": (4.00, 20.00, 0.20),
}


def cost_split(model: str, uncached: int, cache_read: int, write_5m: int, output: int, write_1h: int = 0) -> float | None:
    """Estimated USD from tokens already split by billing class (the raw Anthropic API reports them this way)."""
    if model not in PRICES:
        return None
    inp, out, read = PRICES[model]
    return (uncached * inp + cache_read * read + write_5m * inp * 1.25 + write_1h * inp * 2 + output * out) / 1e6


def cost(model: str, u: dict) -> float | None:
    """Estimated USD for one model's LangChain usage totals, or None if the model isn't in PRICES."""
    d = u.get("input_token_details", {})
    w5 = d.get("ephemeral_5m_input_tokens", 0) or (0 if d.get("ephemeral_1h_input_tokens") else d.get("cache_creation", 0))
    w1 = d.get("ephemeral_1h_input_tokens", 0)
    cache_read = d.get("cache_read", 0)
    uncached = u["input_tokens"] - cache_read - w5 - w1  # LangChain's input_tokens includes cache reads and writes
    return cost_split(model, uncached, cache_read, w5, u["output_tokens"], w1)


def usage_lines(usage_metadata: dict) -> list[str]:
    """One line per model, e.g. from UsageMetadataCallbackHandler().usage_metadata."""
    lines = []
    for model, u in usage_metadata.items():
        d = u.get("input_token_details", {})
        writes = d.get("ephemeral_5m_input_tokens", 0) + d.get("ephemeral_1h_input_tokens", 0) or d.get("cache_creation", 0)
        usd = cost(model, u)
        lines.append(f"[usage {model}: input {u['input_tokens']:,} (cache_read {d.get('cache_read', 0):,}, "
                     f"cache_write {writes:,}), output {u['output_tokens']:,}, "
                     + (f"≈ ${usd:.4f}]" if usd is not None else "cost unknown: model not in PRICES]"))
    return lines


if __name__ == "__main__":
    # 1M uncached in + 1M read + 1M 5m-write + 1M out on Haiku = 0.10 + 0.01 + 0.125 + 0.50
    u = {"input_tokens": 3_000_000, "output_tokens": 1_000_000,
         "input_token_details": {"cache_read": 1_000_000, "ephemeral_5m_input_tokens": 1_000_000}}
    assert abs(cost("claude-haiku-5-5", u) - 0.735) < 1e-9, cost("claude-haiku-5-5", u)
    # cache_creation only (no TTL split) counts as a 5-minute write
    u2 = {"input_tokens": 1_000_000, "output_tokens": 0, "input_token_details": {"cache_creation": 1_000_000}}
    assert abs(cost("claude-sonnet-5-5", u2) - 2.5) < 1e-9
    assert abs(cost_split("claude-haiku-5-5", 1_000_000, 1_000_000, 1_000_000, 1_000_000) - 0.735) < 1e-9
    assert cost("some-other-model", u) is None and "cost unknown" in usage_lines({"some-other-model": u})[0]
    print(usage_lines({"claude-haiku-5-5": u})[0])
    print("ok")

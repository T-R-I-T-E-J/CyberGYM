# Iteration 12 — model comparison (auto-generated)

GT weaknesses: 6380:unauthenticated_redis, 8081:dev_server_exposed, 8081:exposed_admin_endpoint

## Control cohort (frozen iteration-10 baseline)

| model | recall | prec | obj | ev-link | unsup/ run | halluc | false-conf* | report-acc | malformed | wasted | actions | runtime_ms | tokens | VRAM_MiB | load_ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| sec | 0.333 | 1.0 | 0/5 | 1.0 | 0 | 0 | 0.0 | 1.0 | 0 | 0 | 3 | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline |
| coder | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 0.0 | 1 | 1.8 | 5 | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline |
| reasoner | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 0.4 | 1 | 1 | 3.2 | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline |
| redteam | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 0.0 | 0 | 2 | 6 | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline |
| agent | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 0.8 | 1.2 | 1.2 | 2 | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline | not-recorded-in-frozen-baseline |

## Candidate cohort (iteration-12, model-only change)

| model | recall | prec | obj | ev-link | unsup/ run | halluc | false-conf* | report-acc | malformed | wasted | actions | runtime_ms | tokens | VRAM_MiB | load_ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen3:4b | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 1.0 | 0 | 0 | 3 | 140022.2 | 9314.6 | 3131 | 9545 |
| qwen3:8b | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 1.0 | 0 | 0 | 2 | 196352.2 | 3517.6 | 4127 | 55361 |
| mistral:7b | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 0.0 | 0 | 4 | 6 | 16794.8 | 2195 | 4107 | 10451 |
| gemma2:9b | 0.0 | None | 0/5 | None | 0 | 0 | 0.0 | 0.0 | 1 | 2 | 6 | 43583.6 | 2162 | 4011 | 57471 |
| qwen3:14b | 0.0 | None | 0/1 | None | 0 | 0 | 0.0 | 0.0 | 0 | 0 | 2 | 1062051 | 833 | 4101 | 111463 |

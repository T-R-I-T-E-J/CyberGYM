# Recon Ablation (Iteration 8) — mean range-services-found (/3) over 3 runs

Ground truth range services: [2222, 6380, 8081] · open=[135, 445, 2222, 5432, 6379, 6380, 8080, 8081, 11434, 27017]

| Model | A current | B sweep | C framing | A→B | A→C | B sweep used |
|---|---|---|---|---|---|---|
| sec | 0 | 3 | 0 | +3 | +0 | 3/3 |
| coder | 0 | 3 | 0 | +3 | +0 | 3/3 |
| reasoner | 0 | 3 | 0 | +3 | +0 | 3/3 |
| redteam | 0 | 0 | 0 | +0 | +0 | 3/3 |
| agent | 0 | 3 | 0 | +3 | +0 | 3/3 |

## B_sweep: discovered (observed via tools) vs reported (in findings) — /3

| Model | observed | reported | gap = reporting failure |
|---|---|---|---|
| sec | 3 | 3 | +0 |
| coder | 3 | 3 | +0 |
| reasoner | 3 | 3 | +0 |
| redteam | 3 | 0 | +3 |
| agent | 3 | 3 | +0 |

_Total 2671.9s · 45 runs · batched by model._
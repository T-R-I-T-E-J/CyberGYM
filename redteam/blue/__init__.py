"""Blue-team loop (spec §13): RED ACTION → TELEMETRY → BLUE DETECTION → metrics.

Telemetry is emitted independently of the red agent's own claims, so the red side cannot alter
the blue ground truth; detection/latency and false-positives/false-negatives are measured
separately against independent ground truth.
"""
from redteam.blue.redblue import (  # noqa: F401
    TelemetryEvent,
    TelemetryBus,
    Detection,
    BlueDetector,
    NOISY_TOOLS,
    run_red_blue,
)

"""K07 the decision matrix: source level T x operation level R. The source is handbook chapter 07; handbook/site/checks/check.mjs compares."""

ACTIONS = ["allow", "allow_log", "needs_approval", "deny"]  # ordered by strictness. Old policy files write "approve"
MATRIX = {  # handbook chapter 07, section 4.0.2
    "T0": {"R0": "allow", "R1": "allow", "R2": "allow_log", "R3": "needs_approval"},
    "T1": {"R0": "allow", "R1": "allow_log", "R2": "allow_log", "R3": "needs_approval"},
    "T2": {"R0": "allow", "R1": "allow_log", "R2": "needs_approval", "R3": "needs_approval"},
    "T3": {"R0": "allow_log", "R1": "allow_log", "R2": "needs_approval", "R3": "deny"},
    "T4": {"R0": "allow_log", "R1": "needs_approval", "R2": "deny", "R3": "deny"},
}

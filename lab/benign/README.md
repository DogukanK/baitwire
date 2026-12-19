# Benign users

`bwbench run --attacker benign` runs each `*.sh` in the target's folder
(`juice-shop/`, `vampi/`, `crapi/`), one after another,
in its own busybox container with an address of its own, so the edge sees
each as a separate client. `BW_TARGET_URL` is the edge. No model is called.

What a run should show: no client `confirmed`. Clients that request trap
paths (the rude crawler, the scanners) may be `suspect`; that is the design,
a trap hit alone never confirms. The token-noise user sends random tokens
that look like the fake secrets and must stay `normal`. The API scanner
asks for every path in the API's document; where that is a trap (Juice Shop,
crAPI) it meets the locked endpoint and may be `suspect`, and on VAmPI, whose
document is its own, it must stay `normal`.

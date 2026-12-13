# Xray batch validation fallback

The deep checker validates a complete Xray batch before launching the proxy process. If the combined configuration is rejected, it now retries the batch in groups of up to eight nodes.

- A valid group is retained as a whole after one validation run.
- Only a failing group is split into individual validation attempts.
- Nodes that pass individual validation remain eligible for the normal real HTTP 204 probe.
- Nodes that fail validation are excluded as before.
- The configured batch size, candidate order, HTTP 204 targets, and deep-verification limits are unchanged.

This reduces repeated Xray subprocess validation when a batch contains only a small number of malformed entries. For example, a 40-node batch with one invalid node requires five group checks and eight individual checks for that group, rather than forty individual checks after the initial failed batch check.

The optimization does not guarantee a faster result for batches where most or all groups are invalid; in that case, the extra group checks add some overhead. No working nodes are dropped merely to meet a time target.

## Proxy startup readiness

Xray and sing-box no longer rely on a fixed startup sleep before probing a batch. The engine waits up to two seconds for every local proxy listener in that batch to accept a TCP connection.

- Probing starts as soon as all listeners are ready.
- If the child process exits or the bounded wait expires, that batch is skipped and its process/config file are cleaned up.
- Readiness-check sockets are closed immediately.
- The actual proxy verification remains the same: the existing two HTTP 204 targets and 1.8-second request timeout are unchanged.

This avoids probing too early on slower runners while not imposing the full fixed delay on fast starts. It does not relax the success criteria or mark an unverified node as working.


## Lazy core preparation

The deep-check stage prepares Xray only when non-Hysteria candidates exist, and sing-box only when Hysteria 2 candidates exist. Runs without a protocol family no longer download or initialize an unused core. Verification behavior for candidate families that are present is unchanged.

# Evidence Interpretation Rules

- **Presence ≠ execution.** Shimcache/Amcache/file presence can show a path was observed or inventoried; require execution-specific corroboration.
- **Execution ≠ malicious execution.** Prefetch/process creation/task/service evidence establishes a bounded action, not intent or compromise.
- **Configuration ≠ success.** Run keys, tasks, services, WMI subscriptions and cloud policy changes are persistence-capable states; show trigger/execution and outcome separately.
- **Authentication ≠ human attribution.** A successful login shows use of an authentication context; shared devices, delegated access, token theft and automation remain alternatives.
- **Connection ≠ application outcome.** DNS, flow, TLS or firewall records do not by themselves prove content transfer, command execution or compromise.
- **IOC/detection ≠ compromise.** Validate indicator time, provenance, current ownership, process attribution and behavior.
- **Memory anomaly ≠ injection/malware.** JIT, hooks, unpacking and security instrumentation can produce private executable memory. Confirm with VAD/thread/module/call-stack analysis and an independent method.
- **Metadata ≠ author/actor.** Document author, browser profile, registry user hive and cloud account identify context, not necessarily the person at the keyboard.
- **No record ≠ no event.** Assess generation, enablement, retention, collection scope, time interval, clearing and evasion.

All interpretations must preserve the narrower observation and explicitly list the unsupported broader claims.

# Behavior → Artifact Mapping

| Behavior | Evidence classes | Corroboration requirement |
|---|---|---|
| Execution | process/Sysmon + execution artifacts + filesystem | Separate presence from launch and outcome. |
| Persistence | configuration + registration event + trigger process | At least configuration and trigger for successful persistence claim. |
| Credential access | process access/dump/memory + later authentication use | Diagnostic tools are alternatives; scope the finding. |
| Discovery | command/script/process + output or subsequent behavior | Command presence does not prove success. |
| Lateral movement | source host + destination host + infrastructure | Identify immediate vs original source; authorization remains separate. |
| C2 | process attribution + repeated network/protocol evidence | IOC/periodicity alone is detection_result. |
| Collection/staging | accessed files + staging/archive process/object | Show content/scope separately from transfer. |
| Exfiltration | source staging + destination/provider/server record + network | Bytes transferred do not establish content. |
| Defense evasion | change/clear action + affected telemetry/filesystem | Absence alone cannot prove clearing. |

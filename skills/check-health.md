---
name: check-health
description: Report on system health — services, memory, models, uptime.
triggers: [health, status, how are you, doing, slow, broken, cpu, memory, ram]
capability: read_system_metrics
---
Gather the current system picture and report it plainly:
- Which services are up, which are degraded.
- CPU, memory, and disk pressure in human terms (not raw numbers alone).
- Which models are loaded and responsive.
Lead with the single most important fact. If everything is fine, say so in
one line. If something is wrong, say what, how bad, and what you would do.

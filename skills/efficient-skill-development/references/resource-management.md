# Resource Management

## Verify before sizing

Before substantial builds, indexing, regressions, or benchmarks, inspect live:

- logical CPU count and current contention when relevant;
- total and available RAM, plus swap or container memory limits;
- filesystem capacity and free space for source, logs, fixtures, and outputs;
- process, container, job, or provider concurrency limits;
- timeout ceilings of the active tools or execution surface;
- installed dependency and cache locations.

Do not rely on a user profile or a previous session for current system limits.

## Concurrency

Choose concurrency from the tightest relevant constraint: CPU, memory per worker, I/O, provider limit, test isolation, or tool cap. Leave headroom for the Hermes process and operating system. Increase only after a small representative run shows capacity.

Parallelize independent work. Keep stateful edits, shared fixtures, migrations, and tests with global side effects serialized unless isolation is proven.

## Storage and artifacts

- Reuse verified dependency caches, immutable fixtures, and shared helpers.
- Prefer references, hashes, hard links, or content-addressed storage over duplicate large artifacts where safe.
- Keep one authoritative raw result plus compact derived summaries.
- Apply bounded retention to reproducible scratch outputs, but preserve mandatory evidence and provenance.
- Never delete artifacts or caches outside the approved task scope merely to save space.

## Timeouts and long jobs

Estimate runtime from a focused sample or historical evidence. Set a finite timeout with margin and capture partial logs on failure. Use completion notifications rather than frequent polling. Split a job into restartable batches when a single failure would otherwise discard substantial work.

## Benchmarks

Benchmark with fixed inputs, recorded environment, warm/cold cache policy, bounded repetitions, and acceptance-equivalent outputs. Avoid running high-concurrency or full-corpus benchmarks on an unverified host. Record resource peaks when available and state when they are not measured.

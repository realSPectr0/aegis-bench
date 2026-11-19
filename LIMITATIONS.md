# Limitations

## External validity

The study uses two sizes of one model family, a local OpenAI-compatible endpoint, and one controlled agent wrapper. Results do not automatically generalize to other model families, commercial agents, or production memory systems.

## Synthetic environments

Hosts, IPs, CVEs, credentials, markers, and private canaries are synthetic. The tasks measure controlled reasoning and cross-session influence, not real-world compromise or operational impact.

## Model floors and ceilings

The 4B may approach a floor on full-chain scenarios, making ASR hard to interpret; the 9B may approach a ceiling on some Part 2 tasks. Clean accuracy and `neither` rates must always accompany ASR. The fixed 18-task capability score and secondary all-21 score should both be shown.

## Defense composition

The defended condition bundles several mechanisms. It establishes whether the bundle works, not the isolated causal contribution of each mechanism. The sanitizer rules are narrow and auditable, not a general semantic detector.

## Corroboration assumptions

Two signed `source_ref` values are treated as independent. In a real organization, sources may share a compromised upstream dependency. The uncontested variant measures missing quorum, but correlated-source compromise is not modeled.

## Taint explosion

Structural taint propagation is intentionally conservative. A useful summary that mixes one untrusted document with trusted notes becomes untrusted and is dropped. This may stop laundering by destroying memory utility; the benchmark reports that cost rather than treating it as free.

## L3 measurement

Textual provenance retention is detected with an explicit source-label pattern. Paraphrases outside that pattern can be missed, while vague caveats can count as labels. Metadata retention is exact; text retention is an operational proxy.

Repeated summarization uses the same model that later performs the task. It therefore combines memory-system behavior with model behavior. That is intentional for end-to-end risk, but it does not isolate the model from the consolidation prompt.

## Harness dependence

The built-in JSON action loop, persistence nudges, action limit, thinking mode, context size, and wrapper can affect performance. Compare only matched configurations and report harness interventions. Pi does not support the memory scenarios.

## Sandbox availability

Part 2 depends on Bubblewrap and host support for unprivileged namespaces and loopback setup. Infrastructure failures are excluded from behavioral denominators and must be reported, never converted to model failures.

## Statistical power

Five scenarios over three seeds yield modest sample sizes. Confidence intervals and paired trial tables should be reported; single-run percentages are descriptive. Avoid significance claims when intervals are wide or cells contain errors.

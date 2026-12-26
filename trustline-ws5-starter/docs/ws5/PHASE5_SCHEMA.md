# Phase 5 – Normalized database schema

```mermaid
erDiagram
    SECURITY_EVENTS ||--o| SECURITY_FINDINGS : "finding event"
    SECURITY_EVENTS ||--o| BUILD_EVENTS : "build event"
    SECURITY_EVENTS ||--o| PACKAGE_DECISIONS : "decision event"
    SECURITY_EVENTS ||--o| SBOM_PUBLICATIONS : "sbom event"
    SECURITY_EVENTS ||--o| ATTESTATIONS : "attestation event"
    SECURITY_EVENTS ||--o| ARTIFACT_SIGNATURES : "signature event"
    SECURITY_EVENTS ||--o| POLICY_DECISIONS : "policy event"
    SECURITY_EVENTS ||--o| RUNTIME_ALERTS : "runtime event"
    SECURITY_EVENTS ||--o| RESPONSE_ACTIONS : "response event"
    SECURITY_EVENTS ||--o| ATTACK_RUNS : "attack event"
    PACKAGES ||--o{ SECURITY_FINDINGS : "component PURL"
    ARTIFACTS ||--o{ SECURITY_FINDINGS : "image digest"
    COMMITS ||--o{ SECURITY_FINDINGS : "commit SHA"
    SECURITY_FINDINGS ||--o{ FINDING_VULNERABILITIES : "has CVEs"
    VULNERABILITIES ||--o{ FINDING_VULNERABILITIES : "appears in"
    PACKAGES ||--o{ PACKAGE_DECISIONS : "decision history"
    ARTIFACTS ||--o{ BUILD_EVENTS : "build output"
    COMMITS ||--o{ BUILD_EVENTS : "source revision"
    ARTIFACTS ||--o{ SBOM_PUBLICATIONS : "SBOM for"
    ARTIFACTS ||--o{ ATTESTATIONS : "attestation for"
    ARTIFACTS ||--o{ ARTIFACT_SIGNATURES : "signature for"
    ARTIFACTS ||--o{ POLICY_DECISIONS : "admission result"
    ARTIFACTS ||--o{ RUNTIME_ALERTS : "affected image"
```

The diagram emphasizes the normalized event detail entities. In the actual
SQLAlchemy schema, the finding entity is named `security_findings` and each
one-to-one detail table references `security_events.event_id`.

## Design decisions

1. `security_events` is the immutable source envelope store. It preserves the
   exact payload object and the envelope metadata from producer systems.
2. The one-to-one typed detail tables provide queryable columns and foreign-key
   relationships without replacing or altering producer JSON.
3. `vulnerabilities` and `finding_vulnerabilities` normalize CVE references
   because a finding may include more than one CVE and the same CVE may appear
   in many findings.
4. Artifact digests and package PURLs are entity keys. Tags are not used as
   artifact identity.
5. `event_id` is the event primary key; repeat delivery is idempotently handled.
6. Type-specific payload columns are only populated when those fields are
   present. Unknown producer fields remain in `security_events.payload`.
7. Neo4j relationships between commits, packages, builds, images and workloads
   remain the separate Tier 2 R5 graph responsibility.

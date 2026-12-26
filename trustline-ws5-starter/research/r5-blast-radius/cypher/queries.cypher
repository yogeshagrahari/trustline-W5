// R5 graph identity constraints for Neo4j 5.
CREATE CONSTRAINT package_key_unique IF NOT EXISTS
FOR (n:Package) REQUIRE n.key IS UNIQUE;

CREATE CONSTRAINT package_version_purl_unique IF NOT EXISTS
FOR (n:PackageVersion) REQUIRE n.purl IS UNIQUE;

CREATE CONSTRAINT commit_sha_unique IF NOT EXISTS
FOR (n:Commit) REQUIRE n.sha IS UNIQUE;

CREATE CONSTRAINT build_id_unique IF NOT EXISTS
FOR (n:Build) REQUIRE n.build_id IS UNIQUE;

CREATE CONSTRAINT artifact_digest_unique IF NOT EXISTS
FOR (n:Artifact) REQUIRE n.digest IS UNIQUE;

CREATE CONSTRAINT workload_name_unique IF NOT EXISTS
FOR (n:Workload) REQUIRE n.name IS UNIQUE;

// If a finding contains both component PURL and artifact digest, it supplies
// an evidence-backed package-version-to-image relationship.
MATCH (pv:PackageVersion {purl: $component})-[:PRESENT_IN]->(a:Artifact)
RETURN DISTINCT a.digest AS artifact_digest;

// Builds that produced an image observed to contain the package version.
MATCH (pv:PackageVersion {purl: $component})-[:PRESENT_IN]->(a:Artifact)<-[:PRODUCED]-(b:Build)
OPTIONAL MATCH (b)-[:BUILT_FROM]->(c:Commit)
RETURN DISTINCT b.build_id AS build_id,
       b.run_id AS run_id,
       b.completed_at AS completed_at,
       c.sha AS commit_sha,
       a.digest AS artifact_digest
ORDER BY completed_at, build_id;

// Workloads where the artifact was observed by a runtime alert.
MATCH (pv:PackageVersion {purl: $component})-[:PRESENT_IN]->(a:Artifact)
      -[:OBSERVED_IN]->(w:Workload)
RETURN DISTINCT w.name AS workload, a.digest AS artifact_digest;

// Builds on a UTC calendar date.
MATCH (pv:PackageVersion {purl: $component})-[:PRESENT_IN]->(a:Artifact)<-[:PRODUCED]-(b:Build)
WHERE date(b.completed_at) = date($used_on)
OPTIONAL MATCH (b)-[:BUILT_FROM]->(c:Commit)
RETURN DISTINCT b.build_id AS build_id,
       b.completed_at AS completed_at,
       c.sha AS commit_sha,
       a.digest AS artifact_digest
ORDER BY completed_at, build_id;

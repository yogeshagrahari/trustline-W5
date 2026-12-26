# WS5 Technical Viva Workbook

**Purpose:** Practice explaining the WS5 implementation in simple Hinglish. Read the question, answer aloud, then reproduce the relevant flow or command on your own machine. Do not claim a live PostgreSQL, Docker, Neo4j or cross-workstream test until you have actually run it.

## A. Project and architecture

### 1. What is TrustLine?
TrustLine ek self-hosted Secure Software Supply Chain aur DevSecOps platform hai. Iske six workstreams source code, dependencies, CI/CD, evidence/admission, control plane aur runtime/attack validation cover karte hain.

### 2. What is your responsibility in WS5?
Mera WS5 Control Plane hai. Ye baaki workstreams se security events receive karta hai, Bearer token aur schema validate karta hai, data PostgreSQL mein persist karta hai aur authenticated query APIs expose karta hai. Tier 2 mein Neo4j blast-radius research bhi hai.

### 3. Why is WS5 called the brain of TrustLine?
Kyuki alag-alag workstreams ke findings aur events ek central jagah par collect hote hain. WS5 in records ko searchable banata hai aur artifact/package ke context mein present karta hai.

### 4. Explain the high-level data flow.
Producer → FastAPI → Bearer authentication → Pydantic validation → PostgreSQL transaction → authenticated query API. R5 enabled hone par event ka graph projection Neo4j mein bhi hota hai.

### 5. Why does PostgreSQL remain primary when Neo4j exists?
PostgreSQL original event history aur normalized records ka durable source hai. Neo4j relationship traversal aur blast-radius query ke liye derived projection hai. Graph unavailable ho to PostgreSQL record event ko recover/replay karne ka basis deta hai.

## B. API and event contracts

### 6. What is an API?
API ek defined interface hai jisse do software components request/response ke through communicate karte hain. WS1–WS6 Control Plane ke REST endpoints call karte hain.

### 7. What is REST?
REST HTTP methods aur resource URLs ka use karke services ke beech communication style define karta hai. WS5 GET queries aur POST event ingestion provide karta hai.

### 8. What is the common event envelope?
Har incoming event ka outer structure: `schema_version`, `event_id`, `event_type`, `timestamp`, `producer`, `subject`, `payload`. Ye batata hai event kisne bheja, kis type ka hai aur kis subject se related hai.

### 9. Event envelope aur finding format mein kya difference hai?
Envelope transport/wrapper structure hai. Finding payload ek specific security detection ka detail format hai. Sirf `finding` event ke payload par Section 5.5 ka common finding model apply hota hai.

### 10. Name the ten event types.
`finding`, `package_decision`, `build_completed`, `sbom_published`, `attestation_published`, `artifact_signed`, `policy_decision`, `runtime_alert`, `response_action`, `attack_run`.

### 11. Why is severity restricted to five values?
Taaki workstreams same priority vocabulary use karein: `critical`, `high`, `medium`, `low`, `info`. Isse filters aur aggregate metrics consistent rehte hain.

### 12. Why are PURLs used for packages?
PURL yani Package URL, package ecosystem/name/version ko standard form mein identify karta hai, jaise `pkg:pypi/urllib3@2.0.0`. Package name alone ambiguous ho sakta hai.

### 13. Why use image digest instead of `latest` tag?
Digest content fingerprint hai. Tag move ya overwrite ho sakta hai, lekin digest specific image content ko identify karta hai.

### 14. Why preserve the original event payload?
Auditability aur future compatibility ke liye. Typed detail tables query ko easy banate hain, lekin original producer event ko retain karne se information loss aur forced format conversion avoid hota hai.

### 15. Explain HTTP 202, 422, 401 and 503 in this service.
202 means event accepted/duplicate acknowledged. 422 means request schema invalid. 401 means caller token missing/incorrect. 503 means required server configuration or dependency (database, enabled Neo4j projection) unavailable.

## C. Authentication and validation

### 16. What is Bearer token authentication?
Client `Authorization: Bearer <token>` header bhejta hai. Backend configured secret se compare karta hai. Token ko URL, browser storage, source code ya logs mein nahi rakhna chahiye.

### 17. What is Pydantic?
Python data validation library. WS5 mein Pydantic model incoming JSON fields, types, UUID aur timestamp validate karta hai before handler logic runs.

### 18. Why validate before persisting?
Invalid or malformed records database mein enter na hon. Validation contract compliance aur downstream query reliability improve karti hai.

### 19. What is idempotency?
Same operation ko retry karne se duplicate side effect nahi hona chahiye. WS5 uses unique `event_id`; a repeated ID is acknowledged as duplicate without inserting a second event.

### 20. Does UUID idempotency stop every replay attack?
Nahi. Same UUID duplicates ko control karta hai, lekin attacker same logical event ko new UUID se bhej sakta hai. Producer signature verification, timestamp window ya stronger anti-replay controls separately design karne honge.

## D. Database and persistence

### 21. What is SQLAlchemy?
SQLAlchemy Python SQL toolkit/ORM hai. ORM Python model classes ko relational database tables se map karta hai.

### 22. What is Alembic?
Alembic database schema migration tool hai. Migration files versioned schema changes record karte hain, taaki environments controlled way mein upgrade/downgrade kar sakein.

### 23. Why normalize the database?
Common identities aur event-specific details alag tables mein rakhne se duplication kam hota hai aur foreign-key relationships enforce hote hain. Original JSON event separately retain hota hai.

### 24. What is a primary key and foreign key?
Primary key table row ki unique identity hai. Foreign key doosri table ke record ko reference karti hai aur valid relationships enforce karti hai.

### 25. What is a database transaction?
Related writes ko one logical unit mein execute karna. Agar finding detail insert fail ho, transaction rollback source event insert ko bhi rollback kar sakti hai.

### 26. Why use UTC timestamps?
Different machines/timezones ke event times compare aur order karna easier hota hai. TrustLine ISO 8601 UTC timestamp contract define karta hai.

### 27. Why use PostgreSQL 16 instead of SQLite in production?
Guide PostgreSQL 16 select karta hai for the shared lab environment. SQLite is only a lightweight test adapter here; it does not prove PostgreSQL-specific JSON types, locks, connection pool or migration behavior.

### 28. What does `/health` check?
It is a readiness check that verifies the configured event store/database can answer a health query. It is protected by the API token and returns 503 when PostgreSQL is unavailable.

## E. Event evidence semantics

### 29. Why is evidence presence not the same as verification?
Receiving an SBOM, signature or provenance event only shows that a producer reported it. WS5 does not independently verify the signature or provenance in this implementation.

## F. R5 Neo4j

### 30. What is a graph database?
Graph database nodes aur relationships store karti hai. Ye connected entities ke traversal queries ke liye useful hai, jaise package → image → build → workload.

### 31. What is Cypher?
Neo4j ki graph query language hai. Isme `MATCH` existing nodes/relationships find karta hai, aur `MERGE` matching structure ko reuse/create karta hai.

### 32. Why use Cypher parameters?
User input ko query string mein concatenate karne ke bajay parameters dene se query structure aur data separate rehte hain. Isse injection risk reduce hota hai.

### 33. What does blast radius mean?
Agar particular package/version compromised ho jaye, toh kaunse builds, artifacts aur known workloads potentially affected ho sakte hain. Ye event-derived impact estimate hai, exploitability proof nahi.

### 34. Can SBOM component count alone prove a package exists in an image?
Nahi. Count sirf quantity batata hai, component identities nahi. Package-to-image edge tabhi banate hain jab event evidence mein package PURL aur artifact digest dono hon.

### 35. Why distinguish admission-allowed workload from runtime-observed workload?
Admission allow ka matlab controller ne deployment request allow ki. Ye proof nahi ki workload actually start hua. Runtime alert workload observation ka alag evidence de sakta hai.

### 36. What happens if Neo4j is down?
PostgreSQL is primary. With R5 enabled, failed graph projection returns a retryable 503 after the event has been persisted. Producer retries same event ID, and graph writes use `MERGE`. A rebuild script can replay persisted events.

## G. Security, integration and honest limitations

### 37. What is CORS?
Browser security policy jo control karti hai ki kaunse origins browser se API call kar sakte hain. WS5 CORS ko default se disabled rakhta hai; zarurat par explicit allowed origins configure kiye ja sakte hain aur wildcard origins reject hote hain.

### 38. How is SQL injection addressed?
Application uses SQLAlchemy parameterized operations rather than concatenating untrusted values into SQL. Tests also include SQL-injection-like input cases. Still, testing cannot prove complete absence of vulnerabilities.

### 39. Why is rate limiting not implemented?
It is a known outstanding control. Before enforcing limits, workstreams ko valid event-size and throughput needs coordinate karni hongi so legitimate events are not rejected.

### 40. Which checks are still pending on the real lab machine?
Python 3.11 execution, PostgreSQL 16/Docker startup, Neo4j 5/Bolt integration, WS4 root Makefile integration, Gitleaks/container scanning, and real WS1–WS6 producer event integration.

### 41. Why can't you claim complete project integration?
No shared GitHub repository or running producer services were provided in this workspace. We ran local API tests and mocked HTTP flows, not a real six-workstream integrated deployment.

### 42. What would you do next if the live health check returns 503?
Check whether `control-plane` and `postgres` containers are running, inspect PostgreSQL health and logs, confirm `.env` variables and network, then verify Alembic migration head. Do not expose the database password or token when sharing logs.

## 3–4 minute demonstration script

1. **0:00–0:30 – Context:** Explain that WS5 centralizes events from the other five workstreams.
2. **0:30–1:00 – Contract:** Show one common event fixture and identify envelope fields and `event_type`.
3. **1:00–1:45 – API:** Start API and show protected `/health`; send one valid fixture and show HTTP 202; send invalid finding and show HTTP 422.
4. **1:45–2:20 – Persistence:** Show the migration head and query the `security_events` table in PostgreSQL 16 after live lab verification is available.
5. **2:20–3:10 – R5:** After Neo4j 5 is running, show a graph and blast-radius response. Explain that membership depends on the evidence in incoming events.
6. **3:10–4:00 – Limitations:** State clearly which tests were local automated tests and which real-lab checks remain open.

## Practice rule

For each answer, be ready to point to the actual file, explain its role, run the related command, show its expected output and describe one failure mode. Do not memorize an answer that you cannot demonstrate.

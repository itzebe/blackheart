# Java

`blackheart/ingest/java.py` recovers a Java service's attack surface and
`blackheart/ingest/java_flags.py` turns it into category-linked leads. The
scanner is lexer-grade, not a compiler: it is honest about what it could not
parse, and a flag is a lead, never a finding.

## What the scanner recovers

- packages, classes, interfaces, enums and records (with `extends`/`implements`);
- class annotations (`@RestController`, `@Controller`, `@Service`, ...);
- methods with their annotations, modifiers, parameters, return type, body and
  call sites;
- fields with their annotations, modifiers, declared type and initializer;
- entry points: an HTTP mapping (`@GetMapping`, `@PostMapping`,
  `@RequestMapping`, ...), a servlet method (`doGet`/`doPost`/`service`),
  `main`, or a public method on an annotated controller/service/component.

A test tree is excluded by default (`test/`, `tests/`, `src/test/`,
`*Test.java`, `*Tests.java`, `*IT.java`): a test that calls a service is not an
unprivileged entry point of that service. Unreadable files are recorded in
`errors`, never silently skipped.

## Rules and their limits

| rule | category | fires when |
|---|---|---|
| `java-sql-injection` | `state-inconsistency` | `executeQuery`/`executeUpdate`/`execute` runs a string built from a request value, with no `PreparedStatement`/`?` |
| `java-command-injection` | `state-inconsistency` | `Runtime.exec`/`ProcessBuilder` receives a request value or a concatenation |
| `java-deserialization` | `state-inconsistency` | `new ObjectInputStream(...)` / `readObject()` on a reachable path |
| `java-path-traversal` | `info-disclosure` | `new File`/`Paths.get`/`FileInputStream` opens a request value with no `getCanonicalPath`/`normalize`/`startsWith` guard |
| `java-weak-crypto` | `info-disclosure` | `MessageDigest`/`Cipher` names MD5, SHA-1, DES, RC4 or AES/ECB |
| `java-unguarded-state-change` | `access-control` | an entry point writes a field or calls `save`/`delete`/`update`/... with no `@PreAuthorize`/`@Secured`/`@RolesAllowed` or in-body authorization check |
| `java-ssrf` | `access-control` | `new URL`, `RestTemplate`, `WebClient` or `HttpClient` fetches a request value with no allow-list |
| `java-unbounded-read` | `denial-of-service` | a servlet request stream is read with `readAllBytes`/`readNBytes` and no `ContentLength`/`LimitedInputStream`/size cap |
| `java-open-redirect` | `auth-bypass` | `sendRedirect` receives a request value |
| `java-hardcoded-secret` | `info-disclosure` | a field named like a credential is initialized with a string literal |

The guarded twin must not fire; `tests/test_ingest_java.py` pins every rule
against its guarded twin. The rules read the **raw** method body (string
literals preserved) for the literal checks and the stripped body for structure,
so a constant command or a `SHA-256` digest is not a false positive.

## What is still not covered

- A Spring annotation is applied by a runtime proxy; a static scanner does not
  prove the guard is installed. The `java-unguarded-state-change` rule treats a
  recognized annotation or in-body check as a guard and a miss is a miss.
- The scanner recovers the surface and leads. It does not synthesize an
  executable model of a Java service, so a Java target is not certified by the
  bounded-exhaustive certifier. The Go and Rust scanners have the same limit.
- Android and server JVM differ; test the runtime the product ships.
- Lombok, generated sources and annotation processors are not expanded; a
  generated setter is not seen unless the generated source is in the tree.

## Toolchain registry

`Java` is registered in `blackheart/toolchain/__init__.py` (verified
2026-12-10) with JUnit 5, Maven, Gradle, SpotBugs, Semgrep and OWASP
Dependency-Check, and their official documentation. A Java target with no
registered tool is `BLOCKED` at `compat check`, never clean.

## Commands

```bash
blackheart ingest path/to/service --language java
blackheart ingest path/to/service --language java --json
```

The JSON payload carries the recovered surface, the entry points, the leads and
the language-coverage ledger.

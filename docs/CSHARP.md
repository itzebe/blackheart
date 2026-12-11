# C#

`blackheart/ingest/csharp.py` recovers a C# / ASP.NET service's attack surface
and `blackheart/ingest/csharp_flags.py` turns it into category-linked leads. The
scanner is lexer-grade, not a compiler: it is honest about what it could not
parse, and a flag is a lead, never a finding.

## What the scanner recovers

- namespaces (block-scoped and file-scoped);
- classes, interfaces, structs, records and enums (including `record class` /
  `record struct`);
- class attributes (`[ApiController]`, `[Route("...")]`, ...) and
  `ControllerBase`/`Controller` inheritance;
- methods with their attributes, modifiers, parameters, return type, body and
  call sites;
- fields with their attributes, modifiers, declared type and initializer;
- entry points: an HTTP action (`[HttpGet]`, `[HttpPost]`, `[HttpPut]`,
  `[HttpDelete]`, `[HttpPatch]`, `[Route]`, `[AcceptVerbs]`), `Main`, or a
  public method on an `[ApiController]` / `ControllerBase` type.

A test tree is excluded by default (`test/`, `tests/`, `*Test.cs`, `*Tests.cs`):
a test that calls a service is not an unprivileged entry point of that service.
Unreadable files are recorded in `errors`, never silently skipped. The noise
stripper blanks comments and every string form (regular, verbatim `@"..."`,
interpolated `$"..."`, interpolated-verbatim `$@"..."`, raw `"""..."""`) while
preserving offsets, so brace matching never breaks on a `"` inside a string.

## Rules and their limits

| rule | category | fires when |
|---|---|---|
| `csharp-sql-injection` | `state-inconsistency` | `new SqlCommand(...)` (or Npgsql/MySql/Sqlite) builds its SQL from a request value or a concatenation, with no `@` parameter / `SqlParameter` / `AddWithValue` |
| `csharp-command-injection` | `state-inconsistency` | `Process.Start(...)` receives a request value or a concatenation |
| `csharp-deserialization` | `state-inconsistency` | `BinaryFormatter`/`SoapFormatter`/`NetDataContractSerializer`/`JavaScriptSerializer`/`LosFormatter`, `TypeNameHandling.Auto/All/Objects`, or `Deserialize(...)` on a reachable path |
| `csharp-path-traversal` | `info-disclosure` | `File.ReadAllText`/`File.OpenRead`/`new FileStream`/`new StreamReader(<path>)` opens a request value with no `Path.GetFullPath`/`StartsWith`/`Path.GetFileName` guard (a `new StreamReader(request.Body)` body read is **not** a path) |
| `csharp-weak-crypto` | `info-disclosure` | `MD5`/`SHA1`/`DES`/`RC2`/`TripleDES.Create()`, `CipherMode.ECB`, or a `*CryptoServiceProvider` |
| `csharp-unguarded-state-change` | `access-control` | an entry point writes a field or calls `SaveChanges`/`Add`/`Remove`/`Update`/`ExecuteNonQuery`/... with no `[Authorize]`/`[RequireAuthorization]` or in-body authorization check |
| `csharp-ssrf` | `access-control` | `HttpClient`/`WebRequest.Create`/`WebClient`/`new Uri`/`GetAsync`/`GetStringAsync` fetches a request value with no allow-list |
| `csharp-unbounded-read` | `denial-of-service` | a request body/stream (`Request.Body`, `Request.InputStream`, `HttpContext.Request.Body`) is read with `ReadToEnd`/`ReadAllBytes`/`CopyTo` and no `ContentLength`/`MaxRequestBodySize`/size cap |
| `csharp-open-redirect` | `auth-bypass` | `Response.Redirect`/`Redirect` receives a request value |
| `csharp-hardcoded-secret` | `info-disclosure` | a field named like a credential is initialized with a string literal |

The guarded twin must not fire; `tests/test_ingest_csharp.py` pins every rule
against its guarded twin. The rules read the **raw** method body (string
literals preserved) for the literal checks and the stripped body for structure,
so a constant command or a `SHA256` digest is not a false positive.

## What is still not covered

- An ASP.NET attribute is applied by the framework pipeline; a static scanner
  does not prove the guard is installed. The `csharp-unguarded-state-change`
  rule treats a recognized attribute or in-body check as a guard and a miss is
  a miss.
- Expression-bodied members (`public int X => ...;`) and generic methods
  (`Get<T>(...)`) are not recovered as methods; they are a named limit, not a
  silent skip.
- The scanner recovers the surface and leads. It does not synthesize an
  executable model of a C# service, so a C# target is not certified by the
  bounded-exhaustive certifier. The Java, Go, PHP and Rust scanners share this
  limit.
- .NET Framework and modern .NET differ; test the runtime the product ships.

## Toolchain registry

`C#` is registered in `blackheart/toolchain/__init__.py` (verified 2026-12-10)
with xUnit, NUnit, MSTest, the .NET CLI, Roslyn analyzers, Semgrep and
`dotnet list package`, and their official documentation. A C# target with no
registered tool is `BLOCKED` at `compat check`, never clean.

## Commands

```bash
blackheart ingest path/to/service --language csharp
blackheart ingest path/to/service --language csharp --json
```

The JSON payload carries the recovered surface, the entry points, the leads and
the language-coverage ledger.

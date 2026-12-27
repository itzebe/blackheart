# PHP

`blackheart/ingest/php.py` recovers a PHP web service's attack surface and
`blackheart/ingest/php_flags.py` turns it into category-linked leads. The
scanner is lexer-grade, not a compiler: it is honest about what it could not
parse, and a flag is a lead, never a finding.

## What the scanner recovers

- namespaces, classes, interfaces, traits and enums;
- methods with their modifiers (`public`/`private`/`protected`, `static`,
  `abstract`, `final`), parameters, return type, body and visibility;
- fields (`private $value;`) and class constants (`private const API_KEY = ...`);
- entry points: a public method that is not a PHP magic method (`__construct`,
  `__get`, `__call`, ...). PHP's default method visibility is public.

A test tree is excluded by default (`test/`, `tests/`, `*Test.php`): a test that
calls a service is not an unprivileged entry point of that service. Unreadable
files are recorded in `errors`, never silently skipped.

## Rules and their limits

| rule | category | fires when |
|---|---|---|
| `php-eval` | `state-inconsistency` | `eval(...)` on a reachable path |
| `php-command-injection` | `state-inconsistency` | `system`/`exec`/`shell_exec`/`passthru`/`popen`/`proc_open` (or a backtick command) runs with no `escapeshellarg`/`escapeshellcmd` |
| `php-sql-injection` | `state-inconsistency` | `mysqli_query`/`->query`/`->exec` runs a string built from a request value, with no `->prepare`/`bindParam`/`bindValue` |
| `php-file-inclusion` | `access-control` | `include`/`require` includes a request value with no `basename`/`realpath`/allow-list |
| `php-deserialization` | `state-inconsistency` | `unserialize(...)` on untrusted data with no `allowed_classes` |
| `php-weak-hash` | `info-disclosure` | `md5`/`sha1` used for a security property |
| `php-upload` | `access-control` | `move_uploaded_file` moves a file with no `getimagesize`/`mime_content_type`/`finfo_`/`pathinfo` validation |
| `php-ssrf` | `access-control` | `curl_init`/`file_get_contents`/`fopen` fetches a request value with no allow-list |
| `php-unguarded-state-change` | `access-control` | an entry point writes `$this->...` with no authorization guard |
| `php-hardcoded-secret` | `info-disclosure` | a field named like a credential is initialized with a string literal |

The guarded twin must not fire; `tests/test_ingest_php.py` pins every rule
against its guarded twin. The rules read the **raw** method body (string
literals and `$vars` preserved) for the checks and the stripped body for
structure, so `escapeshellarg($cmd)` or a prepared statement is not a false
positive.

## What is still not covered

- A framework route is applied at runtime; a static scanner does not prove the
  method is reachable. The `php-unguarded-state-change` rule treats a recognized
  guard or in-body check as a guard and a miss is a miss.
- The scanner recovers the surface and leads. It does not synthesize an
  executable model of a PHP service, so a PHP target is not certified by the
  bounded-exhaustive certifier. The Java, Go and Rust scanners have the same
  limit.
- `eval`/`include` of an obfuscated or base64-encoded payload is not decoded; the
  lead names the call, not the payload.
- A dynamic call (`$method()`, `call_user_func`) is a gap, not a modelled call.

## Toolchain registry

`PHP` is registered in `blackheart/toolchain/__init__.py` (verified 2026-12-10)
with PHPUnit, Composer, Psalm, PHPStan, Semgrep and Composer Audit, and their
official documentation. A PHP target with no registered tool is `BLOCKED` at
`compat check`, never clean.

## Commands

```bash
blackheart ingest path/to/service --language php
blackheart ingest path/to/service --language php --json
blackheart interrogate path/to/service --language php
```

The JSON payload carries the recovered surface, the entry points, the leads and
the language-coverage ledger.

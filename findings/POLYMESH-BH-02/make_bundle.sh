#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

cp FINDING_BH-02.md SUBMISSION/02_TECHNICAL_REPORT.md

{
  echo '# POLYMESH-BH-02 — Submission bundle'
  echo
  echo 'This bundle contains the finding, the email draft, the PoC, the reproduction steps, the fresh test evidence, and the supporting notes. Nothing has been sent.'
  echo
  echo '## Contents'
  echo
  echo '1. Finding report'
  echo '2. Email draft'
  echo '3. PoC test source'
  echo '4. PoC patch'
  echo '5. Reproduction'
  echo '6. Scope and eligibility'
  echo '7. Source references'
  echo '8. Audit dedupe'
  echo '9. Fresh reproduction evidence'
  echo '10. Latest release evidence (v8.2.1)'
  echo
  echo '---'
  echo
  echo '# 1. Finding report'
  echo
  cat FINDING_BH-02.md
  echo
  echo '---'
  echo
  echo '# 2. Email draft'
  echo
  cat SUBMISSION/01_EMAIL.txt
  echo
  echo '---'
  echo
  echo '# 3. PoC test source'
  echo
  cat SUBMISSION/04_poc_test.rs
  echo
  echo '---'
  echo
  echo '# 4. PoC patch'
  echo
  echo '```diff'
  cat SUBMISSION/03_poc_tests.patch
  echo '```'
  echo
  echo '---'
  echo
  echo '# 5. Reproduction'
  echo
  cat SUBMISSION/05_REPRODUCTION.md
  echo
  echo '---'
  echo
  echo '# 6. Scope and eligibility'
  echo
  cat SUBMISSION/06_SCOPE_AND_ELIGIBILITY.md
  echo
  echo '---'
  echo
  echo '# 7. Source references'
  echo
  cat SUBMISSION/07_SOURCE_REFERENCES.md
  echo
  echo '---'
  echo
  echo '# 8. Audit dedupe'
  echo
  cat SUBMISSION/08_AUDIT_DEDUPE.md
  echo
  echo '---'
  echo
  echo '# 9. Fresh reproduction evidence'
  echo
  cat evidence/bh02_fresh_repro.log
  echo
  echo '---'
  echo
  echo '# 10. Latest release evidence (v8.2.1)'
  echo
  cat evidence/bh02_v821_repro.log
} > BUNDLE.md

echo "wrote BUNDLE.md ($(wc -l < BUNDLE.md) lines)"

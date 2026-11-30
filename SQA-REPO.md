# SQA Report

Completed tasks:
- [x] Implemented fuzzer of 10 parser/scanner functions
- [x] Integrated the fuzzer into the GitHub actions workflow
- [x] Added forensics into the project
- [x] Added GitHub actions workflow to run tests

How to identify implementation:
- Fuzzing: `fuzz.py` 
- Forensics: look for `logger.info()`/`logger.error()` calls in KubeSec source
- CI integration: `.github/workflows/python.build.yml`
- All outputs from my personal runs: `outputs/`

How to replicate:
- Run `fuzz.py` to get fuzz results (run from repo root)
- Run `main.py ./TEST_ARTIFACTS/` to get scanner log and slikube output (run from KubeSec folder)
- CI runs on push

What we learned:
- Tests that run in CI need to be written such that they can operate in the isolated environment the CI runner (i.e., GitHub actions) provides, otherwise the CI runs will fail.
    - E.g., hardcoded file paths completely break the CI tests
- When configured properly, CI is a great tool to get instant feedback regarding regressions, and integrating fuzzing on top of standard testing can greatly increase the amount of potential bugs that are caught.
- Adding forensics into an application can increase the ability to spot bugs or identify malicious/unintended behavior.

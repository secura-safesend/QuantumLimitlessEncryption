# Security policy

QLE is experimental and unaudited. Do not use it to protect real data yet.

## Reporting a problem

Please report suspected vulnerabilities in the design, the specification or the code
privately, using GitHub's "Report a vulnerability" button under the Security tab of
this repository. Please do not open a public issue for a suspected vulnerability.

Reports about the specification are as welcome as reports about code: an ambiguity that
lets two implementations disagree is a security bug.

## What to expect

This is a small project with no security team and no promised response time. A report
that is confirmed is fixed in public, recorded in `CHANGELOG.md` and credited to you
unless you ask otherwise. If you have had no reply after 30 days, you are welcome to
publish what you found.

## Scope

In scope: the specifications of both format versions (`docs/SPEC.md`,
`docs/SPEC-V1.md`), the Rust library and tool (`rust/`), the Python reference
(`reference/`), the WebAssembly bindings and website (`wasm/`, `site/`), the website's
server function (`netlify/`), the test vectors, and the CI workflow
(`.github/workflows/`). There is no bug bounty; credit is given in the changelog. Known and accepted limitations are listed in `docs/KNOWN-ISSUES.md`.

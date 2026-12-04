# Security policy

QLE is experimental and unaudited. Do not use it to protect real data yet.

## Reporting a problem

Please report suspected vulnerabilities in the design, the specification or the code
privately, using GitHub's "Report a vulnerability" button under the Security tab of
this repository. Please do not open a public issue for a suspected vulnerability.

Reports about the specification are as welcome as reports about code: an ambiguity that
lets two implementations disagree is a security bug.

## Scope

In scope: the specification (`docs/SPEC.md`), the Rust library and tool (`rust/`), the
Python reference (`reference/`), the WebAssembly bindings and website (`wasm/`,
`site/`), and the test vectors. There is no bug bounty; credit is given in the changelog. Known and accepted limitations are listed in `docs/KNOWN-ISSUES.md`.

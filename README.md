# reqwest-unverify-ida

An IDAPython tool that locates and patches the **NoVerifier** TLS
certificate-verification bypass in Rust [`reqwest`](https://github.com/seanmonstar/reqwest)/`rustls`
binaries.

When a `reqwest` client is built with `.danger_accept_invalid_certs(true)`, the
crate installs an internal `NoVerifier` certificate verifier that accepts any
server certificate. `reqwest-unverify-ida` walks IDA's own cross-references from the
`"NoVerifier"` string to the exact branch that decides whether that verifier is
installed, so you can find it on any build and flip it without hunting for
addresses.


## How it works

```
[1] "NoVerifier" string
      │  xref  (offset load from code)
[2] <NoVerifier as Debug>::fmt thunk
      │  xref  (pointer slot in the trait-object vtable)
[3] NoVerifier vtable   [drop, size=0, align=1, fmt, verify_server_cert, ...]
      │  xref  (the `lea` that loads the vtable base)
[4] install site:  the `lea` that stores the vtable into the Arc<dyn> fat pointer
      │  predecessor walk to the boolean flag check
[5] condition:  cmp byte [accept_invalid_certs], 0/1  /  jcc
```

Two details make it reliable across builds:

- **Install-site disambiguation.** A vtable can be referenced from more than one
  place (e.g. a `Debug`/iterator use). `unverify` picks the reference whose
  loaded pointer is *stored into memory* (the real `Arc<dyn ServerCertVerifier>`
  fat pointer), not one passed straight into a call.
- **Flag-guard + polarity.** From the install site it walks predecessor blocks
  to the boolean `accept_invalid_certs` check (skipping incidental length/
  capacity guards), then derives the patch direction from whether the branch's
  taken edge leads toward or away from the install.

## Usage

In IDA: **File → Script file…** (Alt+F7) → `unverify.py`. It prints the
chain, annotates the database, jumps to the condition, and offers to patch.


## Tested on

reqwest **0.12.23 – 0.13.4** (the 10 latest releases: 0.12.24, 0.12.25, 0.12.26,
0.12.27, 0.12.28, 0.13.0, 0.13.1, 0.13.2, 0.13.3, 0.13.4). on both Windows (MSVC)
and Linux (ELF/PIE).

## License

MIT — see [LICENSE](LICENSE).

# tls-p256-scan

Checks whether the TLS certificate chain of a host uses P-256 (secp256r1) keys.

For each hostname the tool connects, reads the chain the server sends, and adds the root certificate from the system trust store. It does not validate trust, so expired or self-signed servers are still scanned.

| Result | Meaning |
| ------ | ------- |
| `PASS` (green) | No certificate in the chain uses P-256. |
| `LEAF` (yellow) | Only the domain (leaf) certificate uses P-256. |
| `FAIL` (red) | An intermediate or root CA certificate uses P-256. |
| `ERROR` (red) | The host could not be resolved, reached or did not send a certificate. |

## Build

Requires Rust, plus cmake and a C compiler for the aws-lc crypto provider.

```
cargo build --release
```

## Usage

```
tls-p256-scan [-v|-vv] <hostname[:port]>...
```

Hosts are checked one after the other. The port defaults to 443.

```
$ tls-p256-scan github.com devolutions.net
FAIL github.com
LEAF devolutions.net
```

The exit code is the worst result seen: `0` all PASS, `1` LEAF, `2` FAIL, `3` ERROR. It is also `2` when no hostname is given.

### Verbose output

`-v` adds the name and key type of each certificate, from the leaf to the root, on the same line:

```
$ tls-p256-scan -v github.com
FAIL github.com [github.com: EC P-256, Sectigo Public Server Authentication CA DV E36: EC P-256, Sectigo Public Server Authentication Root E46 (root): EC P-384]
```

`-vv` shows the same details with one certificate per indented line:

```
$ tls-p256-scan -vv github.com
FAIL github.com
    github.com: EC P-256
    Sectigo Public Server Authentication CA DV E36: EC P-256
    Sectigo Public Server Authentication Root E46 (root): EC P-384
```

If the server sends a cross-signed root, it is replaced by the matching self-signed root from the system store, as browsers do. A root that is missing from the store is flagged in the output, for example `(root, not in system store)`.

## License

Apache-2.0

### What is this library?
---
Okrta (One Key To Rule Them All) is a library that implements [BIP 0032](https://en.bitcoin.it/wiki/BIP_0032), [BIP 0039](https://en.bitcoin.it/wiki/BIP_0039) and [SLIP 0010](https://slips.readthedocs.io/en/latest/slip-0010/).

It provides a user-friendly API to facilitate generating Hierarchical Deterministic Wallets (HDWs), and importing and exporting a subset of Nodes for a specific purpose. 

### Proposal Implementations
---
- [x] [BIP 0032](https://en.bitcoin.it/wiki/BIP_0032)
- [x] [BIP 0039](https://en.bitcoin.it/wiki/BIP_0039) 
- [ ] [SLIP 0010](https://slips.readthedocs.io/en/latest/slip-0010/)

### Features
---
- [ ] Securely zeros memory of sensitive data structures with [Zeroize](https://docs.rs/zeroize/latest/zeroize/)


### Unit testing
---

Unit tests are implemented for [BIP 0032](https://en.bitcoin.it/wiki/BIP_0032) and [BIP 0039](https://en.bitcoin.it/wiki/BIP_0039), with test vectors defined on each proposal's documentation. 

```bash
cargo test 
```

### Security
---
All cryptographic algorithms and operations are handled by cryptographic libraries written in pure Rust developed and maintained by [Rust Crypto](https://github.com/rustcrypto), this way avoiding possible security risks from a custom implementation.

For a detailed security description check the respective library repository.

### License
---
This library is licensed under [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)

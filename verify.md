## Verification requirements

- The address decodes as mainnet witness v0 P2WSH and derives exactly to the supplied `script`.
- The Merkle proof folds to a root present in [`roots.json`](roots.json).
- The OpenPGP cleartext message exactly matches `addr`.
- The signature validates with [`gpg-pub.asc`](gpg-pub.asc) once the key is added to the verifier's trust base.

## Verification procedure

Given `(script, proof, addr, sig)`, trusted roots `R` from [`roots.json`](roots.json), and trusted public key `K` from [`gpg-pub.asc`](gpg-pub.asc):

```code
H = SHA256
|| = byte concatenation
min/max = lexicographic ordering of raw 32-byte hashes
```

**1. Bind the address to the script:**

```code
(hrp, version, program) = Bech32Decode(addr)
assert hrp == "bc"
assert version == 0
assert len(program) == 32
assert script == hex(0x00 || 0x20 || program)
```

**2. Fold the Merkle proof:**

```code
c0 = H(HexDecode(script))
n = len(proof)
for i = 1 .. n:
    pi = HexDecode(proof[i])
    ci = H(min(c{i-1}, pi) || max(c{i-1}, pi))
root = hex(cn)
```

**3. Check root membership:**

```code
assert root in R
```

**4. Verify the signature and signed message:**

```code
(valid, message) = OpenPGPVerify(K, sig)
assert valid
assert message == addr
```

Accept iff every assertion passes.

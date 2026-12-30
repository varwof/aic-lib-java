# AIC + CLC SDK for Java

> **Preview** — Not for production use. APIs and features may change before
> official release. The AIC drafts are Experimental; no independent security
> audit has been performed.

Java SDK for the **AI Agent Identity Certificate (AIC)** profiles and the
**Capability Language Core (CLC-v1)** language core:

- **`draft-wei-aic-identity-cert`** — X.509 v3 AIC extension, PrincipalAuthorization, ASN.1/DER, certificate and CSR helpers;
- **`draft-wei-aic-jwt`** — AIC-JWT claims, JWS, JWK/JWKS (including ML-DSA AKP), PQC/Composite support;
- **CLC-v1** — capability-language decision semantics, parameter bounds, matching, containment, constraints, and conformance runners.

The SDK is the Java enterprise integration package; the Go repositories under
[varwof](https://github.com/varwof) remain the reference implementation and
cross-language vector source.

## Status

- **165/165 tests green** under `mvn test` (AIC DER/JWS/JWT/PQC/Composite/protocol + CLC conformance/differential tests).
- Requires JDK 17+.
- BouncyCastle 1.87 for ML-DSA and Composite ML-DSA support.

## Layout

```
src/main/java/com/varwof/aic/         core: ASN.1/DER models + validation
src/main/java/com/varwof/aic/cert/    X.509 certificate/CSR build & parse
src/main/java/com/varwof/aic/jwt/     AIC-JWT: JWS, claims, matcher, validator, JWKS
src/main/java/com/varwof/clc/         CLC-v1 semantic core
src/main/java/com/varwof/clc/runner/  CLC conformance corpus runners
src/test/java/com/varwof/aic/         AIC/CLC tests
src/test/resources/cross-language/    PQC, Composite ML-DSA and CLC cross-language vectors
```

## Build & test

```sh
mvn test
# or: scripts/fetch-deps.sh && scripts/build.sh
```

## Documentation

- [docs/index.md](docs/index.md) — package overview
- [docs/cert-profile.md](docs/cert-profile.md) — X.509/ASN.1 profile
- [docs/jwt-profile.md](docs/jwt-profile.md) — AIC-JWT profile
- [docs/conformance.md](docs/conformance.md) — cross-language conformance

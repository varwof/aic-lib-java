# AIC + CLC Java SDK

Java implementation of the **AIC** X.509/JWT profiles and the **CLC-v1**
capability-language core. The Go repositories under `varwof` remain the
reference implementation and cross-language vector source.

## Package coverage

| Area | Specification | Package | Reference |
|------|---------------|---------|-----------|
| X.509 / ASN.1 | `draft-wei-aic-identity-cert` | `com.varwof.aic` + `com.varwof.aic.cert` | [cert-profile.md](cert-profile.md) |
| JWT | `draft-wei-aic-jwt` | `com.varwof.aic.jwt` | [jwt-profile.md](jwt-profile.md) |
| CLC-v1 | `CLC-1.20` | `com.varwof.clc` | — |
| Cross-language | — | test suite | [conformance.md](conformance.md) |

## Core packages

- `com.varwof.aic` — AIC extension model, validation, delegation authorization evidence, PQC/Composite algorithms.
- `com.varwof.aic.cert` — X.509 certificate builders, CSR helpers, extension extraction.
- `com.varwof.aic.jwt` — AIC-JWT claims, JWS, key bindings, JWK/JWKS export, validator.
- `com.varwof.clc` — CLC-v1 decision/containment/constraint semantics and corpus runners.

## Tests

`mvn test` currently reports **164 tests, 0 failures**. AIC tests cover DER
vectors, JWS/JWT validation, PQC and Composite ML-DSA, certificate/CSR and JWK
interop; CLC tests cover the conformance corpora and differential fuzz vectors.

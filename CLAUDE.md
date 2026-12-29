# Agent

## Post-quantum private keys and newer Java (found 2026-12-29)

Newer Java 21 updates (21.0.13; not 21.0.9) implement ML-DSA natively. Java's default PKCS12 key store and
ciphers then return JDK key objects that BouncyCastle cannot sign with: `unknown private key passed to ML-DSA`.

- The fix is `X509CertificateEx.toBouncyCastleKey`, applied in `X509CertificateEx.fromX509Certificate` and
  `WrappedOnDemandX509CertificateEx.getPrivateKey`. Keys without an encoding (HSM) are left alone.
- Any new path that hands a private key to BouncyCastle must go through one of those, or load the key with the
  `BC` provider.
- Applies to `develop` (9.x) and `java-ri-8.2.0`.
- The loader tests in `PqcPrivateKeyLoadingTest` only catch this on a newer Java. A pass on JDK 8 or 21.0.9
  proves nothing about it, so also run the tests on 21.0.13 or later, for example in the
  `bellsoft/liberica-openjdk-debian:21` Docker image.

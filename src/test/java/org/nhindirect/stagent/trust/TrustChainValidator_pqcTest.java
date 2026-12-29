package org.nhindirect.stagent.trust;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.stagent.cert.CertificateResolver;
import org.nhindirect.stagent.cryptography.PqcTestCerts;

/**
 * Certificate chain validation where the certificates in the chain are signed with ML-DSA or composite ML-DSA.
 */
public class TrustChainValidator_pqcTest
{
	private static final String ROOT_DN = "CN=Root";
	private static final String MID_DN = "CN=Mid,E=mid@example.org";
	private static final String MID_EMAIL = "mid@example.org";

	@BeforeEach
	public void setUp()
	{
		CryptoExtensions.registerJCEProviders();
	}

	private static X509Certificate root(KeyPair kp, String alg, long serial) throws Exception
	{
		return PqcTestCerts.createCertificate("Root", null, kp.getPublic(), kp, alg, ROOT_DN, true, KeyUsage.keyCertSign | KeyUsage.cRLSign, serial);
	}

	@ParameterizedTest
	@ValueSource(strings = {PqcTestCerts.RSA, "ML-DSA-65", "ML-DSA-87", "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-Ed25519-SHA512"})
	public void testIsTrusted_leafIssuedByAnchor_assertTrusted(String rootAlg) throws Exception
	{
		final KeyPair rootKp = PqcTestCerts.generateKeyPair(rootAlg);
		final KeyPair leafKp = PqcTestCerts.generateKeyPair("ML-DSA-65");

		final X509Certificate anchor = root(rootKp, rootAlg, 1);
		final X509Certificate leaf = PqcTestCerts.createCertificate("Leaf", null, leafKp.getPublic(), rootKp, rootAlg, ROOT_DN, false,
				KeyUsage.digitalSignature | KeyUsage.keyEncipherment, 2);

		assertTrue(new TrustChainValidator().isTrusted(leaf, Arrays.asList(anchor)));
	}

	/*
	 * An anchor with the same subject name but a different key must not validate the chain.
	 */
	@ParameterizedTest
	@ValueSource(strings = {PqcTestCerts.RSA, "ML-DSA-65", "MLDSA65-ECDSA-P256-SHA512"})
	public void testIsTrusted_anchorWithSameNameDifferentKey_assertNotTrusted(String rootAlg) throws Exception
	{
		final KeyPair rootKp = PqcTestCerts.generateKeyPair(rootAlg);
		final KeyPair leafKp = PqcTestCerts.generateKeyPair("ML-DSA-65");

		final X509Certificate leaf = PqcTestCerts.createCertificate("Leaf", null, leafKp.getPublic(), rootKp, rootAlg, ROOT_DN, false,
				KeyUsage.digitalSignature | KeyUsage.keyEncipherment, 2);
		final X509Certificate impostorAnchor = root(PqcTestCerts.generateKeyPair(rootAlg), rootAlg, 9);

		assertFalse(new TrustChainValidator().isTrusted(leaf, Arrays.asList(impostorAnchor)));
	}

	/*
	 * root -> intermediate (ML-DSA-65) -> leaf (ML-DSA-65 issuer, ML-DSA-87 subject key).  The intermediate is found through
	 * a certificate resolver using the issuer alternative name email address on the leaf.
	 */
	@ParameterizedTest
	@ValueSource(strings = {PqcTestCerts.RSA, "ML-DSA-65", "MLDSA65-Ed25519-SHA512"})
	public void testIsTrusted_chainThroughIntermediate_assertTrustedOnlyWithCorrectAnchor(String rootAlg) throws Exception
	{
		final KeyPair rootKp = PqcTestCerts.generateKeyPair(rootAlg);
		final KeyPair midKp = PqcTestCerts.generateKeyPair("ML-DSA-65");
		final KeyPair leafKp = PqcTestCerts.generateKeyPair("ML-DSA-87");

		final X509Certificate anchor = root(rootKp, rootAlg, 1);
		final X509Certificate mid = PqcTestCerts.createCertificate("Mid", MID_EMAIL, midKp.getPublic(), rootKp, rootAlg, ROOT_DN, true,
				KeyUsage.keyCertSign | KeyUsage.cRLSign, 3);
		final X509Certificate leaf = PqcTestCerts.createCertificate("Leaf", null, leafKp.getPublic(), midKp, "ML-DSA-65", MID_DN, MID_EMAIL, false,
				KeyUsage.digitalSignature | KeyUsage.keyEncipherment, 4);

		final CertificateResolver resolver = address -> java.util.Arrays.asList(mid);
		final TrustChainValidator validator = new TrustChainValidator();
		validator.setCertificateResolver(java.util.Arrays.asList(resolver));

		assertTrue(validator.isTrusted(leaf, Arrays.asList(anchor)));

		final X509Certificate impostorAnchor = root(PqcTestCerts.generateKeyPair(rootAlg), rootAlg, 9);
		assertFalse(validator.isTrusted(leaf, Arrays.asList(impostorAnchor)));
	}
}

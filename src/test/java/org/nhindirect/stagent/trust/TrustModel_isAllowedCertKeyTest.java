package org.nhindirect.stagent.trust;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.cert.X509Certificate;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.nhindirect.stagent.cryptography.PqcTestCerts;
import org.nhindirect.stagent.utils.TestUtils;

/**
 * The trust model applies the same certificate key policy to signer certificates as the cryptographer does.
 */
public class TrustModel_isAllowedCertKeyTest
{
	protected TrustModel model;

	@BeforeEach
	public void setUp()
	{
		model = new TrustModel();
	}

	@Test
	public void testIsAllowedCertKey_rsa2048_assertAllowed() throws Exception
	{
		assertTrue(model.isAllowedCertKey(TestUtils.loadCertificate("certCheckA.der")));
	}

	@Test
	public void testIsAllowedCertKey_rsa1024_assertNotAllowed() throws Exception
	{
		assertFalse(model.isAllowedCertKey(TestUtils.loadCertificate("msanchor.der")));
	}

	@ParameterizedTest
	@ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-Ed25519-SHA512"})
	public void testIsAllowedCertKey_pqcSignerKeys_assertAllowed(String keyAlg) throws Exception
	{
		final X509Certificate cert = PqcTestCerts.selfSignedSigningCert(keyAlg);

		assertTrue(model.isAllowedCertKey(cert));
	}

	/*
	 * An incoming message may be signed with a composite algorithm the agent does not sign with itself.  The key name contains
	 * "RSA" but the key is not an RSAPublicKey, so a name based check would throw a ClassCastException instead of answering.
	 */
	@Test
	public void testIsAllowedCertKey_compositeKeyWithRsaComponent_assertNoExceptionAndAllowed() throws Exception
	{
		final X509Certificate cert = PqcTestCerts.selfSignedSigningCert("MLDSA65-RSA3072-PSS-SHA512");

		assertTrue(model.isAllowedCertKey(cert));
	}
}

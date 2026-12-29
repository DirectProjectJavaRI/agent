package org.nhindirect.stagent.cryptography;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.cert.X509Certificate;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.nhindirect.stagent.utils.TestUtils;

public class SMIMECryptographerImpl_isAllowedCertKeyTest 
{
	protected SMIMECryptographerImpl impl;
	
	@BeforeEach
	public void setUp()
	{
		impl = new SMIMECryptographerImpl();
	}
	
	@Test
	public void testIsAllowedCertKey_size2048bits_assertAllowed() throws Exception
	{
		final X509Certificate cert = TestUtils.loadCertificate("certCheckA.der");
		
		assertTrue(impl.isAllowedCertKey(cert));
	}
	
	@Test
	public void testIsAllowedCertKey_size1024bits_assertNotAllowed() throws Exception
	{
		final X509Certificate cert = TestUtils.loadCertificate("msanchor.der");
		
		assertFalse(impl.isAllowedCertKey(cert));
	}

	@ParameterizedTest
	@ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "MLDSA65-ECDSA-P256-SHA512"})
	public void testIsAllowedCertKey_pqcSigningKeys_assertAllowed(String keyAlg) throws Exception
	{
		final X509Certificate cert = PqcTestCerts.selfSignedSigningCert(keyAlg);

		assertTrue(impl.isAllowedCertKey(cert));
	}

	@ParameterizedTest
	@ValueSource(strings = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "MLKEM768-X25519-SHA3-256"})
	public void testIsAllowedCertKey_pqcEncryptionKeys_assertAllowed(String keyAlg) throws Exception
	{
		final X509Certificate cert = PqcTestCerts.selfSignedEncryptionCert(keyAlg);

		assertTrue(impl.isAllowedCertKey(cert));
	}

	/*
	 * The composite key's JCA name contains "RSA".  It must not be mistaken for a plain RSA key
	 * (which would fail with a ClassCastException when reading the modulus).
	 */
	@Test
	public void testIsAllowedCertKey_compositeKeyWithRsaComponent_assertNoExceptionAndAllowed() throws Exception
	{
		final X509Certificate cert = PqcTestCerts.selfSignedSigningCert("MLDSA65-RSA3072-PSS-SHA512");

		assertTrue(impl.isAllowedCertKey(cert));
	}
}

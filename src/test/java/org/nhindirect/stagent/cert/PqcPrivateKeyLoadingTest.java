package org.nhindirect.stagent.cert;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import jakarta.mail.internet.InternetHeaders;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.common.crypto.impl.BootstrappedKeyStoreProtectionManager;
import org.nhindirect.stagent.cert.impl.KeyStoreCertificateStore;
import org.nhindirect.stagent.cert.impl.LdapCertUtilImplAccessor;
import org.nhindirect.stagent.cryptography.PqcTestCerts;
import org.nhindirect.stagent.cryptography.SMIMECryptographerImpl;
import org.nhindirect.stagent.mail.MimeEntity;

/**
 * Newer Java updates (21.0.13 among them) implement ML-DSA themselves, so their key stores and ciphers return private
 * keys that BouncyCastle cannot sign with.  The loading tests only exercise that on such a Java version; the conversion
 * tests exercise it on any version.
 */
public class PqcPrivateKeyLoadingTest
{
	private static final String PASS = "1kingpuff";

	/** Stands in for a JDK key: the same encoding, but not a BouncyCastle class. */
	@SuppressWarnings("serial")
	private static class ForeignKey implements PrivateKey
	{
		private final String algorithm;
		private final byte[] encoded;

		ForeignKey(String algorithm, byte[] encoded)
		{
			this.algorithm = algorithm;
			this.encoded = encoded;
		}

		public String getAlgorithm() { return algorithm; }
		public String getFormat() { return encoded == null ? null : "PKCS#8"; }
		public byte[] getEncoded() { return encoded; }
	}

	@TempDir
	File tempDir;

	@Test
	public void testFromX509Certificate_foreignMlDsaKey_assertConvertedAndCanSign() throws Exception
	{
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert("ML-DSA-65");
		final PrivateKey foreign = new ForeignKey("ML-DSA-65", signer.getPrivateKey().getEncoded());

		final X509CertificateEx cert = X509CertificateEx.fromX509Certificate(signer, foreign);

		assertTrue(cert.getPrivateKey().getClass().getName().startsWith("org.bouncycastle"));
		assertSigns(cert);
	}

	@Test
	public void testFromX509Certificate_keyWithoutEncoding_assertUnchanged() throws Exception
	{
		// keys held on a hardware token have no encoding and must be passed through
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert("ML-DSA-65");
		final PrivateKey tokenKey = new ForeignKey("ML-DSA-65", null);

		assertSame(tokenKey, X509CertificateEx.fromX509Certificate(signer, tokenKey).getPrivateKey());
	}

	@Test
	public void testLoadFromLdapPkcs12_mlDsaKey_assertCanSign() throws Exception
	{
		assertSigns(LdapCertUtilImplAccessor.load(pkcs12(PqcTestCerts.selfSignedSigningCert("ML-DSA-65")), PASS));
	}

	@Test
	public void testLoadFromKeyStoreFile_mlDsaKey_assertCanSign() throws Exception
	{
		final File file = new File(tempDir, "keys.p12");
		try (FileOutputStream out = new FileOutputStream(file))
		{
			out.write(pkcs12(PqcTestCerts.selfSignedSigningCert("ML-DSA-65")));
		}

		assertSigns(new KeyStoreCertificateStore(file, PASS, PASS).getByAlias("key"));
	}

	@Test
	public void testWrappedOnDemand_mlDsaKey_assertCanSign() throws Exception
	{
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert("ML-DSA-65");
		// the manager's string keys carry no algorithm name, so supply a real AES key
		final SecretKey kek = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
		final BootstrappedKeyStoreProtectionManager mgr = new BootstrappedKeyStoreProtectionManager()
		{
			@Override
			public Key getPrivateKeyProtectionKey()
			{
				return kek;
			}
		};
		final byte[] wrapped = mgr.wrapWithSecretKey(kek, signer.getPrivateKey());

		assertSigns(WrappedOnDemandX509CertificateEx.fromX509Certificate(mgr, signer, wrapped));
	}

	private static byte[] pkcs12(X509CertificateEx cert) throws Exception
	{
		CryptoExtensions.registerJCEProviders();
		final KeyStore store = KeyStore.getInstance("PKCS12", "BC");
		store.load(null, null);
		store.setKeyEntry("key", cert.getPrivateKey(), PASS.toCharArray(), new Certificate[] {cert});

		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		store.store(out, PASS.toCharArray());
		return out.toByteArray();
	}

	private static void assertSigns(X509Certificate cert) throws Exception
	{
		final InternetHeaders headers = new InternetHeaders();
		headers.addHeader("Content-Type", "text/plain");

		assertNotNull(new SMIMECryptographerImpl().sign(new MimeEntity(headers, "hello".getBytes()), cert).getSignature());
	}
}

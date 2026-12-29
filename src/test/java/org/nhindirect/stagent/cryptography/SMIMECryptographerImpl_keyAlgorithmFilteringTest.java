package org.nhindirect.stagent.cryptography;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import javax.mail.internet.ContentType;
import javax.mail.internet.MimeBodyPart;
import javax.mail.internet.MimeMultipart;

import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.mail.smime.SMIMEEnveloped;
import org.bouncycastle.util.encoders.Base64;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.stagent.NHINDException;
import org.nhindirect.stagent.cert.X509CertificateEx;
import org.nhindirect.stagent.mail.MimeEntity;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;

/**
 * A user holds certificates for both signing and encryption, and not every key can do both.  Signing, encryption and
 * decryption must each warn about and skip a certificate whose key algorithm cannot perform the operation, carry on with
 * the others, and fail only when no certificate is left.
 */
public class SMIMECryptographerImpl_keyAlgorithmFilteringTest
{
	private static final byte[] CONTENT = "Content-Type: text/plain\r\n\r\nhello".getBytes(StandardCharsets.US_ASCII);

	private static X509CertificateEx rsa;
	private static X509CertificateEx mlDsa;
	private static X509CertificateEx mlKem;
	private static X509CertificateEx hybridKem;
	private static X509CertificateEx ec;

	private final SMIMECryptographerImpl impl = new SMIMECryptographerImpl();
	private final ListAppender<ILoggingEvent> logs = new ListAppender<>();
	private Logger logger;

	@BeforeAll
	static void createCertificates() throws Exception
	{
		CryptoExtensions.registerJCEProviders();
		rsa = dualUseRsaCertificate();
		mlDsa = PqcTestCerts.selfSignedSigningCert("ML-DSA-65");
		mlKem = PqcTestCerts.selfSignedEncryptionCert("ML-KEM-768");
		hybridKem = PqcTestCerts.selfSignedEncryptionCert("MLKEM768-X25519-SHA3-256");
		ec = ecCertificate();
	}

	@BeforeEach
	void captureLogs()
	{
		logger = (Logger)LoggerFactory.getLogger(SMIMECryptographerImpl.class);
		logs.start();
		logger.addAppender(logs);
	}

	@AfterEach
	void releaseLogs()
	{
		logger.detachAppender(logs);
	}

	// ---- signing ----

	@Test
	void sign_rsaMlKemAndMlDsa_signsWithRsaAndMlDsa() throws Exception
	{
		final CMSSignedData signed = sign(rsa, mlKem, mlDsa);

		assertSignedBy(signed, rsa, mlDsa);
		assertWarnings("Skipping signing certificate", 1);
	}

	@Test
	void sign_keysThatCannotSignComeFirst_theOthersStillSign() throws Exception
	{
		final CMSSignedData signed = sign(mlKem, hybridKem, ec, mlDsa);

		assertSignedBy(signed, mlDsa);
		assertWarnings("Skipping signing certificate", 3);
	}

	@Test
	void sign_noCertificateCanSign_fails()
	{
		assertThrows(NHINDException.class, () -> sign(mlKem, hybridKem, ec));
		assertWarnings("Skipping signing certificate", 3);
	}

	@Test
	void sign_noCertificates_fails()
	{
		assertThrows(NHINDException.class, () -> impl.createSignatureEntity(CONTENT, Collections.emptyList()));
	}

	@Test
	void sign_signersWithDifferentDigests_micalgIsQuotedAndParses() throws Exception
	{
		final SignedEntity signed = impl.sign(new MimeEntity(new ByteArrayInputStream(CONTENT)), Arrays.asList(rsa, mlDsa));
		final String contentType = signed.getMimeMultipart().getContentType();

		assertTrue(contentType.contains("micalg=\"sha256,sha512\""), contentType);
		assertEquals("sha256,sha512", new ContentType(contentType).getParameter("micalg"));
	}

	// ---- encryption ----

	@Test
	void encrypt_signingOnlyKeysAreSkipped() throws Exception
	{
		final MimeEntity encrypted = encrypt(mlDsa, rsa, ec, mlKem);

		assertEquals(2, new SMIMEEnveloped(encrypted).getRecipientInfos().size());
		assertWarnings("Skipping recipient certificate", 2);
	}

	@Test
	void encrypt_noCertificateCanEncrypt_fails()
	{
		assertThrows(NHINDException.class, () -> encrypt(mlDsa, ec));
		assertWarnings("Skipping recipient certificate", 2);
	}

	// ---- decryption ----

	@Test
	void decrypt_keysThatCannotDecryptAreSkippedAndTheNextIsUsed() throws Exception
	{
		final MimeEntity encrypted = encrypt(mlKem);

		assertDecrypts(encrypted, mlDsa, ec, mlKem);
		assertWarnings("Skipping decryption certificate", 2);
	}

	@Test
	void decrypt_messageEncryptedToRsaAndMlKem_eitherKeyDecrypts() throws Exception
	{
		final MimeEntity encrypted = encrypt(rsa, mlKem);

		assertDecrypts(encrypted, mlDsa, rsa);
		assertDecrypts(encrypted, mlDsa, mlKem);
	}

	@Test
	void decrypt_noCertificateCanDecrypt_fails() throws Exception
	{
		final MimeEntity encrypted = encrypt(mlKem);

		assertThrows(NHINDException.class, () -> impl.decrypt(encrypted, Arrays.asList(mlDsa, ec)));
		assertWarnings("Skipping decryption certificate", 2);
	}

	// ---- helpers ----

	private CMSSignedData sign(X509Certificate... signers) throws Exception
	{
		final MimeMultipart mm = impl.createSignatureEntity(CONTENT, Arrays.asList(signers));
		final byte[] signature = Base64.decode(org.apache.commons.io.IOUtils.toByteArray(((MimeBodyPart)mm.getBodyPart(1)).getRawInputStream()));

		return new CMSSignedData(new CMSProcessableByteArray(CONTENT), signature);
	}

	private void assertSignedBy(CMSSignedData signed, X509CertificateEx... expected) throws Exception
	{
		assertEquals(expected.length, signed.getSignerInfos().size());
		for (X509CertificateEx cert : expected)
		{
			final List<SignerInformation> matches = signed.getSignerInfos().getSigners().stream()
					.filter(s -> s.getSID().getSerialNumber().equals(cert.getSerialNumber())).collect(Collectors.toList());
			assertEquals(1, matches.size(), "no signature from " + cert.getSubjectX500Principal());
			assertTrue(matches.get(0).verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert.getPublicKey())));
		}
	}

	private MimeEntity encrypt(X509Certificate... recipients) throws Exception
	{
		final MimeEntity encrypted = impl.encrypt(new MimeEntity(new ByteArrayInputStream(CONTENT)), Arrays.asList(recipients));
		encrypted.setHeader("Content-Transfer-Encoding", "base64");

		return encrypted;
	}

	private void assertDecrypts(MimeEntity encrypted, X509CertificateEx... certs) throws Exception
	{
		final MimeEntity decrypted = impl.decrypt(encrypted, Arrays.asList(certs));

		assertTrue(new String(decrypted.getContentAsBytes(), StandardCharsets.US_ASCII).contains("hello"));
	}

	private void assertWarnings(String start, int count)
	{
		final Set<ILoggingEvent> warnings = logs.list.stream()
				.filter(e -> e.getLevel() == Level.WARN && e.getFormattedMessage().startsWith(start))
				.collect(Collectors.toSet());

		assertEquals(count, warnings.size(), logs.list.toString());
	}

	/** An RSA certificate used to receive as well as sign. */
	private static X509CertificateEx dualUseRsaCertificate() throws Exception
	{
		final KeyPair keys = PqcTestCerts.generateKeyPair(PqcTestCerts.RSA);

		return X509CertificateEx.fromX509Certificate(PqcTestCerts.createCertificate("rsa", null, keys.getPublic(), keys, PqcTestCerts.RSA,
				"CN=rsa", false, KeyUsage.digitalSignature | KeyUsage.keyEncipherment, 11), keys.getPrivate());
	}

	/** An elliptic curve key, which the agent supports neither for signing nor for encryption. */
	private static X509CertificateEx ecCertificate() throws Exception
	{
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
		generator.initialize(256);
		final KeyPair keys = generator.generateKeyPair();

		return X509CertificateEx.fromX509Certificate(PqcTestCerts.createCertificate("ec", null, keys.getPublic(), keys, "EC",
				"CN=ec", false, KeyUsage.digitalSignature, 7), keys.getPrivate());
	}
}

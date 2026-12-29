package org.nhindirect.stagent.cryptography;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import javax.mail.Session;
import javax.mail.Message.RecipientType;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.common.options.OptionsManagerUtils;
import org.nhindirect.stagent.DefaultNHINDAgent;
import org.nhindirect.stagent.IncomingMessage;
import org.nhindirect.stagent.NHINDException;
import org.nhindirect.stagent.OutgoingMessage;
import org.nhindirect.stagent.cert.CertificateResolver;
import org.nhindirect.stagent.cert.X509CertificateEx;
import org.nhindirect.stagent.mail.Message;
import org.nhindirect.stagent.mail.MimeEntity;
import org.nhindirect.stagent.mail.MimeError;
import org.nhindirect.stagent.mail.MimeStandard;
import org.nhindirect.stagent.parser.EntitySerializer;
import org.nhindirect.stagent.trust.TrustAnchorResolver;

/**
 * Tests post-quantum (ML-DSA, ML-KEM) and hybrid (composite) signing and encryption.  Certificates are generated at test
 * time (see {@link PqcTestCerts}).  Requires BouncyCastle 1.87 or later for the composite and hybrid algorithms.
 */
public class CryptographerPqcTest
{
	@BeforeEach
	public void setUp() throws Exception
	{
		OptionsManagerUtils.clearOptionsManagerOptions();
		OptionsManagerUtils.clearOptionsManagerInstance();
		CryptoExtensions.registerJCEProviders();
	}

	private static MimeEntity textEntity() throws Exception
	{
		final MimeEntity entity = new MimeEntity();
		entity.setText("Hello world.");
		entity.setHeader(MimeStandard.ContentTypeHeader, "text/plain");
		entity.setHeader(MimeStandard.ContentTransferEncodingHeader, "7bit");
		return entity;
	}

	private static byte[] bytes(MimeEntity entity) throws Exception
	{
		return EntitySerializer.Default.serializeToBytes(entity);
	}

	static Stream<String> signingAlgorithms()
	{
		return Arrays.stream(PqcTestCerts.SIGNING_ALGS);
	}

	static Stream<String> encryptionAlgorithms()
	{
		return Arrays.stream(PqcTestCerts.ENCRYPTION_ALGS);
	}

	// ---------------------------------------------------------------- signing

	@ParameterizedTest
	@MethodSource("signingAlgorithms")
	public void testSignAndVerify_assertVerified(String keyAlg) throws Exception
	{
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert(keyAlg);
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final MimeEntity entity = textEntity();
		final SignedEntity signed = cryptographer.sign(entity, signer);

		assertNotNull(signed);
		assertNotNull(signed.getSignature());
		assertArrayEquals(bytes(entity), bytes(signed.getContent()));

		cryptographer.checkSignature(signed, signer, new ArrayList<X509Certificate>());
	}

	@ParameterizedTest
	@MethodSource("signingAlgorithms")
	public void testSignAndVerify_wrongSignerCert_assertSignatureNotValid(String keyAlg) throws Exception
	{
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert(keyAlg);
		final X509CertificateEx other = PqcTestCerts.selfSignedSigningCert(keyAlg);
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final SignedEntity signed = cryptographer.sign(textEntity(), signer);

		assertThrows(Exception.class, () -> cryptographer.checkSignature(signed, other, new ArrayList<X509Certificate>()));
	}

	@ParameterizedTest
	@MethodSource("signingAlgorithms")
	public void testSign_assertMicalgMatchesSignatureDigest(String keyAlg) throws Exception
	{
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert(keyAlg);
		final SignedEntity signed = new SMIMECryptographerImpl().sign(textEntity(), signer);

		// RSA uses the configured digest (SHA-256 by default).  ML-DSA and the supported composites use SHA-512.
		final String expectedMicalg = keyAlg.equals(PqcTestCerts.RSA) ? "sha256" : "sha512";
		assertTrue(signed.getMimeMultipart().getContentType().contains("micalg=" + expectedMicalg),
				signed.getMimeMultipart().getContentType());
	}

	@Test
	public void testSign_ecKey_assertDisallowed() throws Exception
	{
		final KeyPair kp = java.security.KeyPairGenerator.getInstance("EC", "BC").generateKeyPair();
		final X509Certificate cert = PqcTestCerts.createCertificate("ec", null, kp.getPublic(), kp, "EC", "CN=ec", false, KeyUsage.digitalSignature, 7);
		final X509CertificateEx signer = X509CertificateEx.fromX509Certificate(cert, kp.getPrivate());

		final NHINDException ex = assertThrows(NHINDException.class, () -> new SMIMECryptographerImpl().sign(textEntity(), signer));
		assertEquals(MimeError.DisallowedEncryptionAlgorithm, ex.getError());
	}

	@Test
	public void testSign_unsupportedCompositeKey_assertDisallowed() throws Exception
	{
		// a valid composite algorithm, but not one of the supported subset
		final X509CertificateEx signer = PqcTestCerts.selfSignedSigningCert("MLDSA65-RSA3072-PSS-SHA512");

		final NHINDException ex = assertThrows(NHINDException.class, () -> new SMIMECryptographerImpl().sign(textEntity(), signer));
		assertEquals(MimeError.DisallowedEncryptionAlgorithm, ex.getError());
	}

	// ------------------------------------------------------------- encryption

	@ParameterizedTest
	@MethodSource("encryptionAlgorithms")
	public void testEncryptAndDecrypt_assertDecryptedMatchesOriginal(String keyAlg) throws Exception
	{
		final X509CertificateEx recipient = PqcTestCerts.selfSignedEncryptionCert(keyAlg);
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final MimeEntity entity = textEntity();
		final MimeEntity encrypted = cryptographer.encrypt(entity, recipient);
		assertNotNull(encrypted);

		final MimeEntity decrypted = cryptographer.decrypt(encrypted, recipient);
		assertArrayEquals(bytes(entity), bytes(decrypted));
	}

	@ParameterizedTest
	@MethodSource("encryptionAlgorithms")
	public void testDecrypt_wrongKey_assertFails(String keyAlg) throws Exception
	{
		final X509CertificateEx recipient = PqcTestCerts.selfSignedEncryptionCert(keyAlg);
		final X509CertificateEx other = PqcTestCerts.selfSignedEncryptionCert(keyAlg);
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final MimeEntity encrypted = cryptographer.encrypt(textEntity(), recipient);

		assertThrows(Exception.class, () -> cryptographer.decrypt(encrypted, other));
	}

	@Test
	public void testEncryptAndDecrypt_mixedRecipients_assertEachKeyDecrypts() throws Exception
	{
		final List<X509CertificateEx> recipients = Arrays.asList(PqcTestCerts.selfSignedEncryptionCert(PqcTestCerts.RSA),
				PqcTestCerts.selfSignedEncryptionCert("ML-KEM-768"), PqcTestCerts.selfSignedEncryptionCert("MLKEM768-X25519-SHA3-256"));
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final MimeEntity entity = textEntity();
		final MimeEntity encrypted = cryptographer.encrypt(entity, new ArrayList<X509Certificate>(recipients));

		for (X509CertificateEx recipient : recipients)
			assertArrayEquals(bytes(entity), bytes(cryptographer.decrypt(encrypted, recipient)));
	}

	@Test
	public void testDecrypt_unsupportedCertListedFirst_assertSkippedAndDecrypted() throws Exception
	{
		final X509CertificateEx recipient = PqcTestCerts.selfSignedEncryptionCert("ML-KEM-768");
		final KeyPair ecKp = java.security.KeyPairGenerator.getInstance("EC", "BC").generateKeyPair();
		final X509Certificate ecCert = PqcTestCerts.createCertificate("ec", null, ecKp.getPublic(), ecKp, "EC", "CN=ec", false,
				KeyUsage.keyAgreement, 8);
		final X509CertificateEx ec = X509CertificateEx.fromX509Certificate(ecCert, ecKp.getPrivate());
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final MimeEntity entity = textEntity();
		final MimeEntity decrypted = cryptographer.decrypt(cryptographer.encrypt(entity, recipient), Arrays.asList(ec, recipient));

		assertArrayEquals(bytes(entity), bytes(decrypted));
	}

	@Test
	public void testEncrypt_ecKeyOnly_assertDisallowed() throws Exception
	{
		final KeyPair ecKp = java.security.KeyPairGenerator.getInstance("EC", "BC").generateKeyPair();
		final X509Certificate ecCert = PqcTestCerts.createCertificate("ec", null, ecKp.getPublic(), ecKp, "EC", "CN=ec", false,
				KeyUsage.keyAgreement, 9);

		final NHINDException ex = assertThrows(NHINDException.class, () -> new SMIMECryptographerImpl().encrypt(textEntity(), ecCert));
		assertEquals(MimeError.DisallowedEncryptionAlgorithm, ex.getError());
	}

	@Test
	public void testEncrypt_unsupportedCertWithUsableCert_assertUnsupportedSkipped() throws Exception
	{
		final X509CertificateEx recipient = PqcTestCerts.selfSignedEncryptionCert(PqcTestCerts.RSA);
		final KeyPair ecKp = java.security.KeyPairGenerator.getInstance("EC", "BC").generateKeyPair();
		final X509Certificate ecCert = PqcTestCerts.createCertificate("ec", null, ecKp.getPublic(), ecKp, "EC", "CN=ec", false,
				KeyUsage.keyAgreement, 10);
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();
		final MimeEntity entity = textEntity();

		// the order of the certificates must not matter
		for (List<X509Certificate> certs : Arrays.asList(Arrays.<X509Certificate>asList(ecCert, recipient),
				Arrays.<X509Certificate>asList(recipient, ecCert)))
		{
			assertArrayEquals(bytes(entity), bytes(cryptographer.decrypt(cryptographer.encrypt(entity, certs), recipient)));
		}
	}

	/*
	 * A certificate skipped for key strength must not result in an encrypted message with no recipients.
	 */
	@Test
	public void testEncrypt_onlyWeakRsaCert_assertDisallowed() throws Exception
	{
		final X509Certificate weak = org.nhindirect.stagent.utils.TestUtils.loadCertificate("msanchor.der");

		final NHINDException ex = assertThrows(NHINDException.class, () -> new SMIMECryptographerImpl().encrypt(textEntity(), weak));
		assertEquals(MimeError.DisallowedEncryptionAlgorithm, ex.getError());
	}

	/*
	 * A configured key encryption algorithm that does not apply to RSA adds no recipient, which must not go unnoticed.
	 */
	@Test
	public void testEncrypt_keyEncryptionAlgorithmNotUsableWithRsa_assertDisallowed() throws Exception
	{
		final X509CertificateEx recipient = PqcTestCerts.selfSignedEncryptionCert(PqcTestCerts.RSA);
		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();
		cryptographer.setKeyEncryptionAlgorithm(EncryptionAlgorithm.AES256);

		final NHINDException ex = assertThrows(NHINDException.class, () -> cryptographer.encrypt(textEntity(), recipient));
		assertEquals(MimeError.DisallowedEncryptionAlgorithm, ex.getError());
	}

	// ------------------------------------------------- DefaultNHINDAgent end to end

	// A representative subset of signer and recipient key families, kept small because key generation makes the full matrix slow.
	static Stream<Arguments> agentScenarios()
	{
		return Stream.of(
				Arguments.of(PqcTestCerts.RSA, PqcTestCerts.RSA, PqcTestCerts.RSA),                                       // control
				Arguments.of("ML-DSA-65", "ML-KEM-768", PqcTestCerts.RSA),
				Arguments.of("ML-DSA-87", "ML-KEM-1024", "ML-DSA-65"),                                                    // ML-DSA issuing CA
				Arguments.of("MLDSA65-ECDSA-P256-SHA512", "MLKEM768-ECDH-P256-SHA3-256", PqcTestCerts.RSA),               // composite signature, hybrid encryption
				Arguments.of("MLDSA65-Ed25519-SHA512", "MLKEM768-X25519-SHA3-256", "ML-DSA-65"),
				Arguments.of(PqcTestCerts.RSA, "ML-KEM-768", PqcTestCerts.RSA),                                           // RSA signer, PQC recipient
				Arguments.of("ML-DSA-65", PqcTestCerts.RSA, PqcTestCerts.RSA));                                           // PQC signer, RSA recipient
	}

	@ParameterizedTest
	@MethodSource("agentScenarios")
	public void testAgentProcessOutgoingAndIncoming_assertDecryptedAndSigned(String signerAlg, String recipientAlg, String caAlg) throws Exception
	{
		final KeyPair ca = PqcTestCerts.generateKeyPair(caAlg);
		final String caDn = "CN=Test CA";
		final X509Certificate caCert = PqcTestCerts.createCertificate("Test CA", null, ca.getPublic(), ca, caAlg, caDn, true,
				KeyUsage.keyCertSign | KeyUsage.cRLSign, 1);

		final KeyPair signerKp = PqcTestCerts.generateKeyPair(signerAlg);
		final KeyPair recipientKp = PqcTestCerts.generateKeyPair(recipientAlg);
		final X509Certificate signerCert = PqcTestCerts.createCertificate("sender", "sender@example.org", signerKp.getPublic(), ca, caAlg, caDn,
				false, KeyUsage.digitalSignature | KeyUsage.nonRepudiation, 2);
		final X509Certificate recipientCert = PqcTestCerts.createCertificate("recipient", "recipient@example.org", recipientKp.getPublic(), ca, caAlg,
				caDn, false, KeyUsage.keyEncipherment | KeyUsage.keyAgreement, 3);

		final X509CertificateEx signerEx = X509CertificateEx.fromX509Certificate(signerCert, signerKp.getPrivate());
		final X509CertificateEx recipientEx = X509CertificateEx.fromX509Certificate(recipientCert, recipientKp.getPrivate());

		final CertificateResolver privateResolver = addr -> addr.getAddress().startsWith("sender") ? java.util.Arrays.asList(signerEx) : java.util.Arrays.asList(recipientEx);
		final CertificateResolver publicResolver = addr -> addr.getAddress().startsWith("sender") ? java.util.Arrays.asList(signerCert) : java.util.Arrays.asList(recipientCert);
		final CertificateResolver anchors = addr -> java.util.Arrays.asList(caCert);
		final TrustAnchorResolver anchorResolver = new TrustAnchorResolver()
		{
			public CertificateResolver getOutgoingAnchors() { return anchors; }
			public CertificateResolver getIncomingAnchors() { return anchors; }
		};

		final DefaultNHINDAgent agent = new DefaultNHINDAgent("example.org", privateResolver, publicResolver, anchorResolver);

		final MimeMessage msg = new MimeMessage((Session) null);
		msg.setFrom(new InternetAddress("sender@example.org"));
		msg.addRecipient(RecipientType.TO, new InternetAddress("recipient@example.org"));
		msg.setSubject("pqc test");
		msg.setText("hello pqc");
		msg.saveChanges();

		final OutgoingMessage outgoing = agent.processOutgoing(new OutgoingMessage(new Message(msg)));
		final IncomingMessage incoming = agent.processIncoming(outgoing.getMessage());

		assertTrue(String.valueOf(incoming.getMessage().getContent()).contains("hello pqc"));
		assertNotNull(incoming.getSenderSignatures());
		assertTrue(incoming.getSenderSignatures().size() >= 1);
	}
}

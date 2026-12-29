package org.nhindirect.stagent.cert.tools.certgen;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.nhindirect.stagent.cert.X509CertificateEx;
import org.nhindirect.stagent.cert.tools.CreatePKCS12;
import org.nhindirect.stagent.cryptography.CertKeyPolicy;
import org.nhindirect.stagent.cryptography.SMIMECryptographerImpl;
import org.nhindirect.stagent.cryptography.SignedEntity;
import org.nhindirect.stagent.mail.MimeEntity;
import org.nhindirect.stagent.mail.MimeStandard;

public class CertGeneratorTest
{
	// positions in the X509 key usage array
	private static final int DIGITAL_SIGNATURE = 0;
	private static final int KEY_ENCIPHERMENT = 2;
	private static final int KEY_CERT_SIGN = 5;

	private static final char[] PASSWORD = "secret".toCharArray();

	@TempDir
	File dir;

	static Stream<String> caAlgorithms()
	{
		return Stream.concat(Stream.of(CertGenerator.RSA), CertGenerator.PQC_SIGNING_ALGORITHMS.stream());
	}

	// every signing and every encryption algorithm appears at least once
	static Stream<Arguments> leafAlgorithms()
	{
		final List<String> signing = CertGenerator.PQC_SIGNING_ALGORITHMS;
		final List<String> encryption = CertGenerator.PQC_ENCRYPTION_ALGORITHMS;

		return java.util.stream.IntStream.range(0, signing.size())
				.mapToObj(i -> Arguments.of(signing.get(i), encryption.get(i)));
	}

	private CertCreateFields fields(String email, String name, String keyAlg, char[] password, CertCreateFields ca)
	{
		final Map<String, Object> attributes = new HashMap<>();
		attributes.put("CN", name);
		attributes.put("EMAILADDRESS", email);
		attributes.put("KEYENC", "true");
		attributes.put("DIGSIG", "true");

		final CertCreateFields fields = new CertCreateFields(attributes, new File(dir, name + ".der"), new File(dir, name + "Key.der"),
				password, 365, 2048, ca == null ? null : ca.getSignerCert(), ca == null ? null : ca.getSignerKey());
		fields.setKeyAlgorithm(keyAlg);
		return fields;
	}

	private CertCreateFields createCa(String keyAlg, char[] password) throws Exception
	{
		final CertCreateFields fields = fields("ca@test.example", "ca", keyAlg, password, null);
		CertGenerator.createCertificate(fields, true);
		return fields;
	}

	private static X509Certificate read(File file) throws Exception
	{
		try (InputStream in = new FileInputStream(file))
		{
			return (X509Certificate)CertificateFactory.getInstance("X.509", "BC").generateCertificate(in);
		}
	}

	private X509CertificateEx pkcs12(CertCreateFields fields) throws Exception
	{
		final File p12 = CreatePKCS12.create(fields.getNewCertFile(), fields.getNewKeyFile(), new String(fields.getNewPassword()),
				new File(dir, fields.getNewCertFile().getName() + ".p12"));
		assertNotNull(p12);

		final KeyStore store = KeyStore.getInstance("PKCS12", "BC");
		try (InputStream in = new FileInputStream(p12))
		{
			store.load(in, "".toCharArray());
		}

		return X509CertificateEx.fromX509Certificate((X509Certificate)store.getCertificate("privCert"),
				(PrivateKey)store.getKey("privCert", "".toCharArray()));
	}

	private static MimeEntity textEntity() throws Exception
	{
		final MimeEntity entity = new MimeEntity();
		entity.setText("Hello world.");
		entity.setHeader(MimeStandard.ContentTypeHeader, "text/plain");
		return entity;
	}

	@ParameterizedTest
	@MethodSource("caAlgorithms")
	public void createCa_loadFromFiles_assertSameKeyAlgorithm(String keyAlg) throws Exception
	{
		for (char[] password : new char[][] {PASSWORD, new char[0]})
		{
			final CertCreateFields ca = createCa(keyAlg, password);
			final X509Certificate cert = read(ca.getNewCertFile());

			cert.verify(cert.getPublicKey(), "BC");
			assertTrue(cert.getBasicConstraints() >= 0);
			if (keyAlg.equals(CertGenerator.RSA))
				assertEquals("SHA256WITHRSA", cert.getSigAlgName().toUpperCase());
			else
				assertTrue(cert.getKeyUsage()[KEY_CERT_SIGN]);

			final CertCreateFields loaded = CertLoader.loadCertificate(ca.getNewCertFile(), ca.getNewKeyFile(), password);
			assertEquals(keyAlg, loaded.getKeyAlgorithm());
			assertNotNull(loaded.getSignerKey());

			// a loaded CA can issue certificates
			final CertCreateFields leaf = fields("user@test.example", "user", keyAlg, password, loaded);
			CertGenerator.createCertificate(leaf, true);
			read(leaf.getNewCertFile()).verify(cert.getPublicKey(), "BC");
		}
	}

	@ParameterizedTest
	@MethodSource("leafAlgorithms")
	public void createPqcLeafCertificates_assertSingleUseAndUsableByAgent(String signingAlg, String encryptionAlg) throws Exception
	{
		final CertCreateFields ca = createCa(signingAlg, PASSWORD);
		final CertCreateFields signing = fields("user@test.example", "user_signing", signingAlg, PASSWORD, ca);
		final CertCreateFields encryption = fields("user@test.example", "user_encryption", encryptionAlg, PASSWORD, ca);
		// ignored for an encryption certificate
		final Map<String, Object> attributes = new HashMap<>(encryption.getAttributes());
		attributes.put("ALLOWTOSIGN", "true");
		encryption.setAttributes(attributes);

		CertGenerator.createPqcLeafCertificates(signing, encryption, true);

		final X509Certificate signingCert = read(signing.getNewCertFile());
		final X509Certificate encryptionCert = read(encryption.getNewCertFile());

		// each certificate has only its own key usage bit, even though the user attributes asked for both
		assertArrayEquals(bits(DIGITAL_SIGNATURE), signingCert.getKeyUsage());
		assertArrayEquals(bits(KEY_ENCIPHERMENT), encryptionCert.getKeyUsage());

		for (X509Certificate cert : new X509Certificate[] {signingCert, encryptionCert})
		{
			cert.verify(ca.getSignerCert().getPublicKey(), "BC");
			assertEquals(-1, cert.getBasicConstraints());
			assertTrue(CertKeyPolicy.isAllowedCertKey(cert));
		}
		assertNotEquals(signingCert.getSerialNumber(), encryptionCert.getSerialNumber());

		final SMIMECryptographerImpl cryptographer = new SMIMECryptographerImpl();

		final X509CertificateEx signer = pkcs12(signing);
		final SignedEntity signed = cryptographer.sign(textEntity(), signer);
		cryptographer.checkSignature(signed, signer, new ArrayList<X509Certificate>());

		final X509CertificateEx recipient = pkcs12(encryption);
		assertNotNull(cryptographer.decrypt(cryptographer.encrypt(textEntity(), recipient), recipient));
	}

	private static boolean[] bits(int bit)
	{
		final boolean[] retVal = new boolean[9];
		retVal[bit] = true;
		return retVal;
	}

	@Test
	public void rsaCaCanIssuePqcCertificates_andPqcCaCanIssueRsa() throws Exception
	{
		final CertCreateFields rsaCa = createCa(CertGenerator.RSA, PASSWORD);
		final CertCreateFields signing = fields("user@test.example", "s", "ML-DSA-65", PASSWORD, rsaCa);
		final CertCreateFields encryption = fields("user@test.example", "e", "ML-KEM-768", PASSWORD, rsaCa);
		CertGenerator.createPqcLeafCertificates(signing, encryption, true);
		read(signing.getNewCertFile()).verify(rsaCa.getSignerCert().getPublicKey(), "BC");
		read(encryption.getNewCertFile()).verify(rsaCa.getSignerCert().getPublicKey(), "BC");

		final CertCreateFields pqcCa = createCa("ML-DSA-65", PASSWORD);
		final CertCreateFields rsaLeaf = fields("user@test.example", "r", CertGenerator.RSA, PASSWORD, pqcCa);
		CertGenerator.createCertificate(rsaLeaf, true);
		final X509Certificate cert = read(rsaLeaf.getNewCertFile());
		cert.verify(pqcCa.getSignerCert().getPublicKey(), "BC");
		// classical certificates keep the user's key usage selections
		assertTrue(cert.getKeyUsage()[DIGITAL_SIGNATURE] && cert.getKeyUsage()[KEY_ENCIPHERMENT]);
		assertNull(cert.getExtensionValue("2.5.29.14"));
	}

	@ParameterizedTest
	@MethodSource("classicalKeyUsages")
	public void createRsaLeaf_assertOnlySelectedKeyUsages(boolean keyEnc, boolean digSig, boolean allowToSign) throws Exception
	{
		final CertCreateFields ca = createCa(CertGenerator.RSA, PASSWORD);
		final CertCreateFields leaf = fields("user@test.example", "user", CertGenerator.RSA, PASSWORD, ca);
		final Map<String, Object> attributes = new HashMap<>(leaf.getAttributes());
		attributes.put("KEYENC", Boolean.toString(keyEnc));
		attributes.put("DIGSIG", Boolean.toString(digSig));
		attributes.put("ALLOWTOSIGN", Boolean.toString(allowToSign));
		leaf.setAttributes(attributes);

		CertGenerator.createCertificate(leaf, true);

		final X509Certificate cert = read(leaf.getNewCertFile());
		assertEquals(keyEnc, cert.getKeyUsage()[KEY_ENCIPHERMENT]);
		assertEquals(digSig, cert.getKeyUsage()[DIGITAL_SIGNATURE]);
		assertEquals(allowToSign, cert.getKeyUsage()[KEY_CERT_SIGN]);
		assertEquals(allowToSign, cert.getBasicConstraints() >= 0);
	}

	static Stream<Arguments> classicalKeyUsages()
	{
		return Stream.of(Arguments.of(true, true, false), Arguments.of(true, false, false), Arguments.of(false, true, false),
				Arguments.of(false, true, true), Arguments.of(false, false, true));
	}

	@Test
	public void createCa_encryptionAlgorithm_assertRejected()
	{
		assertThrows(IllegalArgumentException.class, () -> createCa("ML-KEM-768", PASSWORD));
	}

	@Test
	public void createPqcLeafCertificates_algorithmsSwapped_assertRejected() throws Exception
	{
		final CertCreateFields ca = createCa("ML-DSA-65", PASSWORD);

		assertThrows(IllegalArgumentException.class, () -> CertGenerator.createPqcLeafCertificates(
				fields("user@test.example", "s", "ML-KEM-768", PASSWORD, ca), fields("user@test.example", "e", "ML-DSA-65", PASSWORD, ca), true));
	}

	@ParameterizedTest
	@MethodSource("caAlgorithms")
	public void createCertFromCsr_assertSignedByCa(String keyAlg) throws Exception
	{
		final CertCreateFields ca = createCa(keyAlg, PASSWORD);

		final KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65", "BC");
		final KeyPair keyPair = kpg.generateKeyPair();
		final PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=csr.test.example"), keyPair.getPublic())
				.build(new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(keyPair.getPrivate()));

		final X509Certificate cert = CertGenerator.createCertFromCSR(csr, ca);

		cert.verify(ca.getSignerCert().getPublicKey(), "BC");
		assertArrayEquals(bits(DIGITAL_SIGNATURE), cert.getKeyUsage());
	}
}

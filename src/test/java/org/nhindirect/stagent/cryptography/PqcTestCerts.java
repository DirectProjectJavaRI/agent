package org.nhindirect.stagent.cryptography;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.stagent.cert.X509CertificateEx;

/**
 * Generates certificates for post-quantum and hybrid tests.  No PQC certificates are checked in as test resources, so
 * keys and certificates are generated when the tests run.  Algorithm names are the BouncyCastle key generator names.
 * The composite, hybrid and ML-KEM algorithms require BouncyCastle 1.87 or later.
 */
public class PqcTestCerts
{
	public static final String RSA = "RSA";

	// signing keys the agent accepts (ML-DSA parameter sets and the supported composite ML-DSA algorithms)
	public static final String[] SIGNING_ALGS = {RSA, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
			"MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-Ed25519-SHA512"};

	// encryption keys the agent accepts (ML-KEM parameter sets and the supported hybrid ML-KEM algorithms)
	public static final String[] ENCRYPTION_ALGS = {RSA, "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
			"MLKEM768-X25519-SHA3-256", "MLKEM768-ECDH-P256-SHA3-256", "MLKEM768-ECDH-P384-SHA3-256"};

	public static KeyPair generateKeyPair(String alg) throws Exception
	{
		CryptoExtensions.registerJCEProviders();
		final KeyPairGenerator gen = KeyPairGenerator.getInstance(alg.equals(RSA) ? "RSA" : alg, "BC");
		if (alg.equals(RSA))
			gen.initialize(2048);
		return gen.generateKeyPair();
	}

	/** The JCA signature algorithm used by an issuer with the given key algorithm. */
	public static String signatureAlgorithmFor(String keyAlg)
	{
		if (keyAlg.equals(RSA))
			return "SHA256withRSA";
		if (keyAlg.equals("EC"))
			return "SHA256withECDSA";
		return keyAlg;
	}

	public static X509Certificate createCertificate(String cn, String email, PublicKey subjectKey, KeyPair issuerKey, String issuerKeyAlg,
			String issuerDn, boolean ca, int keyUsage, long serial) throws Exception
	{
		return createCertificate(cn, email, subjectKey, issuerKey, issuerKeyAlg, issuerDn, null, ca, keyUsage, serial);
	}

	/**
	 * Same as above, plus an optional issuer alternative name (rfc822) extension.  The trust chain validator uses this email address
	 * to resolve intermediate issuer certificates from its certificate resolvers.
	 */
	public static X509Certificate createCertificate(String cn, String email, PublicKey subjectKey, KeyPair issuerKey, String issuerKeyAlg,
			String issuerDn, String issuerEmail, boolean ca, int keyUsage, long serial) throws Exception
	{
		final Date notBefore = new Date(System.currentTimeMillis() - 86400000L);
		final Date notAfter = new Date(notBefore.getTime() + 365L * 86400000L);

		final JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuerDn), BigInteger.valueOf(serial),
				notBefore, notAfter, new X500Name("CN=" + cn + (email != null ? ",E=" + email : "")), subjectKey);

		final JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
		builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
		builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
		builder.addExtension(Extension.subjectKeyIdentifier, false, utils.createSubjectKeyIdentifier(subjectKey));
		if (email != null)
			builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.rfc822Name, email)));

		if (issuerEmail != null)
			builder.addExtension(Extension.issuerAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.rfc822Name, issuerEmail)));

		return new JcaX509CertificateConverter().setProvider("BC").getCertificate(
				builder.build(new JcaContentSignerBuilder(signatureAlgorithmFor(issuerKeyAlg)).setProvider("BC").build(issuerKey.getPrivate())));
	}

	/** A self signed certificate with its private key, suitable for signing. */
	public static X509CertificateEx selfSignedSigningCert(String keyAlg) throws Exception
	{
		final KeyPair kp = generateKeyPair(keyAlg);
		final X509Certificate cert = createCertificate("signer-" + keyAlg, null, kp.getPublic(), kp, keyAlg, "CN=signer-" + keyAlg, false,
				KeyUsage.digitalSignature | KeyUsage.nonRepudiation, System.nanoTime() & 0xFFFFFFFFL);
		return X509CertificateEx.fromX509Certificate(cert, kp.getPrivate());
	}

	/** A self signed certificate with its private key, suitable for encryption.  The issuer is always an RSA key to keep key generation cheap. */
	public static X509CertificateEx selfSignedEncryptionCert(String keyAlg) throws Exception
	{
		final KeyPair kp = generateKeyPair(keyAlg);
		final KeyPair issuer = keyAlg.equals(RSA) ? kp : generateKeyPair("ML-DSA-65");
		final String issuerAlg = keyAlg.equals(RSA) ? RSA : "ML-DSA-65";
		final X509Certificate cert = createCertificate("recipient-" + keyAlg, null, kp.getPublic(), issuer, issuerAlg, "CN=recipient-" + keyAlg, false,
				KeyUsage.keyEncipherment | KeyUsage.keyAgreement, System.nanoTime() & 0xFFFFFFFFL);
		return X509CertificateEx.fromX509Certificate(cert, kp.getPrivate());
	}
}

package org.nhindirect.stagent.cert.tools;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

import jakarta.mail.internet.MimeBodyPart;

import org.apache.commons.io.FileUtils;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.mail.smime.SMIMEEnveloped;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.stagent.cert.X509CertificateEx;
import org.nhindirect.stagent.cryptography.SMIMECryptographerImpl;
import org.nhindirect.stagent.mail.MimeEntity;

/**
 * Decrypts an S/MIME encrypted message with a private key from a PKCS12 file as a debugging aid.  Decryption goes through the
 * same SMIMECryptographerImpl code the agent uses, so it works for any recipient key type the agent supports
 * (RSA, ML-KEM and hybrid ML-KEM).
 * <p>
 * Usage: MessagaeDecryptor [messageFile [pkcs12File [password]]]
 * With no arguments, the original default file locations are used.
 */
public class MessagaeDecryptor
{
	static
	{
    	CryptoExtensions.registerJCEProviders();
	}

	public static void main(String[] args)
	{
		try
		{
			final String keyStoreFile = args.length > 1 ? args[1] : "/Users/gm2552/Desktop/AnchorApproval/ATABValidationKeysAndAnchors/good.p12";
			final String password = args.length > 2 ? args[2] : "";
			final String messageFile = args.length > 0 ? args[0] : "/users/gm2552/Desktop/dec.txt";

			// load with the configured JCE provider (BouncyCastle) since the JDK's PKCS12 key store cannot read post quantum keys
			final KeyStore store = KeyStore.getInstance("PKCS12", CryptoExtensions.getJCEProviderName());
			store.load(FileUtils.openInputStream(new File(keyStoreFile)), password.toCharArray());
			final String alias = store.aliases().nextElement();
			final PrivateKey key = (PrivateKey)store.getKey(alias, password.toCharArray());
			final X509Certificate cert = (X509Certificate)store.getCertificate(alias);

			final SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded());
			System.out.println("Decryption certificate key algorithm: " + spki.getAlgorithm().getAlgorithm().getId() + " ("
					+ new DefaultAlgorithmNameFinder().getAlgorithmName(spki.getAlgorithm()) + ")");

			final byte[] message = FileUtils.readFileToByteArray(new File(messageFile));

			final SMIMEEnveloped env = new SMIMEEnveloped(new MimeBodyPart(new ByteArrayInputStream(message)));
			System.out.println("Alg OID: " + env.getEncryptionAlgOID());

			// the cryptographer picks the recipient id and decryption recipient from the certificate's key type
			final MimeEntity decrypted = SMIMECryptographerImpl.Default.decrypt(new MimeEntity(new ByteArrayInputStream(message)),
					X509CertificateEx.fromX509Certificate(cert, key));

			System.out.println("Decrypted " + decrypted.getContentAsBytes().length + " bytes of content.");
		}
		catch (Exception e)
		{
			e.printStackTrace();
		}
	}
}

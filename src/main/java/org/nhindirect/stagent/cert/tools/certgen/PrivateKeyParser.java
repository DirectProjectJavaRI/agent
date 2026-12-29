package org.nhindirect.stagent.cert.tools.certgen;

import java.security.PrivateKey;

import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.nhindirect.common.crypto.CryptoExtensions;

/**
 * Parses DER encoded PKCS8 private key files.  The key algorithm is read from the key itself.
 */
public final class PrivateKeyParser
{
	static
	{
		CryptoExtensions.registerJCEProviders();
	}

	private PrivateKeyParser() {}

	/**
	 * @param keyData The DER encoded PKCS8 key, optionally password encrypted.
	 * @param password The password of an encrypted key.  Null or empty if the key is not encrypted.
	 */
	public static PrivateKey parse(byte[] keyData, char[] password) throws Exception
	{
		byte[] pkcs8 = keyData;

		if (password != null && password.length > 0)
		{
			final EncryptedPrivateKeyInfo encInfo = new EncryptedPrivateKeyInfo(keyData);
			final SecretKeyFactory secFactory = SecretKeyFactory.getInstance(encInfo.getAlgName(), CryptoExtensions.getJCEProviderName());
			final SecretKey secKey = secFactory.generateSecret(new PBEKeySpec(password));
			pkcs8 = encInfo.getKeySpec(secKey, CryptoExtensions.getJCEProviderName()).getEncoded();
		}

		return new JcaPEMKeyConverter().setProvider(CryptoExtensions.getJCEProviderName())
				.getPrivateKey(PrivateKeyInfo.getInstance(pkcs8));
	}
}

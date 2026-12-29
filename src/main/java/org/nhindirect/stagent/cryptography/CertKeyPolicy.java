package org.nhindirect.stagent.cryptography;

import java.util.Arrays;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Policy for the size/strength of the public key in a certificate.  The key is identified by the OID in its
 * SubjectPublicKeyInfo rather than by the name the JCA provider reports, so keys whose names merely contain "RSA"
 * (such as composite keys with an RSA component) are not mistaken for plain RSA keys.
 * <p>
 * Used by both the cryptographer and the trust model so the rules live in one place.
 */
public final class CertKeyPolicy
{
	// Parameter sets ordered weakest to strongest, and the index of the weakest one allowed.  Raise the minimum to disallow weaker sets.
	private static final List<ASN1ObjectIdentifier> ML_DSA_BY_STRENGTH = Arrays.asList(
			NISTObjectIdentifiers.id_ml_dsa_44, NISTObjectIdentifiers.id_ml_dsa_65, NISTObjectIdentifiers.id_ml_dsa_87);
	private static final int MIN_ML_DSA_STRENGTH = 0;   // ML-DSA-44

	private static final List<ASN1ObjectIdentifier> ML_KEM_BY_STRENGTH = Arrays.asList(
			NISTObjectIdentifiers.id_alg_ml_kem_512, NISTObjectIdentifiers.id_alg_ml_kem_768, NISTObjectIdentifiers.id_alg_ml_kem_1024);
	private static final int MIN_ML_KEM_STRENGTH = 0;   // ML-KEM-512

	private CertKeyPolicy() {}

	/**
	 * Gets the public key algorithm OID from the certificate's SubjectPublicKeyInfo.
	 */
	public static ASN1ObjectIdentifier getPublicKeyAlgorithmOid(X509Certificate cert)
	{
		return SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded()).getAlgorithm().getAlgorithm();
	}

	/**
	 * Determines if a certificate has a key of acceptable size/strength.  RSA keys (including RSASSA-PSS) MUST be at least 2048 bits.
	 * ML-DSA and ML-KEM keys must meet the minimum parameter set.  Other key types are not restricted here.
	 */
	public static boolean isAllowedCertKey(X509Certificate cert)
	{
		final ASN1ObjectIdentifier keyAlgOid = getPublicKeyAlgorithmOid(cert);

		if (PKCSObjectIdentifiers.rsaEncryption.equals(keyAlgOid) || PKCSObjectIdentifiers.id_RSAES_OAEP.equals(keyAlgOid) ||
				PKCSObjectIdentifiers.id_RSASSA_PSS.equals(keyAlgOid))
		{
			final RSAPublicKey rsaPk = (RSAPublicKey) cert.getPublicKey();
			return rsaPk.getModulus().bitLength() >= 2048;
		}

		final int mlDsaStrength = ML_DSA_BY_STRENGTH.indexOf(keyAlgOid);
		if (mlDsaStrength >= 0)
			return mlDsaStrength >= MIN_ML_DSA_STRENGTH;

		final int mlKemStrength = ML_KEM_BY_STRENGTH.indexOf(keyAlgOid);
		if (mlKemStrength >= 0)
			return mlKemStrength >= MIN_ML_KEM_STRENGTH;

		return true;
	}
}

/* 
Copyright (c) 2010, NHIN Direct Project
All rights reserved.

Authors:
   Greg Meyer      gm2552@cerner.com
 
Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer 
in the documentation and/or other materials provided with the distribution.  Neither the name of the The NHIN Direct Project (nhindirect.org). 
nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, 
THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS 
BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE 
GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, 
STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF 
THE POSSIBILITY OF SUCH DAMAGE.
*/

package org.nhindirect.stagent.cert.tools.certgen;

import java.util.Arrays;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;

import org.apache.commons.io.FileUtils;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.crypto.prng.VMPCRandomGenerator;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.nhindirect.common.crypto.CryptoExtensions;

/**
 * Engine for generating self signed certificates and leaf node certificates.
 * @author Greg Meyer
 *
 */
///CLOVER:OFF
public class CertGenerator 
{
	private static final String PBE_WITH_MD5_AND_DES_CBC_OID  = "1.2.840.113549.1.5.3";

	
	public static final String RSA = "RSA";
	
	/** Post-quantum and composite signing algorithms, usable for CA and signing certificates. */
	public static final List<String> PQC_SIGNING_ALGORITHMS = Arrays.asList("ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
			"MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-Ed25519-SHA512");
	
	/** Post-quantum and hybrid key encapsulation algorithms, usable for encryption certificates only. */
	public static final List<String> PQC_ENCRYPTION_ALGORITHMS = Arrays.asList("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
			"MLKEM768-X25519-SHA3-256", "MLKEM768-ECDH-P256-SHA3-256", "MLKEM768-ECDH-P384-SHA3-256");
	
    static
    {
		CryptoExtensions.registerJCEProviders();
    }	
	
	public static CertCreateFields createCertificate(CertCreateFields fields) throws Exception
	{
		// use for passivity reasons
		return createCertificate(fields, false);		
	}
	
	public static CertCreateFields createCertificate(CertCreateFields fields, boolean addAltNames) throws Exception
	{
		final String keyAlg = fields.getKeyAlgorithm();
		
		if (fields.getSignerCert() == null && PQC_ENCRYPTION_ALGORITHMS.contains(keyAlg))
			throw new IllegalArgumentException("A certificate authority requires a signing algorithm; " + keyAlg + " can only encrypt.");
		
		final KeyPairGenerator kpg = KeyPairGenerator.getInstance(keyAlg, CryptoExtensions.getJCEProviderName());
		
		if (RSA.equals(keyAlg))
			kpg.initialize(fields.getKeyStrength(), new SecureRandom());
		
		final KeyPair keyPair = kpg.generateKeyPair();
		
		if (fields.getSignerCert() == null)
			// this is request for a new CA
			return createNewCA(fields, keyPair, addAltNames);
		else
			// new leaf certificate request
			return createLeafCertificate(fields, keyPair, addAltNames);		
	}	
	
	/**
	 * Creates the pair of single use certificates needed with post-quantum algorithms: one for signing and one for encryption.
	 * @param signing Fields for the signing certificate, including its output files and signing algorithm.
	 * @param encryption Fields for the encryption certificate, including its output files and encryption algorithm.
	 */
	public static void createPqcLeafCertificates(CertCreateFields signing, CertCreateFields encryption, boolean addAltNames) throws Exception
	{
		if (!PQC_SIGNING_ALGORITHMS.contains(signing.getKeyAlgorithm()))
			throw new IllegalArgumentException(signing.getKeyAlgorithm() + " is not a post-quantum signing algorithm.");
		if (!PQC_ENCRYPTION_ALGORITHMS.contains(encryption.getKeyAlgorithm()))
			throw new IllegalArgumentException(encryption.getKeyAlgorithm() + " is not a post-quantum encryption algorithm.");
		
		createCertificate(signing, addAltNames);
		createCertificate(encryption, addAltNames);
	}
	
	/**
	 * Gets the name of a private key's algorithm as used by this generator.
	 */
	public static String getKeyAlgorithmName(Key key)
	{
		return key.getAlgorithm().startsWith(RSA) ? RSA : key.getAlgorithm();
	}
	
	/*
	 * The signature algorithm is determined by the issuer's key.  ML-DSA and composite keys use the same name for both.
	 */
	private static ContentSigner createSigner(PrivateKey issuerKey) throws Exception
	{
		final String keyAlg = getKeyAlgorithmName(issuerKey);
		
		return new JcaContentSignerBuilder(RSA.equals(keyAlg) ? "SHA256WithRSAEncryption" : keyAlg)
				.setProvider(CryptoExtensions.getJCEProviderName())
				.build(issuerKey);
	}
	
	private static X509Certificate sign(JcaX509v3CertificateBuilder builder, PrivateKey issuerKey) throws Exception
	{
		return new JcaX509CertificateConverter()
				.setProvider(CryptoExtensions.getJCEProviderName())
				.getCertificate(builder.build(createSigner(issuerKey)));
	}
	
	public static long generatePositiveRandom()
	{
		Random ranGen;
		long retVal = -1;
		byte[] seed = new byte[8];
		VMPCRandomGenerator seedGen = new VMPCRandomGenerator();
		seedGen.addSeedMaterial(new SecureRandom().nextLong());
		seedGen.nextBytes(seed);
		ranGen = new SecureRandom(seed);
		while (retVal < 1)
		{
			retVal = ranGen.nextLong(); 						
		}
		
		return retVal;
	}
	
	public static X509Certificate createCertFromCSR(PKCS10CertificationRequest certReq, CertCreateFields signerCert) throws Exception
	{
		// Verify the CSR signature
		final JcaContentVerifierProviderBuilder verifierBuilder = new JcaContentVerifierProviderBuilder()
				.setProvider(CryptoExtensions.getJCEProviderName());
		if (!certReq.isSignatureValid(verifierBuilder.build(certReq.getSubjectPublicKeyInfo())))
			throw new Exception("CSR signature is invalid");

		// Extract the public key from the CSR
		final PublicKey publicKey = new JcaPKCS10CertificationRequest(certReq.getEncoded())
				.setProvider(CryptoExtensions.getJCEProviderName()).getPublicKey();

		final Calendar start = Calendar.getInstance();
		final Calendar end = Calendar.getInstance();
		end.add(Calendar.YEAR, 3);

		final X500Name subjectDN = certReq.getSubject();
		final X500Name issuerDN = new JcaX509CertificateHolder(signerCert.getSignerCert()).getSubject();

		final JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
				issuerDN,
				BigInteger.valueOf(generatePositiveRandom()),
				start.getTime(),
				end.getTime(),
				subjectDN,
				publicKey);

		// Copy extensions from the CSR into the certificate; track whether a SAN, key usage, and SKI were included
		boolean hasSAN = false;
		boolean hasKeyUsage = false;
		boolean hasSKI = false;
		final Attribute[] attrs = certReq.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest);
		if (attrs != null && attrs.length > 0)
		{
			final Extensions extensions = Extensions.getInstance(attrs[0].getAttrValues().getObjectAt(0));
			for (ASN1ObjectIdentifier oid : extensions.getExtensionOIDs())
			{
				certBuilder.addExtension(extensions.getExtension(oid));
			}
			hasSAN = extensions.getExtension(Extension.subjectAlternativeName) != null;
			hasKeyUsage = extensions.getExtension(Extension.keyUsage) != null;
			hasSKI = extensions.getExtension(Extension.subjectKeyIdentifier) != null;
		}

		// If the CSR had no Subject Key Identifier, generate one from the public key
		if (!hasSKI)
		{
			certBuilder.addExtension(Extension.subjectKeyIdentifier, false,
					new JcaX509ExtensionUtils().createSubjectKeyIdentifier(publicKey));
		}

		// If the CSR had no key usage, default to digitalSignature and keyEncipherment
		if (!hasKeyUsage)
		{
			// post-quantum signing keys cannot be used for encryption
			certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(PQC_SIGNING_ALGORITHMS.contains(publicKey.getAlgorithm()) ?
					KeyUsage.digitalSignature : KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
		}

		// If the CSR had no SAN, add a DNS SAN derived from the subject CN
		if (!hasSAN)
		{
			final RDN[] rdns = subjectDN.getRDNs(BCStyle.CN);
			if (rdns.length > 0)
			{
				final String cn = IETFUtils.valueToString(rdns[0].getFirst().getValue());
				certBuilder.addExtension(Extension.subjectAlternativeName, false,
						new GeneralNames(new GeneralName(GeneralName.dNSName, cn)));
			}
		}

		// Sign the certificate with the signer's private key
		return sign(certBuilder, (PrivateKey) signerCert.getSignerKey());
	}
	
	private static CertCreateFields createNewCA(CertCreateFields fields, KeyPair keyPair, boolean addAltNames) throws Exception
	{
		StringBuilder dnBuilder = new StringBuilder();
		
		String altName = "";
		
		// create the DN
		if (fields.getAttributes().containsKey("EMAILADDRESS"))
		{
			dnBuilder.append("EMAILADDRESS=").append(fields.getAttributes().get("EMAILADDRESS")).append(", ");
			altName = fields.getAttributes().get("EMAILADDRESS").toString();
		}
		
		if (fields.getAttributes().containsKey("CN"))
			dnBuilder.append("CN=").append(fields.getAttributes().get("CN")).append(", ");
		
		if (fields.getAttributes().containsKey("C"))
			dnBuilder.append("C=").append(fields.getAttributes().get("C")).append(", ");
		
		if (fields.getAttributes().containsKey("ST"))
			dnBuilder.append("ST=").append(fields.getAttributes().get("ST")).append(", ");	
		
		if (fields.getAttributes().containsKey("L"))
			dnBuilder.append("L=").append(fields.getAttributes().get("L")).append(", ");	
		
		if (fields.getAttributes().containsKey("O"))
			dnBuilder.append("O=").append(fields.getAttributes().get("O")).append(", ");				
		
		String DN = dnBuilder.toString().trim();
		if (DN.endsWith(","))
			DN = DN.substring(0, DN.length() - 1);
		
		Calendar start = Calendar.getInstance();
		Calendar end = Calendar.getInstance();
		end.add(Calendar.DAY_OF_MONTH, fields.getExpDays()); 
		
		final X500Name name = new X500Name(DN); // issuer and subject are the same for a CA
		final JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, 
				BigInteger.valueOf(generatePositiveRandom()), start.getTime(), end.getTime(), name, keyPair.getPublic());
		
		builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
		
		if (!RSA.equals(fields.getKeyAlgorithm()))
		{
			builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
			builder.addExtension(Extension.subjectKeyIdentifier, false,
					new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic()));
		}
		
		if (addAltNames && !altName.isEmpty())
		{
			int nameType = altName.contains("@") ? GeneralName.rfc822Name : GeneralName.dNSName;
			
			builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(nameType, altName)));
		}
		
		final X509Certificate newCACert = sign(builder, keyPair.getPrivate());
		
		// validate the certificate 
		newCACert.verify(keyPair.getPublic(), CryptoExtensions.getJCEProviderName());
		
		// write the certificate the file system
		writeCertAndKey(newCACert, keyPair.getPrivate(), fields);
		
		return fields;
	}
	
	private static CertCreateFields createLeafCertificate(CertCreateFields fields, KeyPair keyPair, boolean addAltNames) throws Exception
	{
		String altName = "";
		StringBuilder dnBuilder = new StringBuilder();
		
		// create the DN
		if (fields.getAttributes().containsKey("EMAILADDRESS"))
		{
			dnBuilder.append("EMAILADDRESS=").append(fields.getAttributes().get("EMAILADDRESS")).append(", ");
			altName = fields.getAttributes().get("EMAILADDRESS").toString();
		}
		
		if (fields.getAttributes().containsKey("CN"))
			dnBuilder.append("CN=").append(fields.getAttributes().get("CN")).append(", ");
		
		if (fields.getAttributes().containsKey("C"))
			dnBuilder.append("C=").append(fields.getAttributes().get("C")).append(", ");
		
		if (fields.getAttributes().containsKey("ST"))
			dnBuilder.append("ST=").append(fields.getAttributes().get("ST")).append(", ");	
		
		if (fields.getAttributes().containsKey("L"))
			dnBuilder.append("L=").append(fields.getAttributes().get("L")).append(", ");	
		
		if (fields.getAttributes().containsKey("O"))
			dnBuilder.append("O=").append(fields.getAttributes().get("O")).append(", ");				
		
		String DN = dnBuilder.toString().trim();
		if (DN.endsWith(","))
			DN = DN.substring(0, DN.length() - 1);
		
		Calendar start = Calendar.getInstance();
		Calendar end = Calendar.getInstance();
		end.add(Calendar.DAY_OF_MONTH, fields.getExpDays()); 
		
		// issuer is the parent cert
		final JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
				new JcaX509CertificateHolder(fields.getSignerCert()).getSubject(),
				BigInteger.valueOf(generatePositiveRandom()), // not the best way to do this... generally done with a db file
				start.getTime(), end.getTime(), new X500Name(DN), keyPair.getPublic());
		
		// pointer to the parent CA
		builder.addExtension(Extension.authorityKeyIdentifier, false,
				new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(fields.getSignerCert()));
		
		final boolean pqcSigning = PQC_SIGNING_ALGORITHMS.contains(fields.getKeyAlgorithm());
		final boolean pqcEncryption = PQC_ENCRYPTION_ALGORITHMS.contains(fields.getKeyAlgorithm());
		
		// an encryption only certificate can never sign other certificates
		boolean allowToSign = !pqcEncryption && (fields.getAttributes().get("ALLOWTOSIGN") != null && 
				fields.getAttributes().get("ALLOWTOSIGN").toString().equalsIgnoreCase("true"));
		
		builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(allowToSign));
		
		int keyUsage = 0;
		if (pqcSigning)
			keyUsage = KeyUsage.digitalSignature | (allowToSign ? KeyUsage.keyCertSign : 0);
		else if (pqcEncryption)
			keyUsage = KeyUsage.keyEncipherment;
		else
		{
			// classical certificates use the key usage selected by the user
			if  (fields.getAttributes().get("KEYENC") != null && 
					fields.getAttributes().get("KEYENC").toString().equalsIgnoreCase("true"))
				keyUsage = keyUsage | KeyUsage.keyEncipherment;
			
			if  (fields.getAttributes().get("DIGSIG") != null && 
					fields.getAttributes().get("DIGSIG").toString().equalsIgnoreCase("true"))
				keyUsage = keyUsage | KeyUsage.digitalSignature;
			
			if (allowToSign)
				keyUsage = keyUsage | KeyUsage.keyCertSign;
		}
		
		if (keyUsage > 0)
			builder.addExtension(Extension.keyUsage, pqcSigning || pqcEncryption, new KeyUsage(keyUsage));
		
		if (pqcSigning || pqcEncryption)
			builder.addExtension(Extension.subjectKeyIdentifier, false,
					new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic()));
		
		if (fields.getSignerCert().getSubjectAlternativeNames() != null)
		{
			final List<GeneralName> issuerNames = new ArrayList<>();
			for (List<?> names : fields.getSignerCert().getSubjectAlternativeNames())
				issuerNames.add(new GeneralName((Integer)names.get(0), names.get(1).toString()));
			
			builder.addExtension(Extension.issuerAlternativeName, false, 
					new GeneralNames(issuerNames.toArray(new GeneralName[0])));
		}
		
		if (addAltNames && !altName.isEmpty())
		{
			int nameType = altName.contains("@") ? GeneralName.rfc822Name : GeneralName.dNSName;
			
			builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(nameType, altName)));
		}
		
		// use the CA's private key to sign the certificate
		final X509Certificate newCert = sign(builder, (PrivateKey)fields.getSignerKey());
		
		// validate the certificate 
		newCert.verify(fields.getSignerCert().getPublicKey(), CryptoExtensions.getJCEProviderName());
		
		// write the certificate the file system
		writeCertAndKey(newCert, keyPair.getPrivate(), fields);
		
		return fields;
	}	
	
	private static void writeCertAndKey(X509Certificate cert, PrivateKey key, CertCreateFields fields) throws Exception
	{
		// write the cert
		FileUtils.writeByteArrayToFile(fields.getNewCertFile(), cert.getEncoded());		
		
		if (fields.getNewPassword() == null || fields.getNewPassword().length == 0)
		{
			// no password... just write the file 
			FileUtils.writeByteArrayToFile(fields.getNewKeyFile(), key.getEncoded());
		}
		else
		{
			// encypt it, then write it
			
			// prime the salts
			byte[] salt = new byte[8];
			VMPCRandomGenerator ranGen = new VMPCRandomGenerator();
			ranGen.addSeedMaterial(new SecureRandom().nextLong());
			ranGen.nextBytes(salt);

			// create PBE parameters from salt and iteration count
			PBEParameterSpec pbeSpec = new PBEParameterSpec(salt, 20);
			   

			PBEKeySpec pbeKeySpec = new PBEKeySpec(fields.getNewPassword());
			SecretKey sKey = SecretKeyFactory.getInstance("PBEWithMD5AndDES", CryptoExtensions.getJCEProviderName()).generateSecret(pbeKeySpec); 
			
			// encrypt
			Cipher cipher = Cipher.getInstance("PBEWithMD5AndDES", CryptoExtensions.getJCEProviderName());
			cipher.init(Cipher.ENCRYPT_MODE, sKey, pbeSpec, null);
			byte[] plain = (byte[])key.getEncoded();
			byte[] encrKey = cipher.doFinal(plain, 0, plain.length);

			// set the algorithm parameters
			AlgorithmParameters pbeParams = AlgorithmParameters.getInstance(PBE_WITH_MD5_AND_DES_CBC_OID, Security.getProvider("SunJCE"));

			pbeParams.init(pbeSpec);

			// place in a EncryptedPrivateKeyInfo to encode to the proper file format
			EncryptedPrivateKeyInfo info = new EncryptedPrivateKeyInfo(pbeParams,encrKey);
			
			// now write it to the file
			FileUtils.writeByteArrayToFile(fields.getNewKeyFile(), info.getEncoded());
		}
			
		if (fields.getSignerCert() == null)
			fields.setSignerCert(cert);
		
		if (fields.getSignerKey() == null)
			fields.setSignerKey(key);
	}
}
///CLOVER:ON
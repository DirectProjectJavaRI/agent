/* 
Copyright (c) 2010, NHIN Direct Project
All rights reserved.

Authors:
   Umesh Madan     umeshma@microsoft.com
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

package org.nhindirect.stagent.cryptography;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Arrays;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Set;
import java.util.List;
import java.util.Map;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;

import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.mail.MessagingException;
import javax.mail.internet.ContentType;
import javax.mail.internet.InternetHeaders;
import javax.mail.internet.MimeBodyPart;
import javax.mail.internet.MimeMultipart;
import javax.mail.internet.ParseException;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAESOAEPparams;
import org.bouncycastle.asn1.smime.SMIMECapabilitiesAttribute;
import org.bouncycastle.asn1.smime.SMIMECapability;
import org.bouncycastle.asn1.smime.SMIMECapabilityVector;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.Recipient;
import org.bouncycastle.cms.RecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientId;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.mail.smime.CMSProcessableBodyPart;
import org.bouncycastle.mail.smime.SMIMEEnveloped;
import org.bouncycastle.mail.smime.SMIMEEnvelopedGenerator;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.nhindirect.common.crypto.CryptoExtensions;
import org.nhindirect.common.options.OptionsManager;
import org.nhindirect.common.options.OptionsParameter;
import org.nhindirect.stagent.NHINDException;
import org.nhindirect.stagent.SignatureValidationException;
import org.nhindirect.stagent.cert.X509CertificateEx;
import org.nhindirect.stagent.cryptography.bc.DirectJceKeyTransEnvelopedRecipient;
import org.nhindirect.stagent.mail.Message;
import org.nhindirect.stagent.mail.MimeEntity;
import org.nhindirect.stagent.mail.MimeError;
import org.nhindirect.stagent.mail.MimeException;
import org.nhindirect.stagent.mail.MimeStandard;
import org.nhindirect.stagent.parser.EntitySerializer;

import lombok.extern.slf4j.Slf4j;

import org.apache.commons.codec.binary.Base64;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.io.IOUtils;

/**
 * Executes the cryptography operations.  This include encryption, decryption, and signature generation. 
 * @author Greg Meyer
 * @author Umesh Madan
 *
 */
@Slf4j
public class SMIMECryptographerImpl implements Cryptographer
{
    // Using the BC PKCSObjectIdentifiers type is not compatible across versions of the BC library
    public final static ASN1ObjectIdentifier x509CertificateObjectsIdent = new ASN1ObjectIdentifier("1.2.840.113549.1.9.22.1");

    public final static SMIMECryptographerImpl Default = new SMIMECryptographerImpl();

    protected EncryptionAlgorithm m_encryptionAlgorithm;

    protected EncryptionAlgorithm m_keyEncryptionAlgorithm;

    protected DigestAlgorithm m_keyEncryptionDigestAlgorithm;
    protected DigestAlgorithm m_digestAlgorithm;
    protected boolean m_includeEpilogue = true;
    protected boolean enforceStrongEncryption;
    protected boolean enforceStrongDigests;

    private boolean m_logDigest = false;

    /**
     * Constructs a Cryptographer with a default EncryptionAlgorithm and DigestAlgorithm.
     */
    public SMIMECryptographerImpl()
    {
        OptionsParameter param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_SMIME_ENCRYPTION_ALGORITHM);
        this.m_encryptionAlgorithm = (param == null) ? EncryptionAlgorithm.AES128 : EncryptionAlgorithm.fromString(param.getParamValue(), EncryptionAlgorithm.AES128);

        param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_KEY_ENCRYPTION_ALGORITHM);
        this.m_keyEncryptionAlgorithm = (param == null) ? EncryptionAlgorithm.RSA_OAEP : EncryptionAlgorithm.fromString(param.getParamValue(), EncryptionAlgorithm.RSA_OAEP);

        param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_KEY_ENCRYPTION_DIGEST_ALGORITHM);
        this.m_keyEncryptionDigestAlgorithm = (param == null) ? DigestAlgorithm.SHA1: DigestAlgorithm.fromString(param.getParamValue(), DigestAlgorithm.SHA1);

        param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_SMIME_DIGEST_ALGORITHM);
        this.m_digestAlgorithm = (param == null) ? DigestAlgorithm.SHA256WITHRSA : DigestAlgorithm.fromString(param.getParamValue(), DigestAlgorithm.SHA256WITHRSA);

        if (!isAllowedDigestAlgorithm(m_digestAlgorithm.getOID()))
            throw new IllegalArgumentException("The digest algorithm " + m_digestAlgorithm.getAlgName() + " is not allowed");

        param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_DIGESTS);
        this.enforceStrongDigests = OptionsParameter.getParamValueAsBoolean(param, true);

        param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_ENCRYPTION);
        this.enforceStrongEncryption = OptionsParameter.getParamValueAsBoolean(param, true);

        this.m_logDigest = OptionsParameter.getParamValueAsBoolean(param, false);
    }

    /**
     * Constructs a Cryptographer with an EncryptionAlgorithm and DigestAlgorithm.
     * @param encryptionAlgorithm The encryption algorithm used to encrypt the message.
     * @param digestAlgorithm The digest algorithm used to generate the message digest stored in the message signature.
     */
    public SMIMECryptographerImpl(EncryptionAlgorithm encryptionAlgorithm, DigestAlgorithm digestAlgorithm)
    {
        this.m_encryptionAlgorithm = encryptionAlgorithm;
        this.m_digestAlgorithm = digestAlgorithm;

        OptionsParameter param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_DIGESTS);
        this.enforceStrongDigests = OptionsParameter.getParamValueAsBoolean(param, true);

        if (!isAllowedDigestAlgorithm(m_digestAlgorithm.getOID()))
            throw new IllegalArgumentException("The digest algorith " + m_digestAlgorithm.getAlgName() + " is not allowed");

        param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_ENCRYPTION);
        this.enforceStrongEncryption = OptionsParameter.getParamValueAsBoolean(param, true);

        this.m_logDigest = OptionsParameter.getParamValueAsBoolean(param, false);

        param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_KEY_ENCRYPTION_ALGORITHM);
        this.m_keyEncryptionAlgorithm = (param == null) ? EncryptionAlgorithm.RSA_OAEP : EncryptionAlgorithm.fromString(param.getParamValue(), EncryptionAlgorithm.RSA_OAEP);

        param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_KEY_ENCRYPTION_DIGEST_ALGORITHM);
        this.m_keyEncryptionDigestAlgorithm = (param == null) ? DigestAlgorithm.SHA256 : DigestAlgorithm.fromString(param.getParamValue(), DigestAlgorithm.SHA256);

    }

    public SMIMECryptographerImpl(EncryptionAlgorithm encryptionAlgorithm, DigestAlgorithm digestAlgorithm, EncryptionAlgorithm keyEncryptionAlgorithm)
    {
        this.m_encryptionAlgorithm = encryptionAlgorithm;
        this.m_digestAlgorithm = digestAlgorithm;

        OptionsParameter param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_DIGESTS);
        this.enforceStrongDigests = OptionsParameter.getParamValueAsBoolean(param, true);

        if (!isAllowedDigestAlgorithm(m_digestAlgorithm.getOID()))
            throw new IllegalArgumentException("The digest algorith " + m_digestAlgorithm.getAlgName() + " is not allowed");

        param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_ENCRYPTION);
        this.enforceStrongEncryption = OptionsParameter.getParamValueAsBoolean(param, true);

        this.m_logDigest = OptionsParameter.getParamValueAsBoolean(param, false);

        this.m_keyEncryptionAlgorithm = keyEncryptionAlgorithm;

        param = OptionsManager.getInstance().getParameter(OptionsParameter.CRYPTOGRAHPER_KEY_ENCRYPTION_DIGEST_ALGORITHM);
        this.m_keyEncryptionDigestAlgorithm = (param == null) ? DigestAlgorithm.SHA256 : DigestAlgorithm.fromString(param.getParamValue(), DigestAlgorithm.SHA256);

    }
    public SMIMECryptographerImpl(EncryptionAlgorithm encryptionAlgorithm, DigestAlgorithm digestAlgorithm, EncryptionAlgorithm keyEncryptionAlgorithm, DigestAlgorithm keyEncryptionDigestAlgorithm)
    {
        this.m_encryptionAlgorithm = encryptionAlgorithm;
        this.m_digestAlgorithm = digestAlgorithm;

        OptionsParameter param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_DIGESTS);
        this.enforceStrongDigests = OptionsParameter.getParamValueAsBoolean(param, true);

        if (!isAllowedDigestAlgorithm(m_digestAlgorithm.getOID()))
            throw new IllegalArgumentException("The digest algorith " + m_digestAlgorithm.getAlgName() + " is not allowed");

        param = OptionsManager.getInstance().getParameter(OptionsParameter.ENFORCE_STRONG_ENCRYPTION);
        this.enforceStrongEncryption = OptionsParameter.getParamValueAsBoolean(param, true);

        this.m_logDigest = OptionsParameter.getParamValueAsBoolean(param, false);

        this.m_keyEncryptionAlgorithm = keyEncryptionAlgorithm;

        this.m_keyEncryptionDigestAlgorithm = keyEncryptionDigestAlgorithm;

    }
    /**
     * Gets the EncryptionAlgorithm.
     * @return The EncryptionAlgorithm used to encrypt messages.
     */
    public EncryptionAlgorithm getEncryptionAlgorithm()
    {
        return this.m_encryptionAlgorithm;
    }

    /**
     * Gets the KeyEncryptionAlgorithm.
     * @return The KeyEncryptionAlgorithm used to encrypt message key.
     */
    public EncryptionAlgorithm getKeyEncryptionAlgorithm()
    {
        return this.m_keyEncryptionAlgorithm;
    }

    /**
     * Gets the KeyEncryptionDigestAlgorithm.
     * @return The KeyEncryptionDigestAlgorithm used to encrypt message key.
     */
    public DigestAlgorithm getKeyEncryptionDigestAlgorithm()
    {
        return this.m_keyEncryptionDigestAlgorithm;
    }

    /**
     * Sets the EncryptionAlgorithm
     * @param value The EncryptionAlgorithm used to encrypt messages.
     */
    public void setEncryptionAlgorithm(EncryptionAlgorithm value)
    {
        this.m_encryptionAlgorithm = value;
    }

    /**
     * Sets the KeyEncryptionAlgorithm
     * @param value The KeyEncryptionAlgorithm used to encrypt message key.
     */
    public void setKeyEncryptionAlgorithm(EncryptionAlgorithm value)
    {
        this.m_keyEncryptionAlgorithm = value;
    }

    /**
     * Sets the KeyEncryptionDigestAlgorithm
     * @param value The KeyEncryptionAlgorithm used to encrypt message key.
     */
    public void setKeyEncryptionDigestAlgorithm(DigestAlgorithm value)
    {
        this.m_keyEncryptionDigestAlgorithm = value;
    }

    /**
     * Gets the DigestAlgorithm.
     * @return The DigestAlgorithm used generate the message digest stored in the message signature.
     */
    public DigestAlgorithm getDigestAlgorithm()
    {
        return this.m_digestAlgorithm;
    }

    /**
     * Sets the DigestAlgorithm.
     * @param value The DigestAlgorithm used generate the message digest stored in the message signature.
     */
    public void setDigestAlgorithm(DigestAlgorithm value)
    {
        if (!isAllowedDigestAlgorithm(value.getOID()))
            throw new IllegalArgumentException("The digest algorithm " + m_digestAlgorithm.getAlgName() + " is not allowed");

        this.m_digestAlgorithm = value;
    }

    /**
     * Indicates if message digests will be logged when verifying messages.
     * @return True if the digests will be logged.  False otherwise.
     */
    public boolean isLogDigests()
    {
        return this.m_logDigest;
    }

    /**
     * Sets the option to enforce strong message digests.
     * @param value True if strong message digests are enforced.  False otherwise.
     */
    public void setStrongDigestEnforced(Boolean value)
    {
        this.enforceStrongDigests = value;
    }

    /**
     * Indicate if strong message digests are enforced
     * @return True if strong message digests are enforced.  False otherwise.
     */
    public boolean isStrongDigestEnforced()
    {
        return this.enforceStrongDigests;
    }

    /**
     * Sets if message digests will be looged.
     * @param m_logDigest True if the digests will be logged.  False otherwise.
     */
    public void setLogDigests(boolean m_logDigest)
    {
        this.m_logDigest = m_logDigest;
    }

    /**
     * Sets the option to enforce strong message encryption
     * @param value True if strong encryption is enforced.  False otherwise.
     */
    public void setStrongEncryptionEnforced(Boolean value)
    {
        this.enforceStrongEncryption = value;
    }

    /**
     * Indicate if strong message encryption is enforced
     * @return True if strong encryption is enforced.  False otherwise.
     */
    public boolean isStrongEncryptionEnforced()
    {
        return this.enforceStrongEncryption;
    }

    /**
     * Indicates if the the Epilogue part of a multipart entity should be used to generate the message signature.
     * @return True if the the Epilogue part of a multipart entity should be used to generate the message signature.  False otherwise.
     */
    public boolean isIncludeMultipartEpilogueInSignature()
    {
        return this.m_includeEpilogue;
    }

    /**
     * Sets if the the Epilogue part of a multipart entity should be used to generate the message signature.
     * @param value True if the the Epilogue part of a multipart entity should be used to generate the message signature.  False otherwise.
     */
    public void setIncludeMultipartEpilogueInSignature(boolean value)
    {
        this.m_includeEpilogue = value;
    }

    /*
     * Encryption
     */

    /**
     *
     * Encrypts a mulit part MIME entity using the provided certificate.
     * @param entity The entity that will be encrypted.
     * @param encryptingCertificate The public certificates that will be used to encrypt the message.
     * @return A MimeEntity containing the encrypted part.
     */
    public MimeEntity encrypt(MimeMultipart entity, X509Certificate encryptingCertificate)
    {
        Collection<X509Certificate> certs = new ArrayList<X509Certificate>();
        certs.add(encryptingCertificate);

        return this.encrypt(entity, certs);
    }

    /**
     * Encrypts a mulit part MIME entity using the provided certificates.
     * @param entity The entity that will be encrypted.
     * @param encryptingCertificates The public certificates that will be used to encrypt the message.
     * @return A MimeEntity containing the encrypted part.
     */
    public MimeEntity encrypt(MimeMultipart mmEntity, Collection<X509Certificate> encryptingCertificates)
    {
        MimeEntity entToEncrypt = null;

        ByteArrayOutputStream oStream = new ByteArrayOutputStream();
        try
        {
            mmEntity.writeTo(oStream);
            oStream.flush();
            InternetHeaders headers = new InternetHeaders();
            headers.addHeader(MimeStandard.ContentTypeHeader, mmEntity.getContentType());


            entToEncrypt = new MimeEntity(headers, oStream.toByteArray());
            IOUtils.closeQuietly(oStream);
        }
        catch (Exception e)
        {
            throw new MimeException(MimeError.InvalidMimeEntity, e);
        }

        return this.encrypt(entToEncrypt, encryptingCertificates);
    }

    /**
     * Encrypts an entity using the provided certificate.
     * @param entity The entity that will be encrypted.
     * @param encryptingCertificate The public certificates that will be used to encrypt the message.
     * @return A MimeEntity containing the encrypted part.
     */
    public MimeEntity encrypt(MimeEntity entity, X509Certificate encryptingCertificate)
    {
        Collection<X509Certificate> certs = new ArrayList<X509Certificate>();
        certs.add(encryptingCertificate);

        return this.encrypt(entity, certs);
    }

    /**
     * Encrypts an entity using the provided certificates.
     * @param entity The entity that will be encrypted.
     * @param encryptingCertificate The public certificates that will be used to encrypt the message.
     * @return A MimeEntity containing the encrypted part.
     */
    public MimeEntity encrypt(MimeEntity entity,  Collection<X509Certificate> encryptingCertificates)
    {
        if (entity == null)
        {
            throw new IllegalArgumentException();
        }

        MimeBodyPart partToEncrypt = entity;
        MimeBodyPart encryptedPart =  this.encrypt(partToEncrypt, encryptingCertificates);
        MimeEntity encryptedEntity = null;

        try
        {
            byte[] encBytes = EntitySerializer.Default.serializeToBytes(encryptedPart);
            ByteArrayInputStream inStream = new ByteArrayInputStream(EntitySerializer.Default.serializeToBytes(encryptedPart));
            encryptedEntity = new MimeEntity(inStream);

            if (log.isDebugEnabled())
            {
                writePostEncypt(encBytes);
            }

            encryptedEntity.setHeader(MimeStandard.ContentTypeHeader, SMIMEStandard.EncryptedContentTypeHeaderValue);

        }
        catch (Exception e)
        {
            throw new MimeException(MimeError.Unexpected, e);
        }

        return encryptedEntity;
    }

    private MimeBodyPart encrypt(MimeBodyPart bodyPart, Collection<X509Certificate> encryptingCertificates)
    {
        return this.createEncryptedEnvelope(bodyPart, encryptingCertificates);
    }

    private MimeBodyPart createEncryptedEnvelope(MimeBodyPart bodyPart, Collection<X509Certificate> encryptingCertificates)
    {
        if (bodyPart == null || encryptingCertificates == null || encryptingCertificates.size() == 0)
        {
            throw new IllegalArgumentException();
        }

        if (log.isDebugEnabled())
        {
            writePreEncypt(EntitySerializer.Default.serializeToBytes(bodyPart));
        }

        final SMIMEEnvelopedGenerator gen = new SMIMEEnvelopedGenerator();

        if (!this.isAllowedKeyEncryptionAlgorithm(m_keyEncryptionAlgorithm.getOID()))
            throw new NHINDException(MimeError.DisallowedEncryptionAlgorithm, "The key encryption algorithm " + m_keyEncryptionAlgorithm.algName + "("+ m_keyEncryptionAlgorithm.getOID()
                    + ") is not allowed");
        /* m_keyEncryptionDigestAlgorithm could be null if using RSA_PKCS1_V15 */
        if (m_keyEncryptionDigestAlgorithm != null && !this.isAllowedKeyEncryptionDigestAlgorithm(m_keyEncryptionDigestAlgorithm.getOID()))
            throw new NHINDException(MimeError.DisallowedEncryptionAlgorithm, "The key encryption algorithm " + m_keyEncryptionDigestAlgorithm.algName + "("+ m_keyEncryptionDigestAlgorithm.getOID()
                    + ") is not allowed");

        MimeBodyPart retVal = null;

        try
        {
            int recipientCount = 0;
            for(X509Certificate cert : encryptingCertificates)
            {
                // ensure the certificates key is allowed
                if (!isAllowedCertKey(cert))
                {
                    log.warn("Skipping recipient certificate {}: its key size/strength is not allowed", cert.getSubjectX500Principal());
                    continue;
                }

                // choose the recipient type from the algorithm OID in the certificate's SubjectPublicKeyInfo
                final ASN1ObjectIdentifier keyAlgOid = getPublicKeyAlgorithmOid(cert);
                if (isRsaKey(keyAlgOid)) {
                    if (!addRsaRecipient(gen, cert))
                    {
                        log.warn("Skipping recipient certificate {}: the key encryption algorithm {} cannot be used with an RSA key",
                                cert.getSubjectX500Principal(), m_keyEncryptionAlgorithm.algName);
                        continue;
                    }
                }
                else if (isMlKemKey(keyAlgOid)) {
                    addMlKemRecipient(gen, cert);
                }
                else if (isHybridKemKey(keyAlgOid)) {
                    addHybridRecipient(gen, cert);
                }
                else {
                    // one certificate we can't use must not prevent encrypting to the others
                    log.warn("Skipping recipient certificate {}: unsupported public key algorithm for encryption: {} ({})",
                            cert.getSubjectX500Principal(), keyAlgOid.getId(), cert.getPublicKey().getAlgorithm());
                    continue;
                }

                ++recipientCount;
            }

            // the generator does not object to having no recipients; it would produce a message that nobody can decrypt
            if (recipientCount == 0)
                throw new NHINDException(MimeError.DisallowedEncryptionAlgorithm,
                        "None of the recipient certificates can be used for encryption.");

            final ASN1ObjectIdentifier encryAlgOID = new ASN1ObjectIdentifier(this.m_encryptionAlgorithm.getOID());
            final OutputEncryptor encryptor = new JceCMSContentEncryptorBuilder(encryAlgOID).
                    setProvider(CryptoExtensions.getJCEProviderNameForTypeAndAlgorithm("Cipher", this.m_encryptionAlgorithm.getOID())).build();


            retVal =  gen.generate(bodyPart, encryptor);


            //encryAlgOID,
            //CryptoExtensions.getJCEProviderNameForTypeAndAlgorithm("Cipher", encryAlgOID));
        }
        catch (NHINDException e)
        {
            // keep the specific error, such as an unsupported recipient key algorithm, instead of wrapping it as Unexpected
            throw e;
        }
        catch (Exception e)
        {
            throw new MimeException(MimeError.Unexpected, e);
        }

        return retVal;
    }

    /**
     * Gets the public key algorithm OID from the certificate's SubjectPublicKeyInfo.  This is independent of the name
     * the JCA provider that parsed the certificate chooses to report from PublicKey.getAlgorithm().
     */
    private static ASN1ObjectIdentifier getPublicKeyAlgorithmOid(X509Certificate cert)
    {
        return SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded()).getAlgorithm().getAlgorithm();
    }

    // RSA keys usable for key transport.  RSASSA-PSS (1.2.840.113549.1.1.10) keys are signature-only and intentionally excluded.
    private static boolean isRsaKey(ASN1ObjectIdentifier oid)
    {
        return PKCSObjectIdentifiers.rsaEncryption.equals(oid) || PKCSObjectIdentifiers.id_RSAES_OAEP.equals(oid);
    }

    private static boolean isMlKemKey(ASN1ObjectIdentifier oid)
    {
        return NISTObjectIdentifiers.id_alg_ml_kem_512.equals(oid) ||
               NISTObjectIdentifiers.id_alg_ml_kem_768.equals(oid) ||
               NISTObjectIdentifiers.id_alg_ml_kem_1024.equals(oid);
    }

    // Supported hybrid (composite ML-KEM + classical) public key algorithms from the IETF LAMPS composite ML-KEM draft.
    // Revisit these OIDs when the draft is finalized.  Requires BouncyCastle 1.87 or later at runtime.
    private static final Set<ASN1ObjectIdentifier> HYBRID_KEM_OIDS = new HashSet<>(Arrays.asList(
            new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.58"),   // MLKEM768-X25519-SHA3-256
            new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.59"),   // MLKEM768-ECDH-P256-SHA3-256
            new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.60")));  // MLKEM768-ECDH-P384-SHA3-256

    private static boolean isHybridKemKey(ASN1ObjectIdentifier oid)
    {
        return oid != null && HYBRID_KEM_OIDS.contains(oid);
    }

    /**
     * Adds an RSA key transport recipient (RSA-OAEP or RSA PKCS#1 v1.5 depending on the configured key encryption algorithm).
     */
    private boolean addRsaRecipient(SMIMEEnvelopedGenerator gen, X509Certificate cert) throws Exception
    {
        if (log.isDebugEnabled()) {
            log.debug("Encrypting: Encryption algorithm is " + this.m_encryptionAlgorithm.algName + "(" + m_encryptionAlgorithm.getOID().toString() + ")");
            log.debug("Encrypting: Key encryption algorithm is " + this.m_keyEncryptionAlgorithm.algName + "(" + this.m_keyEncryptionAlgorithm.getOID().toString() + ")");
        }
        JcaAlgorithmParametersConverter paramsConverter = new JcaAlgorithmParametersConverter();
        if( m_keyEncryptionAlgorithm == EncryptionAlgorithm.RSA_OAEP) {
            OAEPParameterSpec oaepSpec = null;
            if( m_keyEncryptionDigestAlgorithm == DigestAlgorithm.SHA256){
                oaepSpec = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            }
            if( m_keyEncryptionDigestAlgorithm == DigestAlgorithm.SHA384){
                oaepSpec = new OAEPParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, PSource.PSpecified.DEFAULT);
            }
            if( m_keyEncryptionDigestAlgorithm == DigestAlgorithm.SHA512){
                oaepSpec = new OAEPParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, PSource.PSpecified.DEFAULT);
            }
            if( m_keyEncryptionDigestAlgorithm == DigestAlgorithm.SHA1){
                oaepSpec = new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
            }

            AlgorithmIdentifier algorithmIdentifier = paramsConverter.getAlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP, oaepSpec);
            if (log.isDebugEnabled()) {
                ASN1Encodable asn1Encodable = algorithmIdentifier.getParameters();
                RSAESOAEPparams rsaesoaePparams = (RSAESOAEPparams)asn1Encodable;
                log.debug("Encrypting: Key encryption algorithm parameters: Hash Algorithm: " + rsaesoaePparams.getHashAlgorithm().getAlgorithm().getId() +  " Mask Gen Algorithm: " + rsaesoaePparams.getMaskGenAlgorithm().getAlgorithm().getId() + " P Source Algorithm: " + rsaesoaePparams.getPSourceAlgorithm().getAlgorithm().getId());
            }
            // JceKeyTransRecipientInfoGenerator has at least 2 constructors
            // with just a cert as the arg, the algorithm defaults to new JceAsymmetricKeyWrapper(recipientCert) for the AsymmetricKeyWrapper, which is RSA PKCS15
            // you can also pass in the wrapper, RSA OAEP for example
            JceKeyTransRecipientInfoGenerator jceKey = new JceKeyTransRecipientInfoGenerator(cert, algorithmIdentifier).setProvider(CryptoExtensions.getJCEProviderName());

            // KeyEncryption set to RSA OAEP
            gen.addRecipientInfoGenerator(jceKey);
            return true;
        }
        if( m_keyEncryptionAlgorithm == EncryptionAlgorithm.RSA_PKCS1_V15) {
            // Original version - KeyEncryption defaults to PKCS#1 v1.5 padding
            gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(cert).setProvider(CryptoExtensions.getJCEProviderName()));
            return true;
        }

        return false;
    }

    /**
     * Adds an ML-KEM (RFC 9629 KEMRecipientInfo) recipient following the RFC 9936 conventions: HKDF with SHA-256 as the KDF,
     * AES-128 key wrap for ML-KEM-512, and AES-256 key wrap for ML-KEM-768 and ML-KEM-1024.
     * The ML-KEM parameter set is determined by the certificate's public key.  The m_keyEncryptionAlgorithm settings are RSA specific and are not used here.
     */
    private void addMlKemRecipient(SMIMEEnvelopedGenerator gen, X509Certificate cert) throws Exception
    {
        final ASN1ObjectIdentifier wrapOid = NISTObjectIdentifiers.id_alg_ml_kem_512.equals(getPublicKeyAlgorithmOid(cert)) ?
                NISTObjectIdentifiers.id_aes128_wrap : NISTObjectIdentifiers.id_aes256_wrap;

        addKemRecipient(gen, cert, wrapOid, new AlgorithmIdentifier(PKCSObjectIdentifiers.id_alg_hkdf_with_sha256));
    }

    /**
     * Adds a hybrid (composite ML-KEM + X25519/ECDH) recipient.  Uses the same RFC 9629 KEMRecipientInfo structure as ML-KEM; the
     * composite KEM combines both shared secrets.  Requires a JCE provider with composite KEM support (BouncyCastle 1.87+).
     * All supported hybrids are ML-KEM-768 based, so AES-256 key wrap is used.  The KDF is left at the provider default
     * until the composite ML-KEM CMS conventions are final.
     * <p>
     * PLACEHOLDER: this currently just delegates to addKemRecipient, the same as plain ML-KEM.  It is intentionally kept as a
     * separate method from addMlKemRecipient so hybrid-specific logic has a home.  Likely future work here:
     * <ul>
     * <li>apply the KDF, key wrap, and KEK length required by the composite ML-KEM CMS conventions once the IETF LAMPS draft is final
     *     (RFC 9936 only covers plain ML-KEM; these have not been reviewed for the composite algorithms)</li>
     * <li>per-algorithm policy for the supported hybrids (see HYBRID_KEM_OIDS), e.g. different wrap or KDF for X25519 vs. ECDH P-256/P-384</li>
     * <li>fail with a clear error (or fall back) when the JCE provider lacks composite KEM support (requires BouncyCastle 1.87+)</li>
     * <li>revisit the OID list in HYBRID_KEM_OIDS when the draft OIDs are finalized</li>
     * </ul>
     */
    private void addHybridRecipient(SMIMEEnvelopedGenerator gen, X509Certificate cert) throws Exception
    {
        addKemRecipient(gen, cert, NISTObjectIdentifiers.id_aes256_wrap, null);
    }

    private void addKemRecipient(SMIMEEnvelopedGenerator gen, X509Certificate cert, ASN1ObjectIdentifier wrapOid, AlgorithmIdentifier kdf) throws Exception
    {
        if (log.isDebugEnabled())
        {
            log.debug("Encrypting: Encryption algorithm is " + this.m_encryptionAlgorithm.algName + "(" + m_encryptionAlgorithm.getOID().toString() + ")");
            log.debug("Encrypting: Key encapsulation algorithm is " + cert.getPublicKey().getAlgorithm() + "(" + getPublicKeyAlgorithmOid(cert).getId() + "), key wrap " + wrapOid.getId());
        }

        final JceKEMRecipientInfoGenerator kemGen = new JceKEMRecipientInfoGenerator(cert, wrapOid)
                .setProvider(CryptoExtensions.getJCEProviderName());
        if (kdf != null)
            kemGen.setKDF(kdf);

        gen.addRecipientInfoGenerator(kemGen);
    }

    //-----------------------------------------------------
    //
    // Decryption
    //
    //-----------------------------------------------------

    /**
     * Decrypts a message with the provided certificates private key.
     * @param message The message that will be decrypted.
     * @param decryptingCertificate The certificate whose private key will be used to decrypt the message.
     * @return A MimeEntity containing the decrypted part.
     */
    public MimeEntity decrypt(Message message, X509CertificateEx decryptingCertificate)
    {
        return this.decrypt(message.extractMimeEntity(), decryptingCertificate);
    }

    /**
     * Decrypts an entity with the provided certificate's private key.
     * @param encryptedEntity The entity that will be decrypted.
     * @param decryptingCertificate The certificate whose private key will be used to decrypt the message.
     * @return A MimeEntity containing the decrypted part.
     */
    public MimeEntity decrypt(MimeEntity encryptedEntity, X509CertificateEx decryptingCertificate)
    {
        if (encryptedEntity == null || decryptingCertificate == null)
        {
            throw new IllegalArgumentException();
        }

        if (!decryptingCertificate.hasPrivateKey())
        {
            throw new IllegalArgumentException("Certificate has no private key");
        }

        encryptedEntity.verifyContentType(SMIMEStandard.EncryptedContentTypeHeaderValue);
        encryptedEntity.verifyTransferEncoding(MimeStandard.TransferEncodingBase64);

        Collection<X509CertificateEx> certs = new ArrayList<X509CertificateEx>();
        certs.add(decryptingCertificate);

        MimeEntity retVal = this.decrypt(encryptedEntity, certs);

        //
        // And turn the decrypted bytes back into an entity
        //
        return retVal;
    }

    /**
     * Decrypts an entity with the provided certificates' private key.
     * @param encryptedEntity The entity that will be decrypted.
     * @param decryptingCertificate The certificates whose private keys will be used to decrypt the message.
     * @return A MimeEntity containing the decrypted part.
     */
    public MimeEntity decrypt(MimeEntity encryptedEntity, Collection<X509CertificateEx> decryptingCertificates)
    {
        if (decryptingCertificates == null || decryptingCertificates.size() == 0)
        {
            throw new IllegalArgumentException();
        }

        MimeEntity retEntity = null;
        try
        {
            if (log.isDebugEnabled())
            {
                final byte[] encryptedContent = encryptedEntity.getContentAsBytes();
                writePreDecrypt(encryptedContent);
            }

            final SMIMEEnveloped m = new SMIMEEnveloped(encryptedEntity);

            if (!this.isAllowedEncryptionAlgorithm(m.getEncryptionAlgOID()))
                throw new NHINDException(MimeError.DisallowedEncryptionAlgorithm, "The encryption algorithm " + m.getEncryptionAlgOID()
                        + " is not allowed");


            for (X509CertificateEx decryptCert : decryptingCertificates)
            {
                // ensure they key strength/size is allowed
                if (!this.isAllowedCertKey(decryptCert))
                    continue;

                // The recipient's certificates include the ones used for signing, whose keys cannot decrypt.  This check is
                // defensive and intentionally kept: a sender should never be able to encrypt to such a key, so the message
                // should never name one as a recipient.  If one does anyway, skip it here rather than let it fall through to
                // the decryptor selection below and abort the attempt before the remaining certificates are tried.
                final ASN1ObjectIdentifier keyAlgOid = getPublicKeyAlgorithmOid(decryptCert);
                if (!isDecryptionCapableKey(keyAlgOid))
                {
                    log.warn("Skipping decryption certificate {}: its public key algorithm cannot be used for decryption: {} ({})",
                            decryptCert.getSubjectX500Principal(), keyAlgOid.getId(), decryptCert.getPublicKey().getAlgorithm());
                    continue;
                }

                final RecipientId recId = generateRecipientSelector(decryptCert);
                if (recId == null)
                    continue;

                final RecipientInformationStore recipients = m.getRecipientInfos();
                final RecipientInformation recipient = recipients.get(recId);
                if (recipient == null)
                    continue;
                DefaultAlgorithmNameFinder defaultAlgorithmNameFinder = new DefaultAlgorithmNameFinder();
                log.debug("Decrypting: Encryption algorithm is " + defaultAlgorithmNameFinder.getAlgorithmName(m.getContentEncryptionAlgorithm()) + "(" + m.getEncryptionAlgOID() + ")");
                log.debug("Decrypting: Key encryption algorithm is " + defaultAlgorithmNameFinder.getAlgorithmName(recipient.getKeyEncryptionAlgorithm()) + "(" + recipient.getKeyEncryptionAlgorithm().getAlgorithm().getId() + ")");
                // create the recipient (decryptor) that matches the type of RecipientInfo for this certificate's key
                final Recipient recip;
                if (isRsaKey(keyAlgOid))
                    recip = createRsaDecryptRecipient(recipient, decryptCert, defaultAlgorithmNameFinder);
                else if (isMlKemKey(keyAlgOid))
                    recip = createMlKemDecryptRecipient(decryptCert);
                else
                    recip = createHybridDecryptRecipient(decryptCert);


                final byte[] decryptedPayload = recipient.getContent(recip);
                if (log.isDebugEnabled())
                {
                    writePostDecrypt(decryptedPayload);
                }

                final ByteArrayInputStream inStream = new ByteArrayInputStream(decryptedPayload);

                retEntity = new MimeEntity(inStream);
                break;
            }
        }
        catch (MessagingException e)
        {
            throw new MimeException(MimeError.InvalidMimeEntity, e);
        }
        catch (Exception e)
        {
            throw new MimeException(MimeError.Unexpected, e);
        }

        if (retEntity == null)
        {
            throw new NHINDException(MimeError.Unexpected, "None of the the provided decryption certs were found in message's RecipientsInfo set.");
        }

        return retEntity;
    }

    /**
     * Creates the RSA key transport recipient used to decrypt a message.  Also logs the RSA-OAEP parameters when present.
     */
    private Recipient createRsaDecryptRecipient(RecipientInformation recipient, X509CertificateEx decryptCert, DefaultAlgorithmNameFinder defaultAlgorithmNameFinder)
    {
    if (recipient.getKeyEncryptionAlgorithm().getParameters() != null) {

        ASN1Encodable asn1Encodable = recipient.getKeyEncryptionAlgorithm().getParameters();
        RSAESOAEPparams rsaesoaePparams = null;
        /*
                RSAES-OAEP-params ::= SEQUENCE {
                    hashAlgorithm [0] HashAlgorithm DEFAULT sha1,
                    maskGenAlgorithm [1] MaskGenAlgorithm DEFAULT mgf1SHA1,
                    pSourceAlgorithm [2] PSourceAlgorithm DEFAULT pSpecifiedEmpty
                }
        */
        if( asn1Encodable instanceof DERSequence) {
            DERSequence derSequence = (DERSequence) asn1Encodable;
            rsaesoaePparams = RSAESOAEPparams.getInstance(derSequence);
        }
        if( asn1Encodable instanceof DLSequence) {
            DLSequence dlSequence = (DLSequence) asn1Encodable;
            rsaesoaePparams = RSAESOAEPparams.getInstance(dlSequence);
        }
        if( rsaesoaePparams != null) {
            log.info("Decrypting: Key encryption algorithm parameters: Hash Algorithm: " + rsaesoaePparams.getHashAlgorithm().getAlgorithm().getId() + "(" + defaultAlgorithmNameFinder.getAlgorithmName(new ASN1ObjectIdentifier(rsaesoaePparams.getHashAlgorithm().getAlgorithm().getId())) + ") Mask Gen Algorithm: " + rsaesoaePparams.getMaskGenAlgorithm().getAlgorithm().getId() + "(" + getMaskFunctionGeneratorFromOID(rsaesoaePparams.getMaskGenAlgorithm().getAlgorithm().getId()) + ") P Source Algorithm: " + rsaesoaePparams.getPSourceAlgorithm().getAlgorithm().getId());
        }
    }
        final JceKeyTransEnvelopedRecipient recip = new DirectJceKeyTransEnvelopedRecipient(decryptCert.getPrivateKey());
        recip.setProvider(CryptoExtensions.getJCESensitiveProviderName());
        recip.setContentProvider(CryptoExtensions.getJCEProviderName());

        return recip;
    }

    /**
     * Creates the ML-KEM (KEMRecipientInfo) recipient used to decrypt a message.  The KEM parameter set, KDF, and key wrap
     * algorithm are all read from the message's recipient info, so nothing needs to be configured here.
     */
    private Recipient createMlKemDecryptRecipient(X509CertificateEx decryptCert)
    {
        return createKemDecryptRecipient(decryptCert);
    }

    /**
     * Creates the hybrid (composite ML-KEM) recipient used to decrypt a message.
     * PLACEHOLDER: currently identical to ML-KEM; kept separate for hybrid-specific logic (see addHybridRecipient).
     * Requires a JCE provider with composite KEM support (BouncyCastle 1.87+).
     */
    private Recipient createHybridDecryptRecipient(X509CertificateEx decryptCert)
    {
        return createKemDecryptRecipient(decryptCert);
    }

    /**
     * Creates the KEM recipient used to decrypt a message.  The sensitive provider is used for the private key (asymmetric) operation
     * and the content provider for the symmetric content decryption, the same split used for RSA.
     * <p>
     * HSM ASSUMPTION (UNVERIFIED): this assumes an HSM JCE provider named as the sensitive provider (for example Luna) will perform the KEM
     * operation.  That has not been tested; no HSM with PQC support has been available.  Unlike RSA, this may not hold:
     * <ul>
     * <li>BouncyCastle's KEM unwrapper asks the sensitive provider for a Cipher named after the KEM (such as ML-KEM-768) and initializes
     * it in UNWRAP_MODE with BouncyCastle's own KTSParameterSpec (KDF, wrap algorithm and other info).  An HSM provider is unlikely
     * to accept that Cipher/spec combination, so it can fail with NoSuchAlgorithmException or InvalidAlgorithmParameterException.</li>
     * <li>The DECRYPT_MODE fallback that DirectJceAsymmetricKeyUnwrapper provides for RSA does not apply to a KEM.  And the
     * setMustProduceEncodableUnwrappedKey flag is not honored in BouncyCastle's KEM recipient path (see the TODO in JceKEMRecipient).</li>
     * <li>If this fails with an HSM, the likely fix is a Direct style KEM recipient that decapsulates through the HSM provider
     * (for example the javax.crypto.KEM API, if the provider supports it), derives the key encryption key and unwraps the content key itself.</li>
     * </ul>
     * HSM support for hybrid (composite) keys is UNKNOWN.  Thales documents plain ML-KEM/ML-DSA mechanisms for Luna 7 (firmware 7.9+), and hybrid
     * only for the HSM's own cloning/backup and NTLS/SSH traffic.  No composite key mechanism was found, but that is not proof it is absent.
     * Either way, the hybrid OIDs and KDF/wrap rules used here are BouncyCastle's, so an HSM-held hybrid key would need its own handling.
     */
    private Recipient createKemDecryptRecipient(X509CertificateEx decryptCert)
    {
        final JceKEMEnvelopedRecipient recip = new JceKEMEnvelopedRecipient(decryptCert.getPrivateKey());
        recip.setProvider(CryptoExtensions.getJCESensitiveProviderName());
        recip.setContentProvider(CryptoExtensions.getJCEProviderName());

        return recip;
    }

    /*
     * Construct a RecipientId for the decrypting certificate.  The type of RecipientId must match the type of RecipientInfo
     * that was created for the certificate when the message was encrypted, so it is chosen from the public key algorithm OID
     * (the same dispatch used for encryption).  Returns null if the certificate's key type is not supported for decryption.
     */
    private RecipientId generateRecipientSelector(X509Certificate decryptCert)
    {
        final ASN1ObjectIdentifier keyAlgOid = getPublicKeyAlgorithmOid(decryptCert);

        if (isRsaKey(keyAlgOid))
            return generateRsaRecipientSelector(decryptCert);
        else if (isMlKemKey(keyAlgOid))
            return generateMlKemRecipientSelector(decryptCert);
        else if (isHybridKemKey(keyAlgOid))
            return generateHybridRecipientSelector(decryptCert);

        log.debug("Decrypting: Unsupported decryption certificate public key algorithm " + keyAlgOid.getId() + "; certificate will be skipped.");
        return null;
    }

    /*
     * RSA key transport RecipientId.  Added private function to support multiple versions of BC libraries.
     */
    private RecipientId generateRsaRecipientSelector(X509Certificate decryptCert)
    {
        RecipientId retVal = null;

        try
        {
            retVal = new org.bouncycastle.cms.jcajce.JceKeyTransRecipientId(decryptCert);
        }
        catch (Throwable e)
        {
            if (log.isDebugEnabled())
            {
                StringBuilder builder = new StringBuilder("bcmail-jdk15-146 org.bouncycastle.cms.jcajce.JceKeyTransRecipientId class not found.");
                builder.append("\r\n\tAttempt to fall back to bcmail-jdk15-140 org.bouncycastle.cms.RecipientId");
                log.debug(builder.toString());
            }
        }

        return retVal;
    }

    /*
     * ML-KEM RecipientId.  Matches the KEMRecipientInfo created by addMlKemRecipient.
     */
    private RecipientId generateMlKemRecipientSelector(X509Certificate decryptCert)
    {
        return new JceKEMRecipientId(decryptCert);
    }

    /*
     * Hybrid (composite ML-KEM) RecipientId.  Matches the KEMRecipientInfo created by addHybridRecipient.
     * PLACEHOLDER: currently identical to ML-KEM; kept separate for hybrid-specific logic (see addHybridRecipient).
     */
    private RecipientId generateHybridRecipientSelector(X509Certificate decryptCert)
    {
        return new JceKEMRecipientId(decryptCert);
    }

    /**
     * Signs a message with the provided certificate.
     * @param message The message that will be signed.
     * @param signingCertificate The certificate used to sign the message.
     * @return A signed entity that consists of a multipart/signed entity containing the original entity and a message signature.
     */
    public SignedEntity sign(Message message, X509Certificate signingCertificate)
    {
        return this.sign(message.extractEntityForSignature(this.m_includeEpilogue), signingCertificate);
    }


    public SignedEntity sign(Message message, Collection<X509Certificate> signingCertificates)
    {
        return this.sign(message.extractEntityForSignature(this.m_includeEpilogue), signingCertificates);
    }

    /**
     * Signs an entity with the provided certificate.
     * @param message The entity that will be signed.
     * @param signingCertificate The certificate used to sign the message.
     * @return A signed entity that consists of a multipart/signed entity containing the original entity and a message signature.
     */
    public SignedEntity sign(MimeEntity entity, X509Certificate signingCertificate)
    {
        Collection<X509Certificate> certs = new ArrayList<X509Certificate>();
        certs.add(signingCertificate);

        return this.sign(entity, certs);
    }

    /**
     * Signs an entity with the provided certificates.
     * @param message The entity that will be signed.
     * @param signingCertificates The certificates used to sign the message.
     * @return A signed entity that consists of a multipart/signed entity containing the original entity and a message signature.
     */
    public SignedEntity sign(MimeEntity entity, Collection<X509Certificate> signingCertificates)
    {
        if (entity == null)
        {
            throw new IllegalArgumentException();
        }

        byte[] messageBytes = EntitySerializer.Default.serializeToBytes(entity);     // Serialize message out as ASCII encoded...

        MimeMultipart mm = this.createSignatureEntity(messageBytes, signingCertificates);
        SignedEntity retVal = null;

        try
        {

            retVal = new SignedEntity(new ContentType(mm.getContentType()), mm);
        }
        catch (ParseException e)
        {
            throw new MimeException(MimeError.InvalidHeader, e);
        }

        return retVal;
    }

    protected MimeMultipart createSignatureEntity(byte[] entity, Collection<X509Certificate> signingCertificates)
    {
        MimeMultipart retVal = null;
        try
        {
            final MimeBodyPart signedContent = new MimeBodyPart(new ByteArrayInputStream(entity));

            final ASN1EncodableVector signedAttrs = new ASN1EncodableVector();
            final SMIMECapabilityVector caps = new SMIMECapabilityVector();

            caps.addCapability(SMIMECapability.dES_EDE3_CBC);
            caps.addCapability(SMIMECapability.rC2_CBC, 128);
            caps.addCapability(SMIMECapability.dES_CBC);
            caps.addCapability(new ASN1ObjectIdentifier("1.2.840.113549.1.7.1"));
            caps.addCapability(x509CertificateObjectsIdent);
            signedAttrs.add(new SMIMECapabilitiesAttribute(caps));

            final List<X509Certificate>  certList = new ArrayList<X509Certificate>();
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            for (X509Certificate signer : signingCertificates)
            {
                if (signer instanceof X509CertificateEx && isAllowedCertKey(signer))
                {
                    // the sender's certificates include the ones used for encryption, whose keys may not be able to sign
                    final ASN1ObjectIdentifier keyAlgOid = getPublicKeyAlgorithmOid(signer);
                    if (!isSigningCapableKey(keyAlgOid))
                    {
                        log.warn("Skipping signing certificate {}: its public key algorithm cannot be used for signing: {} ({})",
                                signer.getSubjectX500Principal(), keyAlgOid.getId(), signer.getPublicKey().getAlgorithm());
                        continue;
                    }

                    // the signature algorithm depends on the signer's key type; m_digestAlgorithm only applies to RSA keys
                    ContentSigner digestSigner = new JcaContentSignerBuilder(getSignatureAlgorithmName(signer))
                            .setProvider(CryptoExtensions.getJCESensitiveProviderName()).build(((X509CertificateEx) signer).getPrivateKey());


                    gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                            .setProvider(CryptoExtensions.getJCEProviderName()).build())
                            .build(digestSigner, signer));

                    certList.add(signer);
                }
            }

            // the generator does not object to having no signers; it would produce a message that carries no signature
            if (certList.isEmpty())
                throw new NHINDException(MimeError.DisallowedEncryptionAlgorithm,
                        "None of the sender certificates can be used for signing.");

            final JcaCertStore  certs = new JcaCertStore(certList);
            gen.addCertificates(certs);
            final CMSProcessableByteArray content = new CMSProcessableByteArray(entity);

            final CMSSignedData signedData = gen.generate(content);

            // signers using different digests produce a comma separated list, which is only a legal parameter value when quoted
            final String micalg = CryptoAlgorithmsHelper.toDigestAlgorithmMicalg(signedData.getDigestAlgorithmIDs());
            final String  header = "signed; protocol=\"application/pkcs7-signature\"; micalg=" +
                    (micalg.contains(",") ? "\"" + micalg + "\"" : micalg);

            final String encodedSig = StringUtils.toEncodedString(Base64.encodeBase64(signedData.getEncoded(), true), StandardCharsets.UTF_8);

            retVal = new MimeMultipart(header.toString());

            final MimeBodyPart sig = new MimeBodyPart(new InternetHeaders(), encodedSig.getBytes("ASCII"));
            sig.addHeader("Content-Type", "application/pkcs7-signature; name=smime.p7s; smime-type=signed-data");
            sig.addHeader("Content-Disposition", "attachment; filename=\"smime.p7s\"");
            sig.addHeader("Content-Description", "S/MIME Cryptographic Signature");
            sig.addHeader("Content-Transfer-Encoding", "base64");

            retVal.addBodyPart(signedContent);
            retVal.addBodyPart(sig);

        }
        catch (MessagingException e)
        {
            throw new MimeException(MimeError.InvalidMimeEntity, e);
        }
        catch (IOException e)
        {
            throw new SignatureException(SignatureError.InvalidMultipartSigned, e);
        }
        catch (NHINDException e)
        {
            throw e;
        }
        catch (Exception e)
        {
            throw new NHINDException(MimeError.Unexpected, e);
        }
        return retVal;

    }

    // Plain ML-DSA signature algorithms (RFC 9882).  These do not name a hash; BouncyCastle selects the CMS digest (SHA-512).
    // Composite ML-DSA signature algorithms from the IETF LAMPS composite ML-DSA specification.  The hash is part of the algorithm.
    // Revisit the composite OIDs if the specification changes.  Composites require BouncyCastle 1.87 or later at runtime.
    // The key algorithm OID and the signature algorithm OID are the same value for all of these.
    private static final Map<ASN1ObjectIdentifier, String> PQC_SIGNATURE_ALGORITHMS = new HashMap<>();
    static
    {
        PQC_SIGNATURE_ALGORITHMS.put(NISTObjectIdentifiers.id_ml_dsa_44, "ML-DSA-44");
        PQC_SIGNATURE_ALGORITHMS.put(NISTObjectIdentifiers.id_ml_dsa_65, "ML-DSA-65");
        PQC_SIGNATURE_ALGORITHMS.put(NISTObjectIdentifiers.id_ml_dsa_87, "ML-DSA-87");
        PQC_SIGNATURE_ALGORITHMS.put(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.45"), "MLDSA65-ECDSA-P256-SHA512");
        PQC_SIGNATURE_ALGORITHMS.put(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.46"), "MLDSA65-ECDSA-P384-SHA512");
        PQC_SIGNATURE_ALGORITHMS.put(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.48"), "MLDSA65-Ed25519-SHA512");
    }

    /**
     * Gets the JCA signature algorithm name to use for a signer certificate, based on the OID of its public key.
     * RSA keys use the configured m_digestAlgorithm.  Composite signature keys carry their own digest, so they are not treated as RSA.
     */
    private String getSignatureAlgorithmName(X509Certificate signer)
    {
        final ASN1ObjectIdentifier keyAlgOid = getPublicKeyAlgorithmOid(signer);

        if (isRsaSigningKey(keyAlgOid))
            return this.m_digestAlgorithm.getAlgName();

        final String name = PQC_SIGNATURE_ALGORITHMS.get(keyAlgOid);
        if (name != null)
            return name;

        throw new NHINDException(MimeError.DisallowedEncryptionAlgorithm,
                "Unsupported signing certificate public key algorithm: " + keyAlgOid.getId() + " (" + signer.getPublicKey().getAlgorithm() + ")");
    }

    private static boolean isSigningCapableKey(ASN1ObjectIdentifier oid)
    {
        return isRsaSigningKey(oid) || PQC_SIGNATURE_ALGORITHMS.containsKey(oid);
    }

    // Keys that can receive an encrypted message, and therefore decrypt one.
    private static boolean isDecryptionCapableKey(ASN1ObjectIdentifier oid)
    {
        return isRsaKey(oid) || isMlKemKey(oid) || isHybridKemKey(oid);
    }

    // RSA keys usable for signing, including RSASSA-PSS keys.
    private static boolean isRsaSigningKey(ASN1ObjectIdentifier oid)
    {
        return isRsaKey(oid) || PKCSObjectIdentifiers.id_RSASSA_PSS.equals(oid);
    }

    /*
     * Construct an attribute table.  Added private function to support multiple versions of BC libraries.
     */
    public static AttributeTable createAttributeTable(ASN1EncodableVector signedAttrs)
    {
        // Support for BC 146.... has a different constructor signature from 140

        AttributeTable retVal = null;


        if (retVal == null)
        {
            try
            {
                /*
                 * 146 version
                 */
                Constructor<AttributeTable> constr = AttributeTable.class.getConstructor(ASN1EncodableVector.class);
                retVal = constr.newInstance(signedAttrs);
            }
            catch (Throwable t)
            {
                log.error("Attempt to use to bcmail-jdk15-146 DERObjectIdentifier(ASN1EncodableVector constructor failed.", t);
            }
        }

        return retVal;
    }

    //-----------------------------------------------------
    //
    // Signature Validation
    //
    //-----------------------------------------------------
    /**
     * Validates that a signed entity has a valid message and signature.  The signer's certificate is validated to ensure authenticity of the message.  Message
     * tampering is also checked with the message's digest and the signed digest in the message signature.
     * @param signedEntity The entity containing the original signed part and the message signature.
     * @param signerCertificate The certificate used to sign the message.
     * @param anchors A collection of certificate anchors used to determine if the certificates used in the signature can be validated as trusted certificates.
     */
    public void checkSignature(SignedEntity signedEntity, X509Certificate signerCertificate, Collection<X509Certificate> anchors) throws SignatureValidationException
    {
        if (!isAllowedCertKey(signerCertificate))
            throw new SignatureValidationException("Signing certificate key size/strength is not allowed");

        CMSSignedData signatureEnvelope = deserializeSignatureEnvelope(signedEntity);

        SignerInformation logSigInfo = null;
        try
        {
            // there may be multiple signatures in the signed part... iterate through all the signing certificates until one
            // is verified with the signerCertificate
            for (SignerInformation sigInfo : (Collection<SignerInformation>)signatureEnvelope.getSignerInfos().getSigners())
            {
                logSigInfo = sigInfo;
                // make sure the sender did not send the message with an explicitly disallowed digest algorithm
                // such as MD5

                if (!isAllowedDigestAlgorithm(sigInfo.getDigestAlgOID()))
                    throw new SignatureValidationException("Digest algorithm " + sigInfo.getDigestAlgOID() + " is not allowed.");

                if (sigInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(CryptoExtensions.getJCEProviderName()).build(signerCertificate)))
                {

                    return; // verified... return
                }

            }
            // at this point the signerCertificate cannot be verified with one of the signing certificates....
            throw new SignatureValidationException("Signature validation failure.");
        }
        catch (SignatureValidationException sve)
        {
            throw sve;
        }
        catch (Exception e)
        {
            throw new SignatureValidationException("Signature validation failure.", e);
        }
        finally
        {
            logDigests(logSigInfo);
        }
    }

    /**
     * Determines if a specific digest algorithm is allowed by policy and in conformance with the applicability statement.
     * This check can be turned off with the ENFORCE_STRONG_DIGESTS options parameter.
     * As of ANSI/DS 2019-01-100-2021 approved on May 13, 2021, certain digests are explicitly disallowed.
     * The ENFORCE_STRONG_DIGESTS options parameter is only relevant of optional or digests listed as SHOULD NOT
     * be used.  This parameter DOES NOT apply to explicitly disallowed algorithms.
     * @return
     */
    protected boolean isAllowedDigestAlgorithm(String digestOID)
    {

        /*
         * Dis-allow MD5 explicitly and SHA1
         * may include other algorithms in further implementations
         */
        return (digestOID.equalsIgnoreCase(DigestAlgorithm.MD5.getOID()) || digestOID.equalsIgnoreCase(DigestAlgorithm.SHA1.getOID()) ||
                digestOID.equalsIgnoreCase(DigestAlgorithm.SHA1WITHRSA.getOID())) ? false: true;


    }

    /**
     * Determines if a specific encryption algorithm is allowed by policy and in conformance with the applicability statement.
     * This check can be turned off with the ENFORCE_STRONG_ENCRYPTION options parameter.
     * @return
     */
    protected boolean isAllowedEncryptionAlgorithm(String encryptionOID)
    {
        if (!this.isStrongEncryptionEnforced())
            return true;

        /*
         * Dis-allow those algorithms explicitly outlined as SHOULD- if section 2.7 of RFC5751
         * may include other algorithms in further implementations
         */
        return encryptionOID.equalsIgnoreCase(EncryptionAlgorithm.DES_EDE3_CBC.getOID()) ? false : true;
    }
    /**
     * Determines if a specific key encryption algorithm is allowed by policy and in conformance with the applicability statement.
     * This check can be turned off with the ENFORCE_STRONG_ENCRYPTION options parameter.
     * @return
     */
    protected boolean isAllowedKeyEncryptionAlgorithm(String encryptionOID)
    {
        if (!this.isStrongEncryptionEnforced())
            return true;

        /*
         * Dis-allow those algorithms explicitly deprecated as of NIST 800-56B
         * may include other algorithms in further implementations
         */
        /* Allow RSA_PKCS1_V15 for now */
        //return encryptionOID.equalsIgnoreCase(EncryptionAlgorithm.RSA_PKCS1_V15.getOID()) ? false : true;
        return true;
    }

    /**
     * Determines if a specific key encryption digest algorithm is allowed by policy and in conformance with the applicability statement.
     * This check can be turned off with the ENFORCE_STRONG_ENCRYPTION options parameter.
     * @return
     */
    protected boolean isAllowedKeyEncryptionDigestAlgorithm(String digestOID)
    {
        if (!this.isStrongEncryptionEnforced())
            return true;

        /*
         * Dis-allow those algorithms explicitly deprecated as of NIST 800-56B
         * may include other algorithms in further implementations
         */
        return true;
        // allow SHA1 for now
        //return digestOID.equalsIgnoreCase(DigestAlgorithm.SHA1.getOID()) ? false : true;
    }


    /**
     * Determines if a certificate has a key of acceptable size/strength.
     * RSA keys MUST be at 2048 bits in length.
     * @param cert The certificate to validate.
     * @return True if the certificate has a valid size/strength.
     */
    protected boolean isAllowedCertKey(X509Certificate cert)
    {
        return CertKeyPolicy.isAllowedCertKey(cert);
    }

    protected void logDigests(SignerInformation sigInfo)
    {
        // it is assumed that the verify function has already been called, other wise the getContentDigest function
        // will fail
        if (this.m_logDigest && sigInfo != null)
        {
            try
            {
                //get the digests
                final Attribute digAttr = sigInfo.getSignedAttributes().get(CMSAttributes.messageDigest);
                final ASN1Encodable hashObj = digAttr.getAttrValues().getObjectAt(0);
                final byte[] signedDigest = ((ASN1OctetString)hashObj).getOctets();
                final String signedDigestHex = org.apache.commons.codec.binary.Hex.encodeHexString(signedDigest);

                log.info("Signed Message Digest: {}",  signedDigestHex);

                // should have the computed digest now
                final byte[] digest = sigInfo.getContentDigest();
                final String digestHex = org.apache.commons.codec.binary.Hex.encodeHexString(digest);
                log.info("Computed Message Digest: {}", digestHex);
            }
            catch (Throwable t)
            {  /* no-op.... logging digests is a quiet operation */}
        }
    }


    /**
     * Extracts the ASN1 encoded signature data from the signed entity.
     * @param entity The entity containing the original signed part and the message signature.
     * @return A CMSSignedData object that contains the ASN1 encoded signature data of the message.
     */
    public CMSSignedData deserializeSignatureEnvelope(SignedEntity entity)
    {


        if (entity == null)
        {
            throw new NHINDException();
        }

        CMSSignedData signed = null;

        try
        {
            //signed = new SMIMESigned(entity.getMimeMultipart());
            byte[] messageBytes = EntitySerializer.Default.serializeToBytes(entity.getContent());
            MimeBodyPart signedContent = null;

            signedContent = new MimeBodyPart(new ByteArrayInputStream(messageBytes));

            signed = new CMSSignedData(new CMSProcessableBodyPart(signedContent), entity.getMimeMultipart().getBodyPart(1).getInputStream());

        }
        catch (Exception e)
        {
            e.printStackTrace();
            throw new MimeException(MimeError.Unexpected, e);
        }

        return signed;
    }


    public CMSSignedData deserializeEnvelopedSignature(MimeEntity envelopeEntity)
    {
        if (envelopeEntity == null)
        {
            throw new SignatureException(SignatureError.NullEntity);
        }

        if (!SMIMEStandard.isSignedEnvelope(envelopeEntity))
        {
            throw new SignatureException(SignatureError.NotSignatureEnvelope);
        }

        byte[] envelopeBytes = EntitySerializer.Default.serializeToBytes(envelopeEntity);

        return this.deserializeEnvelopedSignature(envelopeBytes);
    }

    public CMSSignedData deserializeEnvelopedSignature(byte[] messageBytes)
    {
        CMSSignedData signed = null;

        try
        {
            signed = new CMSSignedData(messageBytes);
        }
        catch (Exception e)
        {
            e.printStackTrace();
            throw new MimeException(MimeError.Unexpected, e);
        }

        return signed;
    }

    private void writePreEncypt(byte message[])
    {
        String path = System.getProperty("user.dir") + "/tmp";
        File tmpDir = new File(path);

        if (!tmpDir.exists())
        {
            if (!tmpDir.mkdir())
                return;
        }

        System.currentTimeMillis();

        File outFile = new File(path + "/preEncypt_" + System.currentTimeMillis() + ".eml");


        try
        {
            if (!outFile.exists())
            {
                if (!outFile.createNewFile())
                    return;
            }
            BufferedOutputStream oStream = new BufferedOutputStream(new FileOutputStream(outFile));

            oStream.write(message, 0, message.length);
            oStream.flush();
            IOUtils.closeQuietly(oStream);
        }
        catch (Exception e)
        {
            e.printStackTrace();
        }
    }

    private void writePostEncypt(byte message[])
    {
        String path = System.getProperty("user.dir") + "/tmp";
        File tmpDir = new File(path);

        if (!tmpDir.exists())
        {
            if (!tmpDir.mkdir())
                return;
        }

        System.currentTimeMillis();

        File outFile = new File(path + "/postEncypt_" + System.currentTimeMillis() + ".eml");


        try
        {
            if (!outFile.exists())
            {
                if (!outFile.createNewFile())
                    return;
            }
            BufferedOutputStream oStream = new BufferedOutputStream(new FileOutputStream(outFile));

            oStream.write(message, 0, message.length);
            oStream.flush();
            IOUtils.closeQuietly(oStream);
        }
        catch (Exception e)
        {
            e.printStackTrace();
        }
    }

    private void writePreDecrypt(byte message[])
    {
        String path = System.getProperty("user.dir") + "/tmp";
        File tmpDir = new File(path);

        if (!tmpDir.exists())
        {
            if (!tmpDir.mkdir())
                return;
        }

        System.currentTimeMillis();

        File outFile = new File(path + "/preDecrypt_" + System.currentTimeMillis() + ".eml");


        try
        {
            if (!outFile.exists())
            {
                if (!outFile.createNewFile())
                    return;
            }
            BufferedOutputStream oStream = new BufferedOutputStream(new FileOutputStream(outFile));

            oStream.write(message, 0, message.length);
            oStream.flush();
            IOUtils.closeQuietly(oStream);
        }
        catch (Exception e)
        {
            e.printStackTrace();
        }
    }

    private void writePostDecrypt(byte message[])
    {
        String path = System.getProperty("user.dir") + "/tmp";
        File tmpDir = new File(path);

        if (!tmpDir.exists())
        {
            if (!tmpDir.mkdir())
                return;
        }

        System.currentTimeMillis();

        File outFile = new File(path + "/postDecrypt_" + System.currentTimeMillis() + ".eml");


        try
        {
            if (!outFile.exists())
            {
                if (!outFile.createNewFile())
                    return;

            }
            BufferedOutputStream oStream = new BufferedOutputStream(new FileOutputStream(outFile));

            oStream.write(message, 0, message.length);
            oStream.flush();
            IOUtils.closeQuietly(oStream);
        }
        catch (Exception e)
        {
            e.printStackTrace();
        }
    }
    public static String getMaskFunctionGeneratorFromOID(String mfgOID){
        if( mfgOID.equals(PKCSObjectIdentifiers.id_mgf1.getId()))
            return "MGF1";

        return "Unknown MFG: " + mfgOID;
    }
}
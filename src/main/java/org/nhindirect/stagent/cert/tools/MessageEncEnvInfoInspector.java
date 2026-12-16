package org.nhindirect.stagent.cert.tools;

import java.io.File;
import java.io.InputStream;
import java.util.Collection;

import jakarta.mail.internet.MimeMessage;

import org.apache.commons.io.FileUtils;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.KEMRecipientInformation;
import org.bouncycastle.cms.KeyTransRecipientInformation;
import org.bouncycastle.cms.PKIXRecipientId;
import org.bouncycastle.cms.RecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.mail.smime.SMIMEEnveloped;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.util.encoders.Hex;
import org.nhindirect.common.crypto.CryptoExtensions;

/**
 * Prints the encryption information of an S/MIME enveloped message: the content encryption algorithm and, for each recipient,
 * how the content key is protected (RSA key transport, KEM including ML-KEM and hybrid ML-KEM, or other) and which certificate it is addressed to.
 * <p>
 * Usage: MessageEncEnvInfoInspector -msgFile <file>
 */
public class MessageEncEnvInfoInspector 
{
	
	static
	{
		CryptoExtensions.registerJCEProviders();
	}
	
	private static final DefaultAlgorithmNameFinder NAME_FINDER = new DefaultAlgorithmNameFinder();
	
	public static void main(String args[])
	{
		if (args.length == 0)
		{
            //printUsage();
            System.exit(-1);			
		}	
		
		String messgefile = null;
		
        for (int i = 0; i < args.length; i++)
        {
            String arg = args[i];
        
            // Options
            if (!arg.startsWith("-"))
            {
                System.err.println("Error: Unexpected argument [" + arg + "]\n");
                //printUsage();
                System.exit(-1);
            }
            
            else if (arg.equalsIgnoreCase("-msgFile"))
            {
                if (i == args.length - 1 || args[i + 1].startsWith("-"))
                {
                    System.err.println("Error: Missing message file");
                    System.exit(-1);
                }
         
                messgefile = args[++i];
                
            }
            else if (arg.equals("-help"))
            {
                //printUsage();
                System.exit(-1);
            }            
            else
            {
                System.err.println("Error: Unknown argument " + arg + "\n");
                //printUsage();
                System.exit(-1);
            }
            
        }
        
        if (messgefile == null)
        {
        	System.err.println("Error: missing message file\n");
        	System.exit(-1);
        }
        
        try(InputStream inStream = FileUtils.openInputStream(new File(messgefile));)
        {
        	final SMIMEEnveloped env = new SMIMEEnveloped(new MimeMessage(null, inStream)); 
        	
        	System.out.println("Encryption OID: " + env.getEncryptionAlgOID() + " (" + NAME_FINDER.getAlgorithmName(new org.bouncycastle.asn1.ASN1ObjectIdentifier(env.getEncryptionAlgOID())) + ")");
        	
        	final Collection<RecipientInformation> recipients = env.getRecipientInfos().getRecipients();
        	System.out.println("Recipients: " + recipients.size());
        	
        	int count = 0;
        	for (RecipientInformation recipient : recipients)
        		printRecipient(++count, recipient);
        }
        catch (Exception e)
        {
        	e.printStackTrace();
        }
	}
	
	// Formats an algorithm as "OID (name)".  BouncyCastle's name finder does not know every KDF OID, so HKDF-SHA256 is named here
	// and the name is left off when none is known.
	private static String describe(AlgorithmIdentifier alg)
	{
		final String oid = alg.getAlgorithm().getId();
		String name = PKCSObjectIdentifiers.id_alg_hkdf_with_sha256.equals(alg.getAlgorithm()) ? "HKDF-SHA256" : NAME_FINDER.getAlgorithmName(alg);
		return oid.equals(name) ? oid : oid + " (" + name + ")";
	}

	private static void printRecipient(int index, RecipientInformation recipient)
	{
		final AlgorithmIdentifier keyEncAlg = recipient.getKeyEncryptionAlgorithm();
		
		final String type;
		if (recipient instanceof KeyTransRecipientInformation)
			type = "key transport";
		else if (recipient instanceof KEMRecipientInformation)
			type = "KEM";
		else
			type = "other (" + recipient.getClass().getSimpleName() + ")";
		
		System.out.println("Recipient " + index + ": " + type);
		System.out.println("  Key encryption OID: " + describe(keyEncAlg));
		
		if (recipient instanceof KEMRecipientInformation)
		{
			final AlgorithmIdentifier kdf = ((KEMRecipientInformation)recipient).getKdfAlgorithm();
			if (kdf != null)
				System.out.println("  KDF OID: " + describe(kdf));
			System.out.println("  Encapsulation length: " + ((KEMRecipientInformation)recipient).getEncapsulation().length + " bytes");
		}
		
		final RecipientId recId = recipient.getRID();
		if (recId instanceof PKIXRecipientId)
		{
			final PKIXRecipientId pkixId = (PKIXRecipientId)recId;
			if (pkixId.getSubjectKeyIdentifier() != null)
				System.out.println("  Subject key identifier: " + Hex.toHexString(pkixId.getSubjectKeyIdentifier()));
			if (pkixId.getSerialNumber() != null)
			{
				System.out.println("  Issuer: " + pkixId.getIssuer());
				System.out.println("  HEX Serial: " + pkixId.getSerialNumber().toString(16));
			}
		}
		else
			System.out.println("  Recipient id: " + recId);
	}
}

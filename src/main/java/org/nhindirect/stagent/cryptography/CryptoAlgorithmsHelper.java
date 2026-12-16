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

package org.nhindirect.stagent.cryptography;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

public class CryptoAlgorithmsHelper 
{
    public static String toDigestAlgorithmMicalg(DigestAlgorithm type)
    {
        switch (type)
        {
            default:
                throw new IllegalArgumentException();

            case MD5:
                return "md5";                
                
            case SHA1:
            case SHA1WITHRSA:	
                return "sha1";
                
            case SHA256:
            case SHA256WITHRSA:
            	return "sha256";
            	
            case SHA384:
            case SHA384WITHRSA:
            	return "sha384"; 
            	
            case SHA512:
            case SHA512WITHRSA:
            	return "sha512";           	
        }
    }   

    /**
     * Builds the micalg value from the digest algorithms actually used in a signature, as reported by the CMS signed data.
     * This works for any signature algorithm, including ML-DSA and composites where the digest is not named by the signature algorithm.
     * Multiple distinct digests are comma separated.
     */
    public static String toDigestAlgorithmMicalg(Collection<AlgorithmIdentifier> digestAlgorithms)
    {
        final Set<String> micalgs = new LinkedHashSet<>();
        for (AlgorithmIdentifier id : digestAlgorithms)
            micalgs.add(toDigestAlgorithmMicalg(id.getAlgorithm()));

        return String.join(",", micalgs);
    }

    public static String toDigestAlgorithmMicalg(ASN1ObjectIdentifier digestOid)
    {
        if (digestOid.equals(PKCSObjectIdentifiers.md5))
            return "md5";
        if (digestOid.equals(OIWObjectIdentifiers.idSHA1))
            return "sha1";
        if (digestOid.equals(NISTObjectIdentifiers.id_sha256))
            return "sha256";
        if (digestOid.equals(NISTObjectIdentifiers.id_sha384))
            return "sha384";
        if (digestOid.equals(NISTObjectIdentifiers.id_sha512))
            return "sha512";

        throw new IllegalArgumentException("No micalg value defined for digest algorithm " + digestOid.getId());
    }
}

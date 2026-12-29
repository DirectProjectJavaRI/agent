package org.nhindirect.stagent.cert.impl;

import java.io.ByteArrayInputStream;
import java.security.cert.X509Certificate;
import java.util.ArrayList;

/** Gives tests in other packages access to the protected PKCS12 loading of {@link LdapCertUtilImpl}. */
public final class LdapCertUtilImplAccessor
{
	private LdapCertUtilImplAccessor() {}

	public static X509Certificate load(byte[] pkcs12, String password) throws Exception
	{
		final ArrayList<X509Certificate> certs = new ArrayList<X509Certificate>();
		new LdapCertUtilImpl(null, password, "PKCS12").processPKCS12FileFormatAndAddToCertificates(new ByteArrayInputStream(pkcs12), certs);
		return certs.get(0);
	}
}

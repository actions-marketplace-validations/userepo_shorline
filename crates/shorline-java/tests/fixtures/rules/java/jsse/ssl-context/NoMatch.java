package org.harborline.relay;

import java.security.GeneralSecurityException;

/** Contexts that are not the JDK's, and one no name is given for. */
final class OtherContexts {
    private static final String PROTOCOL = "TLSv1.1";

    Object otherClass() {
        return org.harborline.net.SSLContext.getInstance("TLSv1.1");
    }

    Object notImported() {
        return SSLContext.getInstance(PROTOCOL);
    }

    Object standard() throws GeneralSecurityException {
        return javax.net.ssl.SSLContext.getDefault();
    }
}

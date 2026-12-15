package org.harborline.relay;

import java.security.GeneralSecurityException;
import javax.net.ssl.SSLContext;

/** Contexts for the connections a relay opens. */
final class RelayContexts {
    private static final String PINNED = "TLSv1.3";

    SSLContext current() throws GeneralSecurityException {
        return SSLContext.getInstance("TLS");
    }

    SSLContext pinned() throws GeneralSecurityException {
        return SSLContext.getInstance(PINNED);
    }

    SSLContext legacy() throws GeneralSecurityException {
        return SSLContext.getInstance("TLSv1.1", "SunJSSE");
    }

    SSLContext oldName() throws GeneralSecurityException {
        return javax.net.ssl.SSLContext.getInstance("SSL");
    }

    SSLContext configured(String protocol) throws GeneralSecurityException {
        return SSLContext.getInstance(protocol);
    }
}

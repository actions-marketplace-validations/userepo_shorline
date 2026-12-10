package org.harborline.session;

import javax.crypto.KEM;

/** Key encapsulation for a new session. */
final class Encapsulation {
    KEM classical() throws Exception {
        return KEM.getInstance("DHKEM");
    }

    KEM postQuantum() throws Exception {
        return KEM.getInstance("ML-KEM-768");
    }

    KEM anySize() throws Exception {
        return KEM.getInstance("ML-KEM", "SunJCE");
    }
}

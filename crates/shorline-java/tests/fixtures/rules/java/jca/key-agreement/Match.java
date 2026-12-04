package org.harborline.session;

import javax.crypto.*;

/** Key agreement for a new session, picked up through an on-demand import. */
final class Handshake {
    KeyAgreement modern() throws Exception {
        return KeyAgreement.getInstance("X25519");
    }

    KeyAgreement nist() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }

    KeyAgreement finiteField() throws Exception {
        return KeyAgreement.getInstance("DH");
    }

    KeyAgreement eitherCurve() throws Exception {
        return KeyAgreement.getInstance("XDH");
    }
}

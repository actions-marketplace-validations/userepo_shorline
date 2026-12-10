package org.harborline.session;

import org.bouncycastle.crypto.agreement.SM2KeyExchange;
import org.bouncycastle.crypto.digests.SHA256Digest;

/** SM2 key exchange. */
final class Uses {
    Object current() {
        return new SM2KeyExchange();
    }

    Object older() {
        return new SM2KeyExchange(new SHA256Digest());
    }
}

package org.harborline.session;

import org.harborline.session.tools.SM2KeyExchange;

/** This project's own SM2KeyExchange, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SM2KeyExchange();
    }

    Object qualified() {
        return new org.harborline.session.legacy.SM2KeyExchange();
    }
}

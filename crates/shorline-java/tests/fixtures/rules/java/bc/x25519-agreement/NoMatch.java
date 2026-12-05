package org.harborline.session;

import org.harborline.session.tools.X25519Agreement;

/** This project's own X25519Agreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new X25519Agreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.X25519Agreement();
    }
}

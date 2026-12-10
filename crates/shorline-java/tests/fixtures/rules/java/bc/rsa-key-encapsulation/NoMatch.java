package org.harborline.session;

import org.harborline.session.tools.RSAKeyEncapsulation;

/** This project's own RSAKeyEncapsulation, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSAKeyEncapsulation();
    }

    Object qualified() {
        return new org.harborline.session.legacy.RSAKeyEncapsulation();
    }
}

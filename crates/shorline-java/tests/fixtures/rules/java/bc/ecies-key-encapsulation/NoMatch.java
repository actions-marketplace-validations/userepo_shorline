package org.harborline.session;

import org.harborline.session.tools.ECIESKeyEncapsulation;

/** This project's own ECIESKeyEncapsulation, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECIESKeyEncapsulation();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECIESKeyEncapsulation();
    }
}

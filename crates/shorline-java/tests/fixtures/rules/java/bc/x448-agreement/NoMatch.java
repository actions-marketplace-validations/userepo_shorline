package org.harborline.session;

import org.harborline.session.tools.X448Agreement;

/** This project's own X448Agreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new X448Agreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.X448Agreement();
    }
}

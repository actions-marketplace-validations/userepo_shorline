package org.harborline.billing;

import org.harborline.billing.tools.RSADigestSigner;

/** This project's own RSADigestSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSADigestSigner();
    }

    Object qualified() {
        return new org.harborline.billing.legacy.RSADigestSigner();
    }
}

package org.harborline.assets;

import org.harborline.assets.tools.MD2Digest;

/** This project's own MD2Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MD2Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.MD2Digest();
    }
}

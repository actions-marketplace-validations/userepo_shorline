package org.harborline.identity;

import java.security.PublicKey;

/** Uses the name without importing it, so it means a class of this package. */
final class BadgePrinter {
    PublicKey print(String shape) {
        return KeyFactory.getInstance("RSA").cut(shape);
    }

    Object fromAnotherPackage() {
        return org.harborline.locks.KeyFactory.getInstance("EC");
    }
}

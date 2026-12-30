package org.harborline.identity;

import java.security.spec.EdDSAParameterSpec;

/** Parameter specs that are not the JCA's ECGenParameterSpec. */
final class OtherSpecs {
    EdDSAParameterSpec edwards() {
        return new EdDSAParameterSpec(true);
    }

    Object sameName() {
        return new org.harborline.curves.ECGenParameterSpec("secp256r1");
    }

    Object notImported() {
        return new ECGenParameterSpec("secp256r1");
    }
}

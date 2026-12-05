package org.harborline.identity;

import java.security.spec.NamedParameterSpec;

/** Parameter specs that are not the JCA's ECGenParameterSpec. */
final class OtherSpecs {
    NamedParameterSpec edwards() {
        return new NamedParameterSpec("Ed25519");
    }

    Object sameName() {
        return new org.harborline.curves.ECGenParameterSpec("secp256r1");
    }

    Object notImported() {
        return new ECGenParameterSpec("secp256r1");
    }
}

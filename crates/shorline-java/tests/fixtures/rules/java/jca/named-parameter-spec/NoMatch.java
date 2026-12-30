package org.harborline.identity;

import java.security.spec.EdDSAParameterSpec;
import java.security.spec.PSSParameterSpec;

/** Parameter specs that are not the JCA's NamedParameterSpec. */
final class UnnamedSpecs {
    EdDSAParameterSpec prehash() {
        return new EdDSAParameterSpec(true);
    }

    PSSParameterSpec saltLength() {
        return new PSSParameterSpec(32);
    }

    Object sameName() {
        return new org.harborline.sets.NamedParameterSpec("X25519");
    }

    Object notImported() {
        return new NamedParameterSpec("X25519");
    }
}

package org.harborline.identity;

import java.security.spec.NamedParameterSpec;

/** Parameter sets handed to code elsewhere. */
final class ParameterSets {
    static final String SEALING = "ML-KEM-768";

    NamedParameterSpec agreement() {
        return new NamedParameterSpec("X25519");
    }

    NamedParameterSpec signing() {
        return new NamedParameterSpec("Ed448");
    }

    NamedParameterSpec sealing() {
        return new NamedParameterSpec(SEALING);
    }

    NamedParameterSpec configured(String name) {
        return new java.security.spec.NamedParameterSpec(name);
    }
}

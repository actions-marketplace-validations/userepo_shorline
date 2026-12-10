package org.harborline.vault;

import org.bouncycastle.crypto.engines.RC2WrapEngine;

/** Wrapping keys for an older peer. */
final class Uses {
    Object build() {
        return new RC2WrapEngine();
    }
}

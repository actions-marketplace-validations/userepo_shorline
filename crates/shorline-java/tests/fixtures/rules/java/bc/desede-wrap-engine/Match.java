package org.harborline.vault;

import org.bouncycastle.crypto.engines.DESedeWrapEngine;

/** Wrapping keys for an older peer. */
final class Uses {
    Object build() {
        return new DESedeWrapEngine();
    }
}

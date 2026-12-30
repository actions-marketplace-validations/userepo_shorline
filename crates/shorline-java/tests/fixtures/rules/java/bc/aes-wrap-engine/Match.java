package org.harborline.vault;

import org.bouncycastle.crypto.Wrapper;
import org.bouncycastle.crypto.engines.AESWrapEngine;

/** Wraps the keys of the vault. */
final class KeyChest {
    Wrapper wrapper() {
        return new AESWrapEngine();
    }

    Wrapper reversed() {
        return new AESWrapEngine(true);
    }
}

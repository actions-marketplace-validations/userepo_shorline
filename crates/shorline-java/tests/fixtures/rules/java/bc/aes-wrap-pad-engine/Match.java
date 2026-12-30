package org.harborline.vault;

import org.bouncycastle.crypto.Wrapper;
import org.bouncycastle.crypto.engines.AESWrapPadEngine;

/** Wraps the keys of the vault. */
final class PaddedKeyChest {
    Wrapper wrapper() {
        return new AESWrapPadEngine();
    }
}

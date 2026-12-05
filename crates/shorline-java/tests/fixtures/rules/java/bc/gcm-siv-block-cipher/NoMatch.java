package org.harborline.storage;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher;

/** A mode over an engine built elsewhere, which is reported where it is built. */
final class PassedEngine {
    Object mode(BlockCipher engine) {
        return new GCMSIVBlockCipher(engine);
    }
}

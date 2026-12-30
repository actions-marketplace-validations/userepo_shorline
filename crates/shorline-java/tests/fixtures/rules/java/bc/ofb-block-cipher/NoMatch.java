package org.harborline.transport;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.modes.OFBBlockCipher;

/** A mode over an engine built elsewhere, which is reported where it is built. */
final class OfbOverPassedEngine {
    Object mode(BlockCipher engine) {
        return new OFBBlockCipher(engine, 128);
    }
}

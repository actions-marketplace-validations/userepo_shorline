package org.harborline.transport;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.modes.CFBBlockCipher;

/** A mode over an engine built elsewhere, which is reported where it is built. */
final class CfbOverPassedEngine {
    Object mode(BlockCipher engine) {
        return new CFBBlockCipher(engine, 128);
    }
}

package org.harborline.transport;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CFBBlockCipher;

/** A stream made from a block cipher. */
final class CfbStream {
    Object whole() {
        return new CFBBlockCipher(new AESEngine(), 128);
    }

    Object fromFactory() {
        return CFBBlockCipher.newInstance(AESEngine.newInstance(), 8);
    }
}

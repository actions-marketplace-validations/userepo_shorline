package org.harborline.transport;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.OFBBlockCipher;

/** A stream made from a block cipher. */
final class OfbStream {
    Object whole() {
        return new OFBBlockCipher(new AESEngine(), 128);
    }
}

package org.harborline.sensor;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.macs.CMac;

/** A MAC over a cipher built elsewhere. */
final class PassedEngine {
    Object tagger(BlockCipher cipher) {
        return new CMac(cipher);
    }
}

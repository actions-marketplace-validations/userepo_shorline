package org.harborline.sensor;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.GMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;

/** Tags over data sent in the clear. */
final class ClearTags {
    Object tagger() {
        return new GMac(GCMBlockCipher.newInstance(AESEngine.newInstance()));
    }
}

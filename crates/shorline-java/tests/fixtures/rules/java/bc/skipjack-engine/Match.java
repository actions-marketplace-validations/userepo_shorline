package org.harborline.radio;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.SkipjackEngine;

/** The cipher of a retired radio link. */
final class RadioLink {
    BlockCipher engine() {
        return new SkipjackEngine();
    }
}

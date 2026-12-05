package org.harborline.transport;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.Poly1305;

/** One-time tags. */
final class OneTimeTags {
    Object tagger() {
        return new Poly1305();
    }

    Object keyedByAes() {
        return new Poly1305(new AESEngine());
    }
}

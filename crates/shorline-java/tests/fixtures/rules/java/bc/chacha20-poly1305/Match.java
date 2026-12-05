package org.harborline.transport;

import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;

/** Sealing transport frames. */
final class FrameSealing {
    Object sealer() {
        return new ChaCha20Poly1305();
    }

    Object withMac() {
        return new ChaCha20Poly1305(new Poly1305());
    }
}

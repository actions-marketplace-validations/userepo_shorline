package org.harborline.vault;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.SM2Engine;

/** SM2 encryption of stored keys. */
final class Uses {
    Object current() {
        return new SM2Engine();
    }

    Object older() {
        return new SM2Engine(new SHA256Digest());
    }
}

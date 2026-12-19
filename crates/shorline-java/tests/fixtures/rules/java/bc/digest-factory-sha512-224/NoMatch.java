package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.util.DigestFactory;

/** Other methods of the factory, and a factory of this project's own. */
final class OtherDigests {
    Digest forAnotherUse() {
        return DigestFactory.createSHA512_224PRF();
    }

    Object own() {
        return org.harborline.assets.tools.DigestFactory.createSHA512_224();
    }
}

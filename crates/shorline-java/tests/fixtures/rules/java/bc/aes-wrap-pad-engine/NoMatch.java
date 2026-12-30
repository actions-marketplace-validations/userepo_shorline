package org.harborline.vault;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESWrapPadEngine;

/** Uses a wrapper made elsewhere. */
final class PaddedKeyChestReader {
    byte[] open(AESWrapPadEngine wrapper, byte[] sealed) throws InvalidCipherTextException {
        return wrapper.unwrap(sealed, 0, sealed.length);
    }
}

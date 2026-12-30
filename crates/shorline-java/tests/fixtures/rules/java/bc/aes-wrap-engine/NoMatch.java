package org.harborline.vault;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESWrapEngine;

/** Uses a wrapper made elsewhere. */
final class KeyChestReader {
    byte[] open(AESWrapEngine wrapper, byte[] sealed) throws InvalidCipherTextException {
        return wrapper.unwrap(sealed, 0, sealed.length);
    }
}

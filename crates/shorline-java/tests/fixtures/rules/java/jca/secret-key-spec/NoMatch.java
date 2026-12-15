package org.harborline.vault;

import javax.crypto.spec.IvParameterSpec;

/** Specs that name no algorithm, or are not the JCA's SecretKeySpec. */
final class OtherSpecs {
    IvParameterSpec nonce(byte[] bytes) {
        return new IvParameterSpec(bytes);
    }

    Object sameName(byte[] bytes) {
        return new org.harborline.keys.SecretKeySpec(bytes, "AES");
    }

    Object notImported(byte[] bytes) {
        return new SecretKeySpec(bytes, "AES");
    }
}

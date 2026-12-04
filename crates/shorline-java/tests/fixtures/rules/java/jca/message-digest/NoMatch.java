package org.harborline.storage;

import java.security.MessageDigest;

/** Touches a digest it was handed, and never asks for one by name. */
final class BlobCheck {
    boolean same(MessageDigest digest, byte[] blob, byte[] expected) {
        digest.reset();
        return MessageDigest.isEqual(digest.digest(blob), expected);
    }

    String label(MessageDigest digest) {
        return digest.getAlgorithm() + " via " + digest.getProvider().getName();
    }
}

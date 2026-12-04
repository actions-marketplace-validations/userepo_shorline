package org.harborline.storage;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Digests used to address stored blobs. */
final class BlobAddress {
    MessageDigest current() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256");
    }

    MessageDigest wide() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-512");
    }

    MessageDigest sponge() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA3-256");
    }

    MessageDigest truncated() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-512/256");
    }

    MessageDigest oldIndex() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-1");
    }

    MessageDigest oldestIndex() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5");
    }

    MessageDigest lowerCase() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("sha-256");
    }

    MessageDigest unfamiliar() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("RIPEMD160");
    }
}

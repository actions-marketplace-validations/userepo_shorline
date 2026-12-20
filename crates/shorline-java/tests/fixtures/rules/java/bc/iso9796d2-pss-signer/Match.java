package org.harborline.cards;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.ISO9796d2PSSSigner;

/** Signatures on chip card keys, with a salt. */
final class CardKeys {
    Object signer() {
        return new ISO9796d2PSSSigner(new RSAEngine(), new SHA256Digest(), 32);
    }

    Object withImplicitTrailer() {
        return new ISO9796d2PSSSigner(new RSAEngine(), new SHA512Digest(), 64, true);
    }
}

package org.harborline.cards;

import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.ISO9796d2Signer;

/** Signatures on chip card certificates, which give back part of the message. */
final class CardCertificates {
    Object signer() {
        return new ISO9796d2Signer(new RSAEngine(), new SHA256Digest());
    }

    Object olderCards() {
        return new ISO9796d2Signer(new RSABlindedEngine(), new SHA1Digest(), true);
    }
}

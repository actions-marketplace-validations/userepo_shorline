package org.harborline.payments;

import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.X931Signer;

/** Signatures on payment messages, in the format of an old bank standard. */
final class PaymentSigner {
    Object signer() {
        return new X931Signer(new RSAEngine(), new SHA256Digest());
    }

    Object olderPartners() {
        return new X931Signer(new RSABlindedEngine(), new SHA1Digest(), true);
    }
}

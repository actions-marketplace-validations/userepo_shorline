package org.harborline.webhook;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;

/** Webhook payload tags. */
final class PayloadTags {
    Object tagger() {
        return new HMac(new SHA256Digest());
    }

    Object pooled() {
        return new HMac(SHA256Digest.newInstance());
    }

    Object configured(Digest digest) {
        return new HMac(digest);
    }
}

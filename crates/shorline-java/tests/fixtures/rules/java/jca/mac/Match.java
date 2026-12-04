package org.harborline.webhook;

import java.security.GeneralSecurityException;
import javax.crypto.Mac;

/** Authentication codes on outgoing webhook calls. */
final class WebhookSeal {
    Mac current() throws GeneralSecurityException {
        return Mac.getInstance("HmacSHA256");
    }

    Mac wide() throws GeneralSecurityException {
        return Mac.getInstance("HmacSHA512");
    }

    Mac oldReceivers() throws GeneralSecurityException {
        return Mac.getInstance("HmacSHA1");
    }

    Mac unfamiliar() throws GeneralSecurityException {
        return Mac.getInstance("AESCMAC");
    }
}

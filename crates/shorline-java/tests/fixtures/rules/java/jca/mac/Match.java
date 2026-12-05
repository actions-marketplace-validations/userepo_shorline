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

    Mac blockCipherTag() throws GeneralSecurityException {
        return Mac.getInstance("AESCMAC", "BC");
    }

    Mac oldBlockCipherTag() throws GeneralSecurityException {
        return Mac.getInstance("DESEDECMAC", "BC");
    }

    Mac galoisTag() throws GeneralSecurityException {
        return Mac.getInstance("AES-GMAC", "BC");
    }

    Mac oneTimeTag() throws GeneralSecurityException {
        return Mac.getInstance("POLY1305-AES", "BC");
    }

    Mac unfamiliar() throws GeneralSecurityException {
        return Mac.getInstance("SipHash-2-4", "BC");
    }
}

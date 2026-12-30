package org.harborline.identity;

import java.security.AlgorithmParameterGenerator;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/** Makes the groups that key pairs are generated in. */
final class GroupMaker {
    AlgorithmParameters exchange() throws GeneralSecurityException {
        AlgorithmParameterGenerator generator = AlgorithmParameterGenerator.getInstance("DH");
        generator.init(2048);
        return generator.generateParameters();
    }

    AlgorithmParameters shortExchange() throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DiffieHellman");
        generator.init(1024, new SecureRandom());
        return generator.generateParameters();
    }

    AlgorithmParameters signing() throws GeneralSecurityException {
        return java.security.AlgorithmParameterGenerator.getInstance("DSA").generateParameters();
    }
}

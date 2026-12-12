package com.example.cloudhsm.mldsa;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * 只使用 JDK 25 内置的 SUN Provider（JEP 497）和 PEM 公钥完成标准 ML-DSA 验签，
 * 不加载 CloudHSM JCE Provider，也不连接 CloudHSM，模拟设备端或第三方的离线验签。
 */
public final class OfflineVerifier {

    private static final int BUFFER_SIZE = 1024 * 1024;

    private OfflineVerifier() {
    }

    public static boolean verify(Path publicKeyPath, Path dataPath, Path signaturePath)
            throws GeneralSecurityException, IOException {
        byte[] spki = Pem.readPublicKey(publicKeyPath);
        PublicKey publicKey = KeyFactory.getInstance("ML-DSA", "SUN")
                .generatePublic(new X509EncodedKeySpec(spki));

        // 算法名 "ML-DSA" 为纯 ML-DSA、空上下文，与 CloudHSM 的 raw 与 external mu 签名对应
        Signature verifier = Signature.getInstance("ML-DSA", "SUN");
        verifier.initVerify(publicKey);
        try (InputStream in = Files.newInputStream(dataPath)) {
            byte[] buffer = new byte[BUFFER_SIZE];
            int n;
            while ((n = in.read(buffer)) > 0) {
                verifier.update(buffer, 0, n);
            }
        }
        return verifier.verify(Files.readAllBytes(signaturePath));
    }
}

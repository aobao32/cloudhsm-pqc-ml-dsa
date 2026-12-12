package com.example.cloudhsm.mldsa;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AsymmetricKey;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Map;

/**
 * 在 CloudHSM 之外按 FIPS 204 计算 ML-DSA 的消息代表值 μ（external mu）。
 *
 * <pre>
 * tr = SHAKE256(公钥, 64 字节)
 * M' = 0x00 || 上下文长度 || 上下文 || 消息
 * μ  = SHAKE256(tr || M', 64 字节)
 * </pre>
 *
 * 只使用 JDK 25 内置的 SUN Provider，不连接 CloudHSM，也不需要私钥。上下文固定为空。
 */
public final class ExternalMu {

    /** JDK 内置 SUN Provider 中输出长度为 512 位（64 字节）的 SHAKE256。 */
    private static final String SHAKE256_64 = "SHAKE256-512";

    /** ML-DSA 的 SubjectPublicKeyInfo 中，原始公钥之前的 DER 头部长度，三个参数集相同。 */
    private static final int SPKI_HEADER_LENGTH = 22;

    /** 各参数集的原始公钥长度（FIPS 204 表 2）。 */
    private static final Map<String, Integer> RAW_PUBLIC_KEY_LENGTH = Map.of(
            "ML-DSA-44", 1312,
            "ML-DSA-65", 1952,
            "ML-DSA-87", 2592);

    private static final int BUFFER_SIZE = 1024 * 1024;

    private ExternalMu() {
    }

    /** 从 DER 编码的 SubjectPublicKeyInfo 中取出原始公钥，并校验参数集与长度。 */
    public static byte[] rawPublicKey(byte[] spki) throws GeneralSecurityException {
        // 先交给 JDK 解析，确认这是一个合法的 ML-DSA 公钥并取得参数集名称
        PublicKey key = KeyFactory.getInstance("ML-DSA", "SUN")
                .generatePublic(new X509EncodedKeySpec(spki));
        String parameterSet = ((NamedParameterSpec) ((AsymmetricKey) key).getParams()).getName();
        Integer expected = RAW_PUBLIC_KEY_LENGTH.get(parameterSet);

        // 偏移 17 为 BIT STRING 标签 0x03，偏移 21 为未使用位计数 0x00，其后即原始公钥
        if (expected == null
                || spki.length != SPKI_HEADER_LENGTH + expected
                || spki[17] != 0x03
                || spki[21] != 0x00) {
            throw new GeneralSecurityException("无法识别的 ML-DSA 公钥结构: " + parameterSet);
        }
        return Arrays.copyOfRange(spki, SPKI_HEADER_LENGTH, spki.length);
    }

    /** 以流式方式读取文件并计算 64 字节的 μ，文件不会被整体加载到内存。 */
    public static byte[] compute(byte[] spki, Path dataPath)
            throws GeneralSecurityException, IOException {
        MessageDigest shake = MessageDigest.getInstance(SHAKE256_64, "SUN");

        // tr = SHAKE256(公钥, 64 字节)
        byte[] tr = shake.digest(rawPublicKey(spki));

        // μ = SHAKE256(tr || 0x00 || 0x00 || 消息, 64 字节)
        // 第一个 0x00 为纯 ML-DSA 的域分隔符，第二个 0x00 为上下文长度（空上下文）
        shake.update(tr);
        shake.update(new byte[] {0x00, 0x00});
        try (InputStream in = Files.newInputStream(dataPath)) {
            byte[] buffer = new byte[BUFFER_SIZE];
            int n;
            while ((n = in.read(buffer)) > 0) {
                shake.update(buffer, 0, n);
            }
        }
        return shake.digest();
    }
}

package com.example.cloudhsm.mldsa;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

/**
 * 读写 PEM 格式的 SubjectPublicKeyInfo 公钥文件，格式与 CloudHSM CLI 的 key generate-file 输出一致。
 */
public final class Pem {

    private static final String BEGIN = "-----BEGIN PUBLIC KEY-----";
    private static final String END = "-----END PUBLIC KEY-----";

    private Pem() {
    }

    /** 将 DER 编码的 SubjectPublicKeyInfo 写成每行 64 个字符的 PEM 文件。 */
    public static void writePublicKey(Path path, byte[] spki) throws IOException {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(spki);
        Files.writeString(path, BEGIN + "\n" + body + "\n" + END + "\n", StandardCharsets.US_ASCII);
    }

    /** 读取 PEM 公钥文件，返回 DER 编码的 SubjectPublicKeyInfo。 */
    public static byte[] readPublicKey(Path path) throws IOException {
        String text = Files.readString(path, StandardCharsets.US_ASCII);
        int begin = text.indexOf(BEGIN);
        int end = text.indexOf(END);
        if (begin < 0 || end < begin) {
            throw new IOException("文件不是 PEM 格式的公钥: " + path);
        }
        String body = text.substring(begin + BEGIN.length(), end).replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }
}

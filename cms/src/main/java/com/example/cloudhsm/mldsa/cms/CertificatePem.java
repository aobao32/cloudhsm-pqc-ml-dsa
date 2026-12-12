package com.example.cloudhsm.mldsa.cms;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

/**
 * 读写 PEM 格式的 X.509 证书文件。
 */
public final class CertificatePem {

    private static final String BEGIN = "-----BEGIN CERTIFICATE-----";
    private static final String END = "-----END CERTIFICATE-----";

    private CertificatePem() {
    }

    /** 将 DER 编码的 X.509 证书写成每行 64 个字符的 PEM 文件。 */
    public static void write(Path path, byte[] der) throws IOException {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(der);
        Files.writeString(path, BEGIN + "\n" + body + "\n" + END + "\n", StandardCharsets.US_ASCII);
    }

    /** 读取 PEM 证书文件，返回 DER 编码的 X.509 证书。 */
    public static byte[] read(Path path) throws IOException {
        String text = Files.readString(path, StandardCharsets.US_ASCII);
        int begin = text.indexOf(BEGIN);
        int end = text.indexOf(END);
        if (begin < 0 || end < begin) {
            throw new IOException("文件不是 PEM 格式的证书: " + path);
        }
        String body = text.substring(begin + BEGIN.length(), end).replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }
}

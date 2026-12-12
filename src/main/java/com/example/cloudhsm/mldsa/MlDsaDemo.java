package com.example.cloudhsm.mldsa;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * 命令行入口，子命令与 CloudHSM CLI 的操作步骤一一对应：
 *
 * <pre>
 * genkey          --algorithm ML-DSA-65 --public-label &lt;标签&gt; --private-label &lt;标签&gt;
 * export-pubkey   --public-label &lt;标签&gt; --path &lt;公钥 PEM 文件&gt;
 * sign            --private-label &lt;标签&gt; --data-path &lt;数据文件&gt; --signature-path &lt;签名文件&gt;
 * verify          --public-label &lt;标签&gt; --data-path &lt;数据文件&gt; --signature-path &lt;签名文件&gt;
 * compute-mu      --public-key-path &lt;公钥 PEM 文件&gt; --data-path &lt;数据文件&gt; --mu-path &lt;μ 文件&gt;
 * sign-mu         --private-label &lt;标签&gt; --mu-path &lt;μ 文件&gt; --signature-path &lt;签名文件&gt;
 * verify-mu       --public-label &lt;标签&gt; --mu-path &lt;μ 文件&gt; --signature-path &lt;签名文件&gt;
 * offline-verify  --public-key-path &lt;公钥 PEM 文件&gt; --data-path &lt;数据文件&gt; --signature-path &lt;签名文件&gt;
 * </pre>
 *
 * compute-mu 与 offline-verify 只使用 JDK 内置算法，不连接 CloudHSM。
 * 验签失败时进程以退出码 1 结束。
 */
public final class MlDsaDemo {

    private MlDsaDemo() {
    }

    public static void main(String[] args) {
        int exitCode;
        try {
            exitCode = run(args);
        } catch (Exception e) {
            System.err.println("执行失败: " + e);
            exitCode = 2;
        }
        // CloudHSM Provider 会保留后台连接线程，显式退出以结束进程
        System.exit(exitCode);
    }

    private static int run(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("用法: java -jar cloudhsm-ml-dsa.jar <子命令> [--参数 值 ...]");
            return 2;
        }
        String command = args[0];
        Map<String, String> options = parseOptions(args);

        switch (command) {
            case "genkey" -> {
                CloudHsmMlDsa.initProvider();
                String algorithm = options.getOrDefault("algorithm", "ML-DSA-65");
                KeyPair keyPair = CloudHsmMlDsa.generateKeyPair(
                        CloudHsmMlDsa.parseAlgorithm(algorithm),
                        required(options, "public-label"),
                        required(options, "private-label"));
                byte[] spki = CloudHsmMlDsa.exportPublicKey(keyPair.getPublic());
                System.out.println("密钥对生成成功，参数集: " + algorithm);
                System.out.println("公钥类型: " + keyPair.getPublic().getClass().getSimpleName()
                        + "，标签: " + options.get("public-label"));
                System.out.println("私钥类型: " + keyPair.getPrivate().getClass().getSimpleName()
                        + "，标签: " + options.get("private-label"));
                System.out.println("公钥 SubjectPublicKeyInfo 长度: " + spki.length + " 字节");
                System.out.println("私钥 getEncoded(): " + keyPair.getPrivate().getEncoded());
            }
            case "export-pubkey" -> {
                CloudHsmMlDsa.initProvider();
                PublicKey publicKey = CloudHsmMlDsa.findPublicKey(required(options, "public-label"));
                byte[] spki = CloudHsmMlDsa.exportPublicKey(publicKey);
                Path path = Path.of(required(options, "path"));
                Pem.writePublicKey(path, spki);
                System.out.println("公钥已导出到 " + path + "，DER 长度: " + spki.length + " 字节");
            }
            case "sign" -> {
                CloudHsmMlDsa.initProvider();
                PrivateKey privateKey = CloudHsmMlDsa.findPrivateKey(required(options, "private-label"));
                byte[] data = Files.readAllBytes(Path.of(required(options, "data-path")));
                byte[] signature = CloudHsmMlDsa.sign(CloudHsmMlDsa.PURE, privateKey, data);
                Files.write(Path.of(required(options, "signature-path")), signature);
                System.out.println("签名成功，数据长度: " + data.length + " 字节，签名长度: " + signature.length + " 字节");
            }
            case "verify" -> {
                CloudHsmMlDsa.initProvider();
                PublicKey publicKey = CloudHsmMlDsa.findPublicKey(required(options, "public-label"));
                byte[] data = Files.readAllBytes(Path.of(required(options, "data-path")));
                byte[] signature = Files.readAllBytes(Path.of(required(options, "signature-path")));
                return report(CloudHsmMlDsa.verify(CloudHsmMlDsa.PURE, publicKey, data, signature));
            }
            case "compute-mu" -> {
                byte[] spki = Pem.readPublicKey(Path.of(required(options, "public-key-path")));
                byte[] mu = ExternalMu.compute(spki, Path.of(required(options, "data-path")));
                Files.write(Path.of(required(options, "mu-path")), mu);
                System.out.println("μ 长度: " + mu.length + " 字节");
                System.out.println("μ (Base64): " + Base64.getEncoder().encodeToString(mu));
            }
            case "sign-mu" -> {
                CloudHsmMlDsa.initProvider();
                PrivateKey privateKey = CloudHsmMlDsa.findPrivateKey(required(options, "private-label"));
                byte[] mu = readMu(options);
                byte[] signature = CloudHsmMlDsa.sign(CloudHsmMlDsa.EXTERNAL_MU, privateKey, mu);
                Files.write(Path.of(required(options, "signature-path")), signature);
                System.out.println("签名成功，签名长度: " + signature.length + " 字节");
            }
            case "verify-mu" -> {
                CloudHsmMlDsa.initProvider();
                PublicKey publicKey = CloudHsmMlDsa.findPublicKey(required(options, "public-label"));
                byte[] mu = readMu(options);
                byte[] signature = Files.readAllBytes(Path.of(required(options, "signature-path")));
                return report(CloudHsmMlDsa.verify(CloudHsmMlDsa.EXTERNAL_MU, publicKey, mu, signature));
            }
            case "offline-verify" -> {
                System.out.println("运行时: " + System.getProperty("java.vm.vendor") + " "
                        + System.getProperty("java.runtime.version") + "，验签 Provider: SUN");
                return report(OfflineVerifier.verify(
                        Path.of(required(options, "public-key-path")),
                        Path.of(required(options, "data-path")),
                        Path.of(required(options, "signature-path"))));
            }
            default -> {
                System.err.println("未知子命令: " + command);
                return 2;
            }
        }
        return 0;
    }

    private static byte[] readMu(Map<String, String> options) throws Exception {
        byte[] mu = Files.readAllBytes(Path.of(required(options, "mu-path")));
        if (mu.length != 64) {
            throw new IllegalArgumentException("μ 必须为 64 字节，实际为 " + mu.length + " 字节");
        }
        return mu;
    }

    private static int report(boolean valid) {
        System.out.println(valid ? "验签结果: 签名有效" : "验签结果: 签名无效");
        return valid ? 0 : 1;
    }

    private static Map<String, String> parseOptions(String[] args) {
        Map<String, String> options = new HashMap<>();
        for (int i = 1; i < args.length; i++) {
            if (!args[i].startsWith("--") || i + 1 >= args.length) {
                throw new IllegalArgumentException("参数格式应为 --名称 值: " + args[i]);
            }
            options.put(args[i].substring(2), args[++i]);
        }
        return options;
    }

    private static String required(Map<String, String> options, String name) {
        String value = options.get(name);
        if (value == null) {
            throw new IllegalArgumentException("缺少参数 --" + name);
        }
        return value;
    }
}

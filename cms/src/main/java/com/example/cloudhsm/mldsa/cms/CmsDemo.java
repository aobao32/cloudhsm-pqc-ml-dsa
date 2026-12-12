package com.example.cloudhsm.mldsa.cms;

import com.example.cloudhsm.mldsa.CloudHsmMlDsa;
import org.bouncycastle.cert.X509CertificateHolder;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.HashMap;
import java.util.Map;

/**
 * 第六章 CMS 签名示例的命令行入口：
 *
 * <pre>
 * gen-cert    --private-label &lt;标签&gt; --public-label &lt;标签&gt; --subject &lt;DN&gt; --days &lt;天数&gt; --cert-path &lt;证书 PEM 文件&gt;
 * cms-sign    --private-label &lt;标签&gt; --cert-path &lt;证书 PEM 文件&gt; --data-path &lt;数据文件&gt; --cms-path &lt;CMS 文件&gt;
 * cms-verify  --ca-cert-path &lt;信任锚证书 PEM 文件&gt; --data-path &lt;数据文件&gt; --cms-path &lt;CMS 文件&gt;
 * </pre>
 *
 * 密钥检索与 HSM 签名复用第五章的 CloudHsmMlDsa；cms-verify 只使用 JDK 内置算法，不连接 CloudHSM。
 * 验签失败时进程以退出码 1 结束。
 */
public final class CmsDemo {

    private CmsDemo() {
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
            System.err.println("用法: java -jar cloudhsm-ml-dsa-cms.jar <子命令> [--参数 值 ...]");
            return 2;
        }
        String command = args[0];
        Map<String, String> options = parseOptions(args);

        switch (command) {
            case "gen-cert" -> {
                CloudHsmMlDsa.initProvider();
                PrivateKey privateKey = CloudHsmMlDsa.findPrivateKey(required(options, "private-label"));
                byte[] spki = CloudHsmMlDsa.exportPublicKey(
                        CloudHsmMlDsa.findPublicKey(required(options, "public-label")));
                X509CertificateHolder certificate = CmsSigner.createSelfSignedCertificate(
                        privateKey, spki, required(options, "subject"),
                        Integer.parseInt(options.getOrDefault("days", "3650")));
                Path path = Path.of(required(options, "cert-path"));
                CertificatePem.write(path, certificate.getEncoded());
                System.out.println("证书已生成: " + path + "，DER 长度: " + certificate.getEncoded().length + " 字节");
                System.out.println("主题: " + certificate.getSubject() + "，有效期至: " + certificate.getNotAfter().toInstant());
            }
            case "cms-sign" -> {
                CloudHsmMlDsa.initProvider();
                PrivateKey privateKey = CloudHsmMlDsa.findPrivateKey(required(options, "private-label"));
                X509CertificateHolder certificate = new X509CertificateHolder(
                        CertificatePem.read(Path.of(required(options, "cert-path"))));
                Path dataPath = Path.of(required(options, "data-path"));
                byte[] cms = CmsSigner.signDetached(privateKey, certificate, dataPath).getEncoded("DER");
                Files.write(Path.of(required(options, "cms-path")), cms);
                System.out.println("CMS 签名成功，数据长度: " + Files.size(dataPath) + " 字节，CMS 长度: " + cms.length + " 字节");
            }
            case "cms-verify" -> {
                boolean valid = CmsVerifier.verify(
                        Path.of(required(options, "ca-cert-path")),
                        Path.of(required(options, "data-path")),
                        Path.of(required(options, "cms-path")));
                System.out.println(valid ? "验签结果: 签名有效" : "验签结果: 签名无效");
                return valid ? 0 : 1;
            }
            default -> {
                System.err.println("未知子命令: " + command);
                return 2;
            }
        }
        return 0;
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

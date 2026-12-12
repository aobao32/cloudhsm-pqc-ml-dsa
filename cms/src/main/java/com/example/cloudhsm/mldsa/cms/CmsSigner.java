package com.example.cloudhsm.mldsa.cms;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.bc.BcX509ExtensionUtils;
import org.bouncycastle.cms.CMSProcessableFile;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.SignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.CollectionStore;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

/**
 * 使用 Bouncy Castle 组装 RFC 9882 规定的 CMS SignedData，ML-DSA 签名运算由 CloudHSM 完成。
 */
public final class CmsSigner {

    private CmsSigner() {
    }

    /** 根据 SubjectPublicKeyInfo 中的算法 OID 判断 ML-DSA 参数集。 */
    static String parameterSetOf(SubjectPublicKeyInfo spki) {
        ASN1ObjectIdentifier oid = spki.getAlgorithm().getAlgorithm();
        if (oid.equals(NISTObjectIdentifiers.id_ml_dsa_44)) {
            return "ML-DSA-44";
        }
        if (oid.equals(NISTObjectIdentifiers.id_ml_dsa_65)) {
            return "ML-DSA-65";
        }
        if (oid.equals(NISTObjectIdentifiers.id_ml_dsa_87)) {
            return "ML-DSA-87";
        }
        throw new IllegalArgumentException("公钥不是 ML-DSA 算法: " + oid);
    }

    /**
     * 用 HSM 内的 ML-DSA 私钥为对应公钥签发自签名证书，作为 OTA 签名证书和设备端的信任锚。
     * 证书只允许数字签名，扩展密钥用途为代码签名（codeSigning）。
     */
    public static X509CertificateHolder createSelfSignedCertificate(
            PrivateKey privateKey, byte[] spkiEncoded, String subject, int days) throws Exception {
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(spkiEncoded);
        X500Name name = new X500Name(subject);
        Instant now = Instant.now();
        BigInteger serial = new BigInteger(127, new SecureRandom());

        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
                name, serial,
                Date.from(now.minus(Duration.ofMinutes(5))),
                Date.from(now.plus(Duration.ofDays(days))),
                name, spki);
        BcX509ExtensionUtils extensionUtils = new BcX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning));
        builder.addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(spki));

        // TBSCertificate 的 DER 编码交给 HSM 做纯 ML-DSA 签名
        return builder.build(new HsmMlDsaContentSigner(privateKey, parameterSetOf(spki)));
    }

    /**
     * 对文件生成分离式（detached）CMS SignedData：
     * 1. 以 SHA-512 流式计算文件摘要，写入 message-digest 签名属性；
     * 2. Bouncy Castle 生成 content-type、signing-time、message-digest、CMSAlgorithmProtection 四个签名属性；
     * 3. 对 DER 编码的 SignedAttrs 做纯 ML-DSA 签名，签名运算在 HSM 内完成；
     * 4. 签名证书放入 certificates 字段，原始文件不放入 CMS。
     */
    public static CMSSignedData signDetached(
            PrivateKey privateKey, X509CertificateHolder certificate, Path dataPath) throws Exception {
        String parameterSet = parameterSetOf(certificate.getSubjectPublicKeyInfo());

        // RFC 9882：SHA-512 必须支持，且 parameters 字段必须省略
        AlgorithmIdentifier sha512 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512);

        SignerInfoGenerator signerInfoGenerator = new SignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().setProvider("SUN").build())
                .setContentDigest(sha512)
                .build(new HsmMlDsaContentSigner(privateKey, parameterSet), certificate);

        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(signerInfoGenerator);
        generator.addCertificates(new CollectionStore<>(List.of(certificate)));

        // 第二个参数为 false：不把原始文件封装进 CMS，生成分离式签名
        return generator.generate(new CMSProcessableFile(dataPath.toFile()), false);
    }
}

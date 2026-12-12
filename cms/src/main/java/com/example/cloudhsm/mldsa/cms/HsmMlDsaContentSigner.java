package com.example.cloudhsm.mldsa.cms;

import com.example.cloudhsm.mldsa.CloudHsmMlDsa;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.PrivateKey;

/**
 * Bouncy Castle 的 ContentSigner 实现，签名运算委托给 CloudHSM 内的 ML-DSA 私钥。
 *
 * Bouncy Castle 负责组装 X.509 证书与 CMS 结构，并把待签名的字节写入 getOutputStream()；
 * getSignature() 再调用第五章的 CloudHsmMlDsa.sign()，把这些字节以纯 ML-DSA（raw 模式）交给 HSM 签名。
 * 在 CMS 中，写入的字节是 DER 编码的 SignedAttrs；在证书中，写入的字节是 TBSCertificate。
 * 二者都只有几 KB，远小于 HSM 的 raw 模式上限，因此不需要使用 external μ。
 */
public final class HsmMlDsaContentSigner implements ContentSigner {

    private final PrivateKey privateKey;
    private final AlgorithmIdentifier algorithmIdentifier;
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

    public HsmMlDsaContentSigner(PrivateKey privateKey, String parameterSet) {
        this.privateKey = privateKey;
        // RFC 9881 与 RFC 9882 规定 ML-DSA 的 AlgorithmIdentifier 不带 parameters 字段
        this.algorithmIdentifier = new AlgorithmIdentifier(oid(parameterSet));
    }

    static ASN1ObjectIdentifier oid(String parameterSet) {
        return switch (parameterSet) {
            case "ML-DSA-44" -> NISTObjectIdentifiers.id_ml_dsa_44;
            case "ML-DSA-65" -> NISTObjectIdentifiers.id_ml_dsa_65;
            case "ML-DSA-87" -> NISTObjectIdentifiers.id_ml_dsa_87;
            default -> throw new IllegalArgumentException("不支持的参数集: " + parameterSet);
        };
    }

    @Override
    public AlgorithmIdentifier getAlgorithmIdentifier() {
        return algorithmIdentifier;
    }

    @Override
    public OutputStream getOutputStream() {
        return buffer;
    }

    /** 每次调用都会把缓冲区中的待签名字节发送给 HSM，并返回 ML-DSA 签名值。 */
    @Override
    public byte[] getSignature() {
        byte[] toBeSigned = buffer.toByteArray();
        buffer.reset();
        try {
            return CloudHsmMlDsa.sign(CloudHsmMlDsa.PURE, privateKey, toBeSigned);
        } catch (Exception e) {
            throw new IllegalStateException("CloudHSM ML-DSA 签名失败，待签名数据长度 " + toBeSigned.length + " 字节", e);
        }
    }
}

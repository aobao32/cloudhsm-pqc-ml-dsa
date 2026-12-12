package com.example.cloudhsm.mldsa.cms;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableFile;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Date;

/**
 * 设备端离线校验分离式 CMS SignedData，不加载 CloudHSM JCE Provider，也不连接 CloudHSM。
 * Bouncy Castle 只负责解析 CMS 结构；SHA-512 摘要与 ML-DSA 验签使用 JDK 25 内置的 SUN Provider。
 */
public final class CmsVerifier {

    private static final String PROVIDER = "SUN";

    private CmsVerifier() {
    }

    public static boolean verify(Path trustAnchorPath, Path dataPath, Path cmsPath) throws Exception {
        X509Certificate anchor = (X509Certificate) CertificateFactory.getInstance("X.509", PROVIDER)
                .generateCertificate(new ByteArrayInputStream(CertificatePem.read(trustAnchorPath)));
        X509CertificateHolder anchorHolder = new JcaX509CertificateHolder(anchor);

        // 分离式签名：原始文件不在 CMS 中，需要由验签方单独提供，并以流式方式参与摘要计算
        CMSSignedData cms = new CMSSignedData(new CMSProcessableFile(dataPath.toFile()), Files.readAllBytes(cmsPath));
        Collection<SignerInformation> signers = cms.getSignerInfos().getSigners();
        if (signers.isEmpty()) {
            System.out.println("CMS 中没有 SignerInfo");
            return false;
        }

        for (SignerInformation signer : signers) {
            Collection<X509CertificateHolder> matches = cms.getCertificates().getMatches(signer.getSID());
            if (matches.size() != 1) {
                System.out.println("CMS 中未找到唯一的签名证书");
                return false;
            }
            X509CertificateHolder signerCert = matches.iterator().next();

            // 1. 签名证书必须由设备预置的信任锚签发，且当前处于有效期内
            boolean chained = signerCert.getIssuer().equals(anchorHolder.getSubject())
                    && signerCert.isSignatureValid(
                            new JcaContentVerifierProviderBuilder().setProvider(PROVIDER).build(anchor.getPublicKey()))
                    && signerCert.isValidOn(new Date());
            if (!chained) {
                System.out.println("签名证书不受信任或不在有效期内: " + signerCert.getSubject());
                return false;
            }

            // 2. 只接受 ML-DSA 签名，防止被替换为其他算法
            String parameterSet = CmsSigner.parameterSetOf(signerCert.getSubjectPublicKeyInfo());
            if (!signer.getEncryptionAlgOID().equals(HsmMlDsaContentSigner.oid(parameterSet).getId())) {
                System.out.println("签名算法与签名证书的 ML-DSA 参数集不一致: " + signer.getEncryptionAlgOID());
                return false;
            }

            System.out.println("签名证书: " + signerCert.getSubject() + "，参数集: " + parameterSet);
            System.out.println("摘要算法 OID: " + signer.getDigestAlgOID() + "，签名算法 OID: " + signer.getEncryptionAlgOID());

            // 3. 重新计算文件摘要并与 message-digest 属性比较，再对 SignedAttrs 做 ML-DSA 验签
            try {
                if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(PROVIDER).build(signerCert))) {
                    return false;
                }
            } catch (CMSException e) {
                System.out.println("校验失败原因: " + e.getMessage());
                return false;
            }
        }
        return true;
    }
}

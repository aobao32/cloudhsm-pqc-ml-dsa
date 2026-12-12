package com.example.cloudhsm.mldsa;

import com.amazonaws.cloudhsm.jce.jni.MldsaAlgorithm;
import com.amazonaws.cloudhsm.jce.jni.exception.DataException;
import com.amazonaws.cloudhsm.jce.jni.exception.DataExceptionCause;
import com.amazonaws.cloudhsm.jce.provider.CloudHsmProvider;
import com.amazonaws.cloudhsm.jce.provider.KeyStoreWithAttributes;
import com.amazonaws.cloudhsm.jce.provider.attributes.KeyAttribute;
import com.amazonaws.cloudhsm.jce.provider.attributes.KeyAttributesMap;
import com.amazonaws.cloudhsm.jce.provider.attributes.KeyPairAttributesMap;
import com.amazonaws.cloudhsm.jce.provider.attributes.KeyType;
import com.amazonaws.cloudhsm.jce.provider.attributes.ObjectClassType;

import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;

/**
 * 通过 CloudHSM JCE Provider SDK 5 完成 ML-DSA 密钥生成、公钥导出、签名与验签。
 * 所有私钥运算都在 HSM 内完成。
 */
public final class CloudHsmMlDsa {

    /** 纯 ML-DSA 签名，HSM 接收完整消息（对应 CLI 的 --data-type raw）。 */
    public static final String PURE = "ML-DSA";

    /** 外部 μ 签名，HSM 接收 64 字节的 μ（对应 CLI 的 --data-type external-mu）。 */
    public static final String EXTERNAL_MU = "ML-DSA-EXTERNAL-MU";

    private CloudHsmMlDsa() {
    }

    /**
     * 注册 CloudHSM JCE Provider。构造函数会读取环境变量 HSM_USER 与 HSM_PASSWORD 并隐式登录。
     * 如果设置了环境变量 CLOUDHSM_JCE_CONFIG，则使用该路径的配置文件，
     * 否则使用默认的 /opt/cloudhsm/etc/cloudhsm-jce.cfg。
     */
    public static void initProvider() throws Exception {
        if (System.getenv("HSM_USER") == null || System.getenv("HSM_PASSWORD") == null) {
            throw new IllegalStateException("请先设置环境变量 HSM_USER 与 HSM_PASSWORD");
        }
        if (Security.getProvider(CloudHsmProvider.PROVIDER_NAME) == null) {
            String config = System.getenv("CLOUDHSM_JCE_CONFIG");
            Security.addProvider(config == null ? new CloudHsmProvider() : new CloudHsmProvider(config));
        }
    }

    public static MldsaAlgorithm parseAlgorithm(String name) {
        return switch (name) {
            case "ML-DSA-44" -> MldsaAlgorithm.MlDsa44;
            case "ML-DSA-65" -> MldsaAlgorithm.MlDsa65;
            case "ML-DSA-87" -> MldsaAlgorithm.MlDsa87;
            default -> throw new IllegalArgumentException("不支持的参数集: " + name);
        };
    }

    /**
     * 在 HSM 内生成持久化的 ML-DSA 密钥对。
     * 私钥仅允许签名且不可导出；公钥仅允许验签。
     */
    public static KeyPair generateKeyPair(MldsaAlgorithm algorithm, String publicLabel, String privateLabel)
            throws Exception {
        // 标签是后续检索密钥的唯一依据，存在同名密钥时拒绝生成
        if (!findKeys(publicLabel, ObjectClassType.PUBLIC_KEY).isEmpty()
                || !findKeys(privateLabel, ObjectClassType.PRIVATE_KEY).isEmpty()) {
            throw new IllegalStateException("HSM 中已存在同名标签的密钥，请更换标签");
        }

        KeyAttributesMap publicAttributes = new KeyAttributesMap();
        publicAttributes.put(KeyAttribute.KEY_TYPE, KeyType.MLDSA);
        publicAttributes.put(KeyAttribute.MLDSA_ALGORITHM, algorithm);
        publicAttributes.put(KeyAttribute.LABEL, publicLabel);
        publicAttributes.put(KeyAttribute.TOKEN, true);        // 持久化保存，默认为会话密钥
        publicAttributes.put(KeyAttribute.VERIFY, true);

        KeyAttributesMap privateAttributes = new KeyAttributesMap();
        privateAttributes.put(KeyAttribute.KEY_TYPE, KeyType.MLDSA);
        privateAttributes.put(KeyAttribute.MLDSA_ALGORITHM, algorithm);
        privateAttributes.put(KeyAttribute.LABEL, privateLabel);
        privateAttributes.put(KeyAttribute.TOKEN, true);
        privateAttributes.put(KeyAttribute.SIGN, true);
        privateAttributes.put(KeyAttribute.EXTRACTABLE, false); // 禁止以封装方式导出私钥

        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA", CloudHsmProvider.PROVIDER_NAME);
        generator.initialize(new KeyPairAttributesMap(publicAttributes, privateAttributes));
        return generator.generateKeyPair();
    }

    /** 按标签、密钥类别与密钥类型检索 HSM 中的 ML-DSA 密钥。 */
    public static List<Key> findKeys(String label, ObjectClassType objectClass) throws Exception {
        KeyStoreWithAttributes keyStore =
                KeyStoreWithAttributes.getInstance(CloudHsmProvider.CLOUDHSM_KEYSTORE_TYPE);
        keyStore.load(null, null);

        KeyAttributesMap filter = new KeyAttributesMap();
        filter.put(KeyAttribute.LABEL, label);
        filter.put(KeyAttribute.OBJECT_CLASS, objectClass);
        filter.put(KeyAttribute.KEY_TYPE, KeyType.MLDSA);
        return keyStore.getKeys(filter);
    }

    private static Key findUniqueKey(String label, ObjectClassType objectClass) throws Exception {
        List<Key> keys = findKeys(label, objectClass);
        if (keys.size() != 1) {
            throw new IllegalStateException("标签 " + label + " 匹配到 " + keys.size() + " 个密钥，应为 1 个");
        }
        return keys.get(0);
    }

    public static PublicKey findPublicKey(String label) throws Exception {
        return (PublicKey) findUniqueKey(label, ObjectClassType.PUBLIC_KEY);
    }

    public static PrivateKey findPrivateKey(String label) throws Exception {
        return (PrivateKey) findUniqueKey(label, ObjectClassType.PRIVATE_KEY);
    }

    /** 导出 DER 编码的 SubjectPublicKeyInfo（RFC 9881）。CloudHSM 的 ML-DSA KeyFactory 支持导出公钥，不支持导入。 */
    public static byte[] exportPublicKey(PublicKey publicKey) throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance("ML-DSA", CloudHsmProvider.PROVIDER_NAME);
        return keyFactory.getKeySpec(publicKey, X509EncodedKeySpec.class).getEncoded();
    }

    /** 签名。algorithm 为 PURE 时 data 为完整消息，为 EXTERNAL_MU 时 data 为 64 字节的 μ。 */
    public static byte[] sign(String algorithm, PrivateKey privateKey, byte[] data) throws Exception {
        Signature signer = Signature.getInstance(algorithm, CloudHsmProvider.PROVIDER_NAME);
        signer.initSign(privateKey);
        signer.update(data);
        return signer.sign();
    }

    /**
     * 在 HSM 内验签，参数含义与 sign 相同。
     * JCE Provider SDK 5.18.1 在签名不匹配时不返回 false，而是抛出
     * DataException（原因为 DATA_INVALID），这里将其转换为 JCA 约定的 false。
     * raw 模式下数据超出 HSM 单次处理上限时，原因为 DATA_LEN_RANGE，继续向上抛出。
     */
    public static boolean verify(String algorithm, PublicKey publicKey, byte[] data, byte[] signature)
            throws Exception {
        Signature verifier = Signature.getInstance(algorithm, CloudHsmProvider.PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(data);
        try {
            return verifier.verify(signature);
        } catch (DataException e) {
            if (e.getCloudHsmExceptionCause() == DataExceptionCause.DATA_INVALID) {
                return false;
            }
            throw e;
        }
    }
}

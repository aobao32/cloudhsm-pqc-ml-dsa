# 在 CloudHSM 上使用 PQC 量子安全算法 ML-DSA 密钥签名并实现 PKCS7/CMS 封装

## 一、背景

### 1、迁移到 PQC 算法的重要性

当前广泛使用的公钥密码算法，包括 RSA、ECDH、ECDSA 和 EdDSA，其安全性建立在整数分解或离散对数问题之上。规模足够大且能够用于密码分析的量子计算机（Cryptographically Relevant Quantum Computer，以下简称 CRQC）可以利用 Shor 算法攻破这些算法，使其无法继续保障数据机密性和数字签名真实性。

传统数字签名算法失效后，攻击者可能伪造软件、OTA 固件升级包、代码签名文件和设备证书。根 CA、固件验签根等长期信任根一旦部署到大量设备，更换过程通常涉及新密钥预置、双签名过渡、旧密钥撤销和存量设备升级，对整个业务影响较大。虽然目前没有公开证据表明 CRQC 已经出现，但信任根的迁移周期可能长达数年，因此迁移工作必须提前启动。

后量子密码（Post-Quantum Cryptography，以下简称 PQC），也称抗量子密码（Quantum-Resistant Cryptography，简称 QRC），是指设计上可同时抵御经典计算机和量子计算机攻击的密码算法。PQC 的使用 不依赖量子计算机，它可以在普通计算机上运行，但采用了目前已知的量子算法也无法高效求解的数学问题，例如格问题和基于哈希函数的构造。

PQC 迁移的目标，是在 CRQC 出现之前替换不具备抗量子能力的传统公钥算法。这些算法目前尚未被经典计算机实际破解，但未来可能无法继续提供安全保障。增加 RSA 密钥长度或改用更高强度的椭圆曲线只能增强经典安全性，不能解决量子计算带来的风险。

数据机密性场景需要优先应对“先采集、后破解”（Harvest Now, Decrypt Later，HNDL）风险。攻击者现在可以截获并保存 TLS 加密流量、加密文件或被公钥封装的密钥，未来再利用量子计算能力破解密钥建立过程并恢复历史明文。因此，具有长期保密要求的数据应优先将密钥交换和密钥封装迁移到 ML-KEM 或后量子混合方案。数字签名不涉及解密历史数据，其对应风险是量子计算机出现后伪造新的签名，因此长期信任根同样需要提前迁移。

NIST IR 8547 已给出明确的迁移时间表：RSA、ECDSA、EdDSA 签名以及 DH、ECDH 密钥建立算法计划在 2030 年后进入弃用阶段，并在 2035 年后禁用。组织需要提前完成算法盘点、迁移规划、兼容性验证和分阶段替换，不能将迁移工作推迟到传统算法被正式禁用时再开始。

截至 2026 年 12 月，主要国家和地区已经给出如下 PQC 迁移要求或政策时间表。不同文件的法律效力和适用范围并不相同，其中既包括政府内部的强制要求，也包括面向企业和关键基础设施的政策建议，不能将所有时间表都理解为普遍适用的法律期限。

| 国家或地区 | 文件性质与适用范围 | 主要迁移要求 |
| --- | --- | --- |
| 美国 | NIST IR 8547 给出的标准迁移路线，主要影响美国联邦系统以及采用 NIST 认可密码标准的产品和行业 | 立即开展算法盘点和风险排序；RSA、ECDSA、EdDSA、DH 和 ECDH 计划在 2030 年后弃用，2035 年后禁用 |
| 欧盟 | 欧盟委员会建议和 NIS Cooperation Group 协调实施路线图，面向成员国政府及关键基础设施 | 所有成员国应在 2026 年底前启动 PQC 迁移；关键基础设施应尽快完成迁移，最迟不得晚于 2030 年底 |
| 英国 | NCSC 迁移指导，面向政府、关键国家基础设施和其他组织，不是统一适用于所有企业的法律禁令 | 2028 年前完成密码资产发现和初始计划；2031 年前完成最高优先级迁移；2035 年前完成全部系统、服务和产品迁移 |
| 加拿大 | Security Policy Implementation Notice，适用于使用密码技术的加拿大联邦政府信息系统，并设有合规监督 | 2026 年 4 月前提交初始计划、开始年度报告并在新采购中加入 PQC 条款；2028 年 4 月前完成主要资产识别并开始迁移；2031 年底前完成高优先级系统，2035 年底前完成其余系统 |
| 澳大利亚 | ASD 的 Information Security Manual 配套指导，属于面向采用 ISM 的组织的安全建议 | 2026 年底前形成迁移计划；2028 年底前从关键系统和长期敏感数据开始迁移；2030 年底前完成迁移并停止使用 RSA、DH、ECDH 和 ECDSA 等传统非对称算法 |

对于同时面向多个国家或地区的云服务、物联网设备和软件产品，应以实际适用要求中最早的期限为迁移基线，并优先处理长期保密数据、固件验签根、代码签名和难以升级的存量设备。迁移方案还应保留密码敏捷性，避免将业务实现固定绑定到某一种算法或参数集。

本文聚焦签名场景，介绍如何使用 AWS CloudHSM Client SDK 5 和 JCE Provider SDK，在 HSM 内生成并使用 ML-DSA 私钥完成签名和 PKCS7/CMS 封装。

### 2、ML-DSA 与 ML-KEM

ML-DSA 与 ML-KEM 都是 NIST 在 2024 年发布的基于模格（Module Lattice）的后量子算法，但二者解决的是两类不同的问题。ML-DSA（FIPS 204）是数字签名算法，用于证明数据由谁签发以及签发后是否被篡改，替代 RSA、ECDSA 和 EdDSA 等传统签名算法。ML-KEM（Module-Lattice-Based Key-Encapsulation Mechanism，FIPS 203）是密钥封装机制，用于在通信双方之间安全建立共享密钥，替代 ECDH/ECDHE 等传统密钥建立方式，以及使用 RSA-OAEP 传输或封装对称密钥的场景。

二者的主要差异整理如下表：

| 对比 | ML-DSA | ML-KEM |
| --- | --- | --- |
| 标准 | NIST FIPS 204 | NIST FIPS 203 |
| 用途 | 数字签名与验签，提供身份认证和完整性保护 | 建立共享密钥，提供机密性保护 |
| 替代的传统算法 | RSA 签名、ECDSA、EdDSA | ECDH/ECDHE，以及用于传输或封装对称密钥的 RSA-OAEP |
| 私钥执行的操作 | 签名（Sign） | 解封装（Decapsulate） |
| 公钥执行的操作 | 验签（Verify） | 封装（Encapsulate），输出密文与共享密钥 |
| 参数集与安全类别 | ML-DSA-44（类别 2）、ML-DSA-65（类别 3）、ML-DSA-87（类别 5） | ML-KEM-512（类别 1）、ML-KEM-768（类别 3）、ML-KEM-1024（类别 5） |
| 标准数据长度示例 | ML-DSA-65 公钥 1952 字节，签名 3309 字节 | ML-KEM-768 封装公钥 1184 字节，密文 1088 字节 |
| 量子威胁特征 | 未来可能伪造签名，长期信任根需提前迁移 | 存在“先采集、后破解”风险，长期保密数据需优先迁移 |
| 典型场景 | 固件签名、代码签名、证书签发、TLS 证书认证 | TLS 1.3 混合密钥交换、密钥传输与数字信封 |
| CloudHSM 支持情况 | 已支持，需 hsm2m.medium 与 Client SDK 5.18.0 及以上 | 暂不支持，可使用 AWS KMS 的 ML-KEM 密钥 |

需要注意，ML-KEM 不能像 RSA-OAEP 那样直接加密一段数据。封装操作会生成一个 32 字节的共享密钥和一段封装密文，接收方使用私钥解封装该密文后得到相同的共享密钥。业务需要使用公钥保护数据时，应先通过 ML-KEM 建立共享密钥，再经过 HKDF 等密钥派生函数处理，并使用 AES-GCM 等对称算法加密实际数据。这种设计称为 KEM-DEM（Key Encapsulation Mechanism–Data Encapsulation Mechanism）结构。

综上所述，判断一项业务需要哪一种算法，取决于非对称密钥的用途：使用私钥签名、公钥验签的，迁移目标是 ML-DSA；使用公钥封装共享密钥、私钥解封装的，迁移目标是 ML-KEM。

AES、HMAC 和 KDF 等对称密码或基于哈希函数的机制受量子计算的影响较小，NIST IR 8547 未将其列入此次公钥密码迁移范围，AES-128 仍属于 NIST 认可算法；如果需要满足 CNSA 2.0 等更严格的安全要求，则应使用 AES-256。但对称密钥如果通过 ECDH 或 RSA 建立，密钥建立环节仍需迁移到 ML-KEM。

### 3、CloudHSM 对 PQC 算法的支持

截至 2026 年 12 月，AWS CloudHSM 已在 hsm2m.medium 机型上支持 ML-DSA（Module-Lattice-Based Digital Signature Algorithm，NIST FIPS 204），但尚不支持 ML-KEM。ML-DSA 需要使用 AWS CloudHSM Client SDK 5.18.0 或更高版本，FIPS 模式和非 FIPS 模式集群均可使用。

AWS CloudHSM 支持 ML-DSA-44、ML-DSA-65 和 ML-DSA-87 三个参数集。签名时既可以直接传入原始数据，也可以传入预先计算的 64 字节外部 μ（external μ）值。

## 二、ML-DSA 密钥类型、参数集、与签名方式

### 1、ML-DSA 密钥类型说明

ML-DSA（Module-Lattice-Based Digital Signature Algorithm）由 NIST FIPS 204 定义，是专用的数字签名算法。标准中只规定了密钥对生成、签名和验签三种运算，没有加密、解密、密钥封装或密钥协商运算。因此 ML-DSA 公钥不能用于加密数据，私钥也不能用于解密。这一点与传统算法不同：

- RSA：签名与加密基于同一个陷门置换运算，同一对密钥在数学上既能签名也能加密，因此需要通过 `sign`、`encrypt` 等属性限定用途；
- ECC：签名使用 ECDSA，密钥协商使用 ECDH，二者可以共用同一条曲线，但属于不同的算法；
- 后量子算法：签名与加密拆分为两个独立的标准。ML-DSA（FIPS 204）只负责签名，ML-KEM（Module-Lattice-Based Key-Encapsulation Mechanism，FIPS 203）负责密钥封装，用于替代 RSA 加密和 ECDH 密钥交换。

反映到 CloudHSM 的密钥属性上，ML-DSA 私钥只能开启 `sign` 属性，公钥只能开启 `verify` 属性，`encrypt`、`decrypt`、`wrap`、`unwrap`、`derive` 属性固定为 `false`，用户无法将其设置为 `true`。第四章第 2 节给出了该限制的实测结果。如果业务需要用后量子算法替代 RSA 加密或数字信封等密钥封装场景，应选择 ML-KEM。CloudHSM 目前不支持 ML-KEM，此类需求可以使用 AWS KMS 的 ML-KEM 密钥实现。

明确了 ML-DSA 只用于签名之后，接下来选择参数集。

### 2、参数集的安全强度与选择

FIPS 204 定义了三个参数集，CloudHSM 全部支持。三者的安全强度与算法标识如下：

| 对比 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| NIST 安全类别 | 类别 2 | 类别 3 | 类别 5 |
| 安全强度参照 | 不低于 SHA-256 碰撞搜索 | 不低于 AES-192 密钥搜索 | 不低于 AES-256 密钥搜索 |
| 公钥 OID | 2.16.840.1.101.3.4.3.17 | 2.16.840.1.101.3.4.3.18 | 2.16.840.1.101.3.4.3.19 |

作为对照，ECDSA P-256 的经典安全强度为 128 位，但可被大规模量子计算机运行的 Shor 算法破解，不具备抗量子能力。

ML-DSA-65 在安全强度与签名体积之间较为均衡，适合大多数固件签名与证书签发场景，本文以它为例。如果业务需要满足美国 NSA 的 CNSA 2.0（Commercial National Security Algorithm Suite 2.0）要求，则应选择 ML-DSA-87。参数集越高，密钥与签名的体积越大，下一节对此进行量化对比。

### 3、密钥与签名的文件体积

ML-DSA 三个参数集与传统 ECDSA P-256、ECDSA P-384 算法的尺寸对比如下：

| 对比 | ECDSA P-256 | ECDSA P-384 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- | --- | --- |
| 公钥长度（字节） | 65 | 97 | 1312（约 20 倍） | 1952（约 30 倍） | 2592（约 40 倍） |
| 私钥长度（字节） | 32 | 48 | 2560（80 倍） | 4032（126 倍） | 4896（153 倍） |
| 签名长度（字节） | 64 | 96 | 2420（约 38 倍） | 3309（约 52 倍） | 4627（约 72 倍） |

表中括号内的倍数是 ML-DSA 与 ECDSA P-256 相比的尺寸放大倍数，均按未经 ASN.1 封装的原始长度计算。ECDSA P-256 的公钥为 65 字节的非压缩椭圆曲线点，私钥为 32 字节的标量，签名为 r 与 s 两个 32 字节整数拼接而成的 64 字节；ECDSA P-384 的对应长度分别为 97 字节、48 字节和 96 字节。实际保存为 PEM、SubjectPublicKeyInfo、PKCS#8 或 DER 编码签名文件时，还会增加封装开销，其中 ECDSA DER 签名长度还会随 r、s 整数的最高位而略有变化。

ML-DSA 的私钥长度为 FIPS 204 规定的完整编码格式，也是 CloudHSM 回显中 `key-length-bytes` 显示的长度。由于私钥始终保存在 HSM 内，对业务影响最大的是公钥和签名。以本文选用的 ML-DSA-65 为例，其安全类别以 AES-192 密钥搜索为参照，因此 ECDSA P-384 是经典安全强度更接近的体积参照；ML-DSA-65 的公钥约为 ECDSA P-384 的 20 倍，签名约为 34 倍。若与 ECDSA P-256 比较，其公钥约为 30 倍，签名约为 52 倍。

改用 ML-DSA 后，固件包中携带的签名、设备中预置的验签公钥以及证书链的体积都会相应增大，在设备存储空间或传输带宽受限的场景下需要提前评估。

密钥与签名的体积确定后，下面分析大文件签名的计算方案。

### 4、大文件签名计算方案选择

#### (1) 对大文件做 SHA 摘要的方式不满足 ML-DSA 标准

对小文件做签名时，可以直接把整个文件用 `raw` 模式通过网络传给 CloudHSM，但此时单次签名的数据长度存在上限。本文实测 ML-DSA-65 密钥在 `raw` 模式下最多可以签名 12636 字节的数据，数据达到 12637 字节时，CLI 返回 `An error occurred while signing`，CLI 日志 `/opt/cloudhsm/run/cloudhsm-cli.log` 中记录的固件错误如下：

```shell
ML-DSA Sign operation received firmware error: Input data or parameter is not valid for this operation. Internal error code: 0x00000081
```

该文件大小上限未在官方文档中公布，可能随参数集、SDK 与固件版本变化。因此，对于大文件签名，例如固件升级包这类几十 MB 到几百 MB 的文件，应先对被签名文件做处理，再按合适的方式交给 CloudHSM 处理。

过去用得比较多的是在应用层先计算 SHA-256 摘要的做法，再以 `raw` 模式将整个摘要送进 CloudHSM 做签名，这样得到的签名事实上是对 SHA-256 摘要的签名。验签方在校验时，必须按照预先约定的相同的摘要算法计算摘要。这种方式与标准 ML-DSA 验签流程不兼容，因此不推荐使用。

#### (2) FIPS 204 中定义的两种对大文件签名的方法

FIPS 204 中定义了两种方式，一种是外部 μ（External μ），另一种是 HashML-DSA（预哈希）。External μ 固定使用 SHAKE256；HashML-DSA 的预哈希函数可以是 SHA-256、SHA-512、SHAKE128 等多种。

SHAKE256 是 NIST 在 FIPS 202 标准（2015 年）中定义的一种可扩展输出函数（XOF，全称 Extendable-Output Function），属于 SHA-3 家族，底层采用 Keccak 海绵结构（Sponge Construction）。SHAKE256 的输出长度由调用方指定，可以是 32 字节、64 字节，也可以是任意更长的字节流。输出 64 字节就是 512 位（64 × 8 = 512），因此 FIPS 204 规定的 64 字节输出已经满足强度要求。

预哈希变体 HashML-DSA 可使用不同的域分隔符，但 CloudHSM 目前不支持，此外 RFC 9881 标准也禁止在 X.509 证书中使用 HashML-DSA。因此，目前在 CloudHSM 上完成 ML-DSA 签名时，必须选择 external mu 算法，并严格遵循 CloudHSM 的计算要求。

汇总处理文件做法如下：

| 对比 | raw 直接签名 | external mu | 应用层先哈希再签名 |
| --- | --- | --- | --- |
| 传给 CloudHSM 的数据 | 完整文件 | 64 字节的 μ | 文件的 SHA-256 等摘要 |
| 文件大小限制 | 本文实测 12636 字节 | 无 | 无 |
| 签名对象 | 文件本身 | 文件本身 | 摘要值，而非文件本身 |
| 验签方式 | 标准 ML-DSA 验签 | 与 raw 相同 | 须按私有约定先计算摘要 |
| 适用场景 | 几 KB 的小数据 | 大文件的独立签名文件 | 不推荐 |

#### (3) 使用 OpenSSL 计算使用 SHAKE256 的 external-mu 模式

> 注意：Ubuntu 22.04 自带的 OpenSSL 3.0 版本支持计算 SHAKE256 的 external-mu，因此本步骤不需要高版本 OpenSSL。

`external-mu` 模式的依据来自 FIPS 204 中 ML-DSA 签名算法的内部结构。签名运算的第一步是将公钥和消息压缩为一个 64 字节的消息代表值 μ（mu），后续步骤只有 μ 与私钥共同参与运算，计算公式如下：

```shell
tr = SHAKE256(公钥, 64 字节)
M' = 0x00 || 上下文长度 || 上下文 || 消息
μ  = SHAKE256(tr || M', 64 字节)
```

其中 `0x00` 是纯 ML-DSA 模式的域分隔符，上下文（context）默认为空，此时上下文长度也为 `0x00`。计算 μ 只需要公钥，不涉及私钥，因此可以放在 CloudHSM 之外完成，CloudHSM 只接收 64 字节的 μ 并完成剩余的签名运算。这样生成的签名与 `raw` 模式对完整文件生成的签名属于同一种标准 ML-DSA 签名。验签方按标准 ML-DSA 算法对完整文件验签即可，不需要知道签名方使用了 `external-mu`。

计算方式如下：

```shell
{
    openssl asn1parse -inform PEM -in cli-ml-dsa-65-public.pem -strparse 17 -noout -out - 2>/dev/null |
    openssl dgst -shake256 -xoflen 64 -binary
    printf '\000\000'
    cat firmware.bin
} | openssl dgst -shake256 -xoflen 64 -binary > firmware.mu

ls -l firmware.mu
base64 -w0 firmware.mu; echo
```

上述命令按照前文公式依次完成以下工作：

- `openssl asn1parse -strparse 17` 从 PEM 公钥中取出 1952 字节的原始公钥。偏移量 17 即第四章第 3 节 `asn1parse` 回显中 BIT STRING 所在的位置，ML-DSA-44、ML-DSA-65、ML-DSA-87 三个参数集的公钥文件中该偏移量相同；
- 第一个 `openssl dgst -shake256 -xoflen 64` 计算公钥的 64 字节哈希值 tr；
- `printf '\000\000'` 输出域分隔符 `0x00` 和上下文长度 `0x00`，表示纯 ML-DSA 模式且上下文为空。签名方与验签方使用的上下文必须一致；
- `cat firmware.bin` 以流式方式读入文件，不会把 300 MB 文件整体加载到内存；
- 最后一个 `openssl dgst -shake256 -xoflen 64` 对以上拼接结果计算 64 字节的 μ。

以上例子中，生成的 external mu 文件是二进制格式，但为了方便在命令行上打印查看，最后一步用 base64 编码输出查看，但文件依然保持二进制格式。

至此，ML-DSA 的基础知识已经介绍完毕，下面转向基础环境说明。

## 三、基础环境说明

### 1、基础软件说明

为构建应用系统，环境需求如下：

- 使用最新 JDK 25.0.5 以上版本，其网络库内置了 TLS 1.3 和 PQC 算法支持，在连接 AWS 服务 API 时会自动启用 PQC 算法；具体发行版可以是 OpenJDK，也可以是 Amazon 的 JDK 发行版 Corretto；
- 使用 CloudHSM CLI 5.18.1 版本或更高；
- 使用 CloudHSM JCE Provider SDK 5.18.1 版本或更高，并采用静态打包，将 SDK 打包到 Jar 中；
- 最新版 Maven 构建。

### 2、OpenSSL 库版本说明

本文的测试环境为 Ubuntu 22.04 LTS，包含的是旧版本的 OpenSSL 3.0 版本。OpenSSL 从 3.5.0 版本开始内置 ML-DSA 算法，而各版本 Ubuntu 操作系统自带的 OpenSSL 版本如下：

| Ubuntu 版本 | 代号 | 系统自带 OpenSSL 版本 | 是否内置支持 ML-DSA |
| --- | --- | --- | --- |
| 22.04 LTS | jammy | 3.0.2 | 否 |
| 24.04 LTS | noble | 3.0.13 | 否 |
| 25.04 | plucky | 3.4.1 | 否 |
| 25.10 | questing | 3.5.3 | 是 |
| 26.04 LTS | resolute | 3.5.5 | 是 |

Ubuntu LTS 版本在生命周期内只向 OpenSSL 实施安全补丁，不会升级大版本，因此 Ubuntu 22.04 与 24.04 无法通过 `apt` 升级 OpenSSL 获得支持 ML-DSA 的 OpenSSL。虽然如此，本文生成 ML-DSA 密钥并签名是不需要升级 OpenSSL 的。系统自带的 OpenSSL 3.0 虽然无法解析 ML-DSA 公钥和证书，但不影响 CloudHSM CLI 和 SDK 生成密钥和签名：CloudHSM CLI 与 JCE Provider SDK 的 ML-DSA 运算都在 HSM 内完成，客户端程序也不链接系统的 OpenSSL 库。执行如下命令查看 CloudHSM CLI 的动态库依赖：

```shell
ldd /opt/cloudhsm/bin/cloudhsm-cli
```

返回结果如下：

```shell
	linux-vdso.so.1 (0x00007ffff9390000)
	libgcc_s.so.1 => /lib/x86_64-linux-gnu/libgcc_s.so.1 (0x0000793cdb60c000)
	libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x0000793cd9719000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x0000793cd9400000)
	/lib64/ld-linux-x86-64.so.2 (0x0000793cdb637000)
```

可以看到，CloudHSM CLI 只依赖 C 运行库，不依赖 `libssl` 与 `libcrypto`。JCE Provider SDK 5.18.1 的 Jar 包内置的本地库 `native/libcloudhsm_jce.so` 同样不依赖这两个库。

所以，关于 OpenSSL 版本的结论是：

- 系统自带 OpenSSL 的版本不影响使用 CloudHSM 生成密钥、使用 CloudHSM 做签名；
- 如果希望不调用 CloudHSM，而是在加密机之外的应用代码中用 OpenSSL 库解析 ML-DSA 公钥、用 OpenSSL 库 + 公钥进行验签，那么此时才需要最新 OpenSSL 3.5以上版本。

针对第二个场景，可不替换本机 OpenSSL 库，而是独立安装一个OpenSSL 3.5 版本，采用从源代码做编译并安装到 `/opt` 下的独立目录，这样不会覆盖系统自带的库。此外，也可以用容器方式，在本机启动一个 Ubuntu 26.04 容器，在其中运行 OpenSSL 软件库。

### 3、JDK 版本说明

调用 CloudHSM 有两层问题需要解决：

- Java 应用程序如何连接 AWS 服务的 API（如 KMS、S3），这个 TLS 连接是否支持 PQC 算法；
- 在 CloudHSM 加密机内如何生成 ML-DSA 密钥并签名。

需要区分的是，JDK 的版本是否内置后量子 TLS（PQ-TLS），影响的是应用通过 JSSE 连接到 AWS 服务 API 端点时发起或接收的 TLS 连接，这是一个网络通道需求；JCE Provider 与 HSM 之间的数据通道由 SDK 本地库自行建立，不经过 JSSE，与 JDK 版本无关。第二点是 CloudHSM 上的 ML-DSA 运算在 CloudHSM 内完成，并不依赖当前 JDK 是否支持 PQC 算法。所以二者是两个独立问题。虽然如此，第二点，JDK 的版本也有最低要求，CloudHSM JCE Provider SDK 5.18 系列要求的最低版本是 JDK 17。

如果选择 JDK 17 版本的话，由于内置的 JSSE 网络库是不支持 PQC 算法的，因此连接 AWS 服务 API 时无法使用 PQ-TLS，存在“先截获、后解密”的风险。此时可以使用 AWS SDK for Java 2.x 的 AWS CRT HTTP 客户端（2.35.11 及以上版本默认启用 PQ-TLS），这样建立 TLS 的过程不再由 JDK 17 的 JSSE 负责，而是改由 AWS CRT 实现。此时的集成工作更加麻烦，只添加 pom.xml 依赖不会改变 AWS SDK 的行为，而是代码里要用 `AwsCrtAsyncHttpClient.builder().build()` 构建 HTTP 客户端，并传给 KMS、S3 等服务客户端的 `.httpClient(...)`，才能使网络连接满足 PQC 算法要求。这一个步骤会带来显著的应用程序改造需求。所以选择支持 PQC 的 JDK 版本意味着更少的改动。

此外，选择 JDK 版本的另一个考量点是长期支持（Long-Term Support，LTS）版本。OpenJDK 项目本身不对某个版本承诺长期维护，LTS 是 Oracle、Amazon、Red Hat 等发行方提供的支持承诺，各发行方均将 8、11、17、21、25 作为 LTS 版本，自 17 起按每两年一个 LTS 的节奏发布。Amazon Corretto 的 LTS 版本按季度提供性能与安全更新，并在季度周期之外发布紧急安全修复。所以选择 JDK 版本不能光考虑 PQC 支持，也要考虑 LTS 长周期支持。

综上所述，确认最低 JDK 版本的刚需是来自 JCE Provider SDK 5.18 系列要求的 JDK 17。在不改动网络连接代码的情况下，强烈推荐选择高版本 JDK 25（OpenJDK 25.0.5）版本，内置了最新 TLS 库，满足以 TLS 1.3 和 PQC 算法连接到 AWS API。否则只选择最低 JDK 17 的话，还需要引入 AWS CRT 并改动网络连接池，工作量较大，因此不推荐 JDK 17版本。

综合对比如下：

| JDK 版本 | 现有 JDK 8 应用代码是否需要改造 | 满足 JCE Provider SDK 最低版本要求 | JDK 自身 JSSE PQC 支持 | 需要额外使用 AWS CRT改动网络栈 | 推荐 |
| --- | --- | --- | --- | --- | --- |
| 8或11 | 不用改造 | 否 | 否 | N/A |  |
| 17或21 | 需要改造 | 是 | 否 | 是 | |
| 25.0.5 | 需要改造 | 是 | 是 | 否 | 最佳推荐 |

基础环境介绍完毕，现在开始跑代码。

## 四、使用 CloudHSM CLI 生成 ML-DSA 密钥并做签名和校验

### 1、集群初始化和连接

假设已经创建好 CloudHSM，并完成了设备激活，同时创建了用于操作密钥的普通权限用户 `user01`。现在以 `user01` 身份登录。

ML-DSA 密钥只能在 hsm2m.medium 机型的集群上生成，CloudHSM CLI 的版本须为 5.18.0 或更高。执行如下命令确认 CLI 版本与 HSM 工作模式：

```shell
/opt/cloudhsm/bin/cloudhsm-cli --version
/opt/cloudhsm/bin/cloudhsm-cli cluster hsm-info
```

返回结果如下：

```shell
cloudhsm-cli 5.18.1
{
  "error_code": 0,
  "data": {
    "hsms": [
      {
        "vendor": "Marvell Semiconductors, Inc.",
        "model": "LS2",
        "serial-number": "B.0RCN2437B06532",
        "hardware-version-major": "B",
        "hardware-version-minor": "0",
        "firmware-version-major": "10",
        "firmware-version-minor": "23",
        "firmware-build-number": "0606",
        "firmware-id": "MARVELL-LS2-FW-10.23-0606",
        "fips-state": "0 [non-FIPS mode with single factor authentication]"
      }
    ]
  }
}
```

本文测试集群为非 FIPS 模式。根据 AWS 官方文档，自 2026 年 9 月 1 日起，hsm2m.medium 的 FIPS 模式集群同样可以使用 ML-DSA，因此以下命令在两种模式下相同。

如果当前集群只有一个 HSM 节点（测试环境常见），需要先禁用密钥可用性检查，否则后续操作密钥时会报告 `Cannot perform the requested key operation as the key must be available on at least 2 HSMs`。执行如下命令：

```shell
sudo /opt/cloudhsm/bin/configure-cli --disable-key-availability-check
```

注意：生产集群应在不同可用区部署至少两个 HSM，并保持该检查处于启用状态。该检查用于确认密钥已同步到至少两个 HSM，关闭后如果唯一持有密钥的 HSM 发生故障，尚未进入集群备份的密钥将无法恢复。

执行如下命令进入 CloudHSM CLI 交互模式，并以 Crypto User 角色登录：

```shell
/opt/cloudhsm/bin/cloudhsm-cli interactive
login --username user01 --role crypto-user
```

输入 `user01` 的密码后，返回结果如下：

```shell
aws-cloudhsm > login --username user01 --role crypto-user
Enter password:
{
  "error_code": 0,
  "data": {
    "username": "user01",
    "role": "crypto-user"
  }
}
```

以上完成了 CLI 与集群的连接和登录。接下来生成密钥。

### 2、生成 ML-DSA 密钥

本节按照第二章第 2 节的分析选用 ML-DSA-65 参数集。执行如下命令创建密钥，并将私钥留在 CloudHSM，公钥下载到运行 CloudHSM CLI 的环境上。

```shell
key generate-asymmetric-pair ml-dsa \
    --mldsa-algorithm ML-DSA-65 \
    --public-label cli-ml-dsa-65-public \
    --private-label cli-ml-dsa-65-private \
    --public-attributes verify=true \
    --private-attributes sign=true extractable=false
```

各参数的含义如下：

- `--mldsa-algorithm`：指定参数集，可选值为 `ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`；
- `--public-label` 与 `--private-label`：公钥与私钥的标签，后续导出公钥、签名和验签时通过标签检索密钥；
- `--public-attributes verify=true`：允许公钥用于验签。该属性默认为 `false`；
- `--private-attributes sign=true`：允许私钥用于签名。该属性默认为 `false`，不显式设置时生成的私钥无法签名；
- `--private-attributes extractable=false`：禁止私钥以封装（Wrap）方式导出 HSM。该属性默认为 `true`，设置为 `false` 后不能再改回 `true`。

返回结果如下：

```json
{
  "error_code": 0,
  "data": {
    "public_key": {
      "key-reference": "0x0000000000002e2d",
      "key-info": {
        "key-owners": [
          {
            "username": "user01",
            "key-coverage": "full"
          }
        ],
        "shared-users": [],
        "key-quorum-values": {
          "manage-key-quorum-value": 0,
          "use-key-quorum-value": 0
        },
        "cluster-coverage": "full"
      },
      "attributes": {
        "key-type": "ml-dsa",
        "label": "cli-ml-dsa-65-public",
        "id": "0x",
        "check-value": "0x6f00d3",
        "class": "public-key",
        "encrypt": false,
        "decrypt": false,
        "token": true,
        "always-sensitive": false,
        "derive": false,
        "destroyable": true,
        "extractable": true,
        "local": true,
        "modifiable": true,
        "never-extractable": false,
        "private": true,
        "mldsa-algorithm": "ML-DSA-65",
        "sensitive": false,
        "sign": false,
        "trusted": false,
        "unwrap": false,
        "verify": true,
        "wrap": false,
        "wrap-with-trusted": false,
        "key-length-bytes": 1952
      }
    },
    "private_key": {
      "key-reference": "0x0000000000001cfa",
      "key-info": {
        "key-owners": [
          {
            "username": "user01",
            "key-coverage": "full"
          }
        ],
        "shared-users": [],
        "key-quorum-values": {
          "manage-key-quorum-value": 0,
          "use-key-quorum-value": 0
        },
        "cluster-coverage": "full"
      },
      "attributes": {
        "key-type": "ml-dsa",
        "label": "cli-ml-dsa-65-private",
        "id": "0x",
        "check-value": "0x6f00d3",
        "class": "private-key",
        "encrypt": false,
        "decrypt": false,
        "token": true,
        "always-sensitive": true,
        "derive": false,
        "destroyable": true,
        "extractable": false,
        "local": true,
        "modifiable": true,
        "never-extractable": true,
        "private": true,
        "mldsa-algorithm": "ML-DSA-65",
        "sensitive": true,
        "sign": true,
        "trusted": false,
        "unwrap": false,
        "verify": false,
        "wrap": false,
        "wrap-with-trusted": false,
        "key-length-bytes": 4032
      }
    }
  }
}
```

从返回结果可以确认以下几点：

- 公钥长度 `key-length-bytes` 为 1952 字节，私钥为 4032 字节，与 ML-DSA-65 的规格一致；
- 公钥与私钥的 `check-value` 相同（`0x6f00d3`），说明二者属于同一个密钥对；
- 私钥的 `local` 为 `true`，表示私钥在 HSM 内部生成；`sensitive` 与 `never-extractable` 均为 `true`，表示私钥明文从未离开 HSM，也不能被封装导出；
- `key-reference` 是密钥在集群内的句柄，后续命令既可以用标签检索，也可以用 `key-reference=0x0000000000001cfa` 这种方式直接引用；
- 公钥与私钥的 `encrypt`、`decrypt`、`wrap`、`unwrap`、`derive` 属性均为 `false`，私钥只有 `sign` 为 `true`，公钥只有 `verify` 为 `true`。

上述加密类属性为 `false` 的原因见第二章第 1 节。CloudHSM 在生成 ML-DSA 密钥时会拒绝设置这些属性，下面以会话密钥方式进行验证（`--session` 参数生成的密钥仅存在于当前会话，会话结束即销毁，不会残留在 HSM 中），执行如下命令：

```shell
key generate-asymmetric-pair ml-dsa \
    --session \
    --mldsa-algorithm ML-DSA-44 \
    --public-label t-pub \
    --private-label t-priv \
    --public-attributes encrypt=true \
    --private-attributes decrypt=true
```

返回结果如下：

```json
{
  "error_code": 1,
  "data": "Attribute encrypt cannot be set to the value true by the user for this operation"
}
```

将公钥属性改为 `wrap=true` 时，返回错误同样为 `Attribute wrap cannot be set to the value true by the user for this operation`。由此可见，这些属性为 `false` 并非需要手工调整的默认值，而是算法决定的固定取值。

注意：CloudHSM 不支持导入 ML-DSA 私钥，且本例中私钥已设置为不可导出，因此该私钥唯一的恢复途径是 CloudHSM 集群备份。执行 `key delete` 删除私钥前，务必确认没有业务仍在使用该密钥，并确认备份保留策略符合要求，否则用该私钥签名的固件或证书将无法再由同一密钥续签。

密钥对生成后，私钥始终留在 HSM 内，下面将公钥下载到本地。

### 3、下载密钥到运行 CLI 的本地并校验算法

CloudHSM CLI 的 `key generate-file` 命令在目标为公钥时，导出标准 PEM 格式的公钥；在目标为私钥时，只导出指向 HSM 内私钥的引用文件，不包含私钥材料。在交互模式下执行如下命令：

```shell
key generate-file \
    --encoding pem \
    --path cli-ml-dsa-65-public.pem \
    --filter attr.label=cli-ml-dsa-65-public attr.class=public-key
```

返回结果如下：

```json
{
  "error_code": 0,
  "data": {
    "message": "Successfully generated key file"
  }
}
```

公钥文件生成在启动 CloudHSM CLI 时所在的目录。执行 `quit` 退出交互模式，然后执行如下命令查看公钥文件：

```shell
head -3 cli-ml-dsa-65-public.pem
wc -c cli-ml-dsa-65-public.pem
```

返回结果如下：

```shell
-----BEGIN PUBLIC KEY-----
MIIHsjALBglghkgBZQMEAxIDggehAMMOlM1SUuWMrFBAbDmXGF3EHBzYBZVw2aZ9
SdbVboL728lbVZy1/nYIQDCrH0+00BdvFH22FiUyEIAXA7ME/Q7auWrEcasd1hVa
2726 cli-ml-dsa-65-public.pem
```

该文件共 44 行，大小为 2726 字节，而同等用途的 ECDSA P-256 公钥 PEM 文件只有约 180 字节。执行如下命令解析其 ASN.1 结构：

```shell
openssl asn1parse -in cli-ml-dsa-65-public.pem
```

返回结果如下：

```shell
    0:d=0  hl=4 l=1970 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :2.16.840.1.101.3.4.3.18
   17:d=1  hl=4 l=1953 prim: BIT STRING        
```

该文件是 RFC 9881 定义的标准 SubjectPublicKeyInfo 结构。其中算法 OID `2.16.840.1.101.3.4.3.18` 即 `id-ml-dsa-65`，算法标识中没有参数字段；BIT STRING 长度为 1953 字节，由 1 字节的未使用位计数和 1952 字节的公钥组成。因此该公钥可以直接交给其他支持 ML-DSA 的密码库使用，例如设备端验签程序，或用于签发证书的 CA 程序。

本文测试环境为 Ubuntu 22.04，系统自带的 OpenSSL 3.0.2 只能解析上述 ASN.1 结构，无法识别 ML-DSA 算法，执行 `openssl pkey -pubin -in cli-ml-dsa-65-public.pem -text` 会报告 `unsupported` 错误。OpenSSL 从 3.5.0 版本开始内置 ML-DSA，如需在 CloudHSM 之外用 OpenSSL 查看公钥或验签，需要使用 3.5.0 及以上版本。

公钥格式和算法确认无误后，接下来进行签名测试。

### 4、对数据文件做签名测试、并使用 CloudHSM CLI 验签

本节验证该密钥对可以正常签名和验签。为了便于在 Shell 中处理签名结果，这里改用 CloudHSM CLI 的单命令模式，通过环境变量 `CLOUDHSM_ROLE` 和 `CLOUDHSM_PIN` 传入登录信息。执行如下命令：

```shell
export CLOUDHSM_ROLE=crypto-user
export CLOUDHSM_PIN=user01:<user01-password>

echo -n "hello ml-dsa" > data.txt

/opt/cloudhsm/bin/cloudhsm-cli crypto sign ml-dsa \
    --key-filter attr.label=cli-ml-dsa-65-private attr.class=private-key \
    --data-type raw \
    --hash-function shake256 \
    --data-path data.txt \
    | jq -r '.data.signature' | base64 -d > data.sig

ls -l data.sig
```

返回结果如下：

```shell
-rw-rw-r-- 1 ubuntu ubuntu 3309 Dec 11 13:01 data.sig
```

`crypto sign ml-dsa` 命令在 JSON 回显的 `data.signature` 字段中以 Base64 编码返回签名值，上述命令将其解码为二进制文件。签名长度为 3309 字节，与 ML-DSA-65 的规格一致。参数 `--data-type raw` 表示由 HSM 对原始消息完成完整的 ML-DSA 签名运算；参数 `--hash-function` 目前只能取 `shake256`，这是 ML-DSA 算法内部使用的哈希函数，并非 HashML-DSA 模式。`raw` 模式需要把整个文件传给 HSM，只适用于几 KB 的小文件，大体积文件的处理方法见本章第 5 节。

使用 HSM 中的公钥验签，执行如下命令：

```shell
/opt/cloudhsm/bin/cloudhsm-cli crypto verify ml-dsa \
    --key-filter attr.label=cli-ml-dsa-65-public attr.class=public-key \
    --data-type raw \
    --hash-function shake256 \
    --data-path data.txt \
    --signature-path data.sig
```

返回结果如下：

```json
{
  "error_code": 0,
  "data": {
    "message": "Signature verified successfully"
  }
}
```

作为对照，将原始数据修改一个字符后再次验签，执行如下命令：

```shell
echo -n "hello ml-dsb" > bad.txt

/opt/cloudhsm/bin/cloudhsm-cli crypto verify ml-dsa \
    --key-filter attr.label=cli-ml-dsa-65-public attr.class=public-key \
    --data-type raw \
    --hash-function shake256 \
    --data-path bad.txt \
    --signature-path data.sig
```

返回结果如下：

```json
{
  "error_code": 1,
  "data": "The supplied signature is invalid."
}
```

数据被篡改后验签失败，说明该 ML-DSA 密钥对工作正常。注意：环境变量 `CLOUDHSM_PIN` 中保存着 Crypto User 的明文密码，测试完成后应执行 `unset CLOUDHSM_PIN` 清除，生产环境不要将密码写入 Shell 历史记录或脚本文件，应改由 AWS Secrets Manager 等密钥管理服务注入。

小文件的签名验签测试完成，下面介绍大体积文件的签名方法。

### 5、对大体积文件做签名、并使用 CloudHSM CLI 验签

#### (1) 对大文件计算 SHAKE256 获得 external-mu

首先生成一个 300 MB 的测试文件，模拟固件升级包。执行如下命令：

```shell
head -c 300M /dev/urandom > firmware.bin
ls -lh firmware.bin
```

返回结果如下：

```shell
-rw-rw-r-- 1 ubuntu ubuntu 300M Dec 11 13:47 firmware.bin
```

接下来在 CloudHSM 之外使用 OpenSSL 库计算 μ（本算法只需 Ubuntu 22.04 自带 OpenSSL 3.0 版本即可）。该步骤需要使用本章第 3 节从 CloudHSM 中导出的 ML-DSA 的公钥文件，文件名是 `cli-ml-dsa-65-public.pem`。构建如下命令：

```shell
{
    openssl asn1parse -inform PEM -in cli-ml-dsa-65-public.pem -strparse 17 -noout -out - 2>/dev/null |
    openssl dgst -shake256 -xoflen 64 -binary
    printf '\000\000'
    cat firmware.bin
} | openssl dgst -shake256 -xoflen 64 -binary > firmware.mu

ls -l firmware.mu
base64 -w0 firmware.mu; echo
```

返回结果如下：

```shell
-rw-rw-r-- 1 ubuntu ubuntu 64 Dec 11 13:47 firmware.mu
2LhraDrAX4n5QyCXMTzS0COwVfVouS9XrmCRAVZMqf9ZP5/53EYUahwN4x8I242WTz9gjQjlFnWZldWqnyyEEQ==
```

> 无论原始文件多大，计算结果 μ 都只有 64 字节。这一步只用到 SHAKE256 哈希和 ASN.1 解析，不涉及 ML-DSA 算法本身，因此 Ubuntu 22.04 自带的 OpenSSL 3.0.2 即可完成，不需要升级 OpenSSL。

#### (2) 生成签名

然后将 μ 交给 CloudHSM 签名，参数 `--data-type` 指定 `external-mu`。执行如下命令：

```shell
/opt/cloudhsm/bin/cloudhsm-cli crypto sign ml-dsa \
    --key-filter attr.label=cli-ml-dsa-65-private attr.class=private-key \
    --data-type external-mu \
    --hash-function shake256 \
    --data-path firmware.mu \
    | jq -r '.data.signature' | base64 -d > firmware.sig

ls -l firmware.sig
```

返回结果如下：

```shell
-rw-rw-r-- 1 ubuntu ubuntu 3309 Dec 11 13:47 firmware.sig
```

签名长度为 3309 字节，与文件大小无关。注意以上例子中，`--data-path` 参数是读取二进制格式的 μ 文件；如果之前转换了 Base64 编码，那么这里需要改用 `--data` 参数传入 Base64 编码，二者效果相同。

签名生成后，接下来使用 CloudHSM CLI 校验签名。

#### (3) 使用 CloudHSM CLI 校验签名

在 CloudHSM 侧验签时，同样传入 μ，执行如下命令：

```shell
/opt/cloudhsm/bin/cloudhsm-cli crypto verify ml-dsa \
    --key-filter attr.label=cli-ml-dsa-65-public attr.class=public-key \
    --data-type external-mu \
    --hash-function shake256 \
    --data-path firmware.mu \
    --signature-path firmware.sig
```

返回结果如下：

```json
{
  "error_code": 0,
  "data": {
    "message": "Signature verified successfully"
  }
}
```

作为对照，将文件第 150 MB 处的一个字节改写后，按相同方法重新计算 μ 并验签。执行如下命令：

```shell
cp firmware.bin firmware-bad.bin
printf '\001' | dd of=firmware-bad.bin bs=1 seek=157286400 conv=notrunc 2>/dev/null

{
    openssl asn1parse -inform PEM -in cli-ml-dsa-65-public.pem -strparse 17 -noout -out - 2>/dev/null |
    openssl dgst -shake256 -xoflen 64 -binary
    printf '\000\000'
    cat firmware-bad.bin
} | openssl dgst -shake256 -xoflen 64 -binary > firmware-bad.mu

/opt/cloudhsm/bin/cloudhsm-cli crypto verify ml-dsa \
    --key-filter attr.label=cli-ml-dsa-65-public attr.class=public-key \
    --data-type external-mu \
    --hash-function shake256 \
    --data-path firmware-bad.mu \
    --signature-path firmware.sig
```

返回结果如下：

```json
{
  "error_code": 1,
  "data": "The supplied signature is invalid."
}
```

CloudHSM 侧验签确认了签名与 μ 的对应关系，下面再用 CloudHSM 之外的标准实现进行校验。

### 6、离线环境使用 OpenSSL（要求 3.5.0 以上版本）基于公钥做验签（模拟设备本地不连接 CloudHSM）

以上例子对小体积数据文件（raw模式传入）、大体积数据文件（external mu 模式计算 SHAKE256）的验签都是采用的 CloudHSM CLI 来连接加密机做验签。ML-DSA 标准也允许不通过加密机，只在 OpenSSL 层面基于公钥做验签。这类需求因为设备端或第三方验签程序通常是终端设备，位于外部的网络环境、甚至是离线断网的环境，由此就不能连接到 CloudHSM 核心应用。因此这种场景校验时，需要由高版本的 OpenSSL 来完成，要求版本为 3.5.0 及以上，即可在本地完成离线校验。

本文前边所有实验运行环境是在 Ubuntu 22.04 的操作系统中，前文介绍过不方便升级本机 OpenSSL，因此选择在本机操作系统上，临时启动一个容器环境，容器镜像是 Ubuntu 26.04 系统，此镜像中系统自带的 OpenSSL 是 3.5.5 版本，满足对 ML-DSA 模式验签。

注意：使用 OpenSSL 对 ML-DSA 验签时，不需要手工计算 μ，OpenSSL 会按标准流程在内部完成。

执行如下命令：

```shell
docker run --rm -v "$PWD":/work -w /work ubuntu:26.04 bash -c "
    apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssl >/dev/null 2>&1
    openssl version
    # 未改动的原始文件
    openssl pkeyutl -verify -pubin -inkey cli-ml-dsa-65-public.pem -rawin -in firmware.bin -sigfile firmware.sig
    # 前一个实验改动过一个字节的文件
    openssl pkeyutl -verify -pubin -inkey cli-ml-dsa-65-public.pem -rawin -in firmware-bad.bin -sigfile firmware.sig"
```

返回结果如下：

```shell
OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026) # 验证 OpenSSL 版本
Signature Verified Successfully # 原始文件校验成功
Signature Verification Failure  # 改动过一个字节的文件校验失败
4007FA31B0770000:error:030000EA:digital envelope routines:EVP_DigestVerify:provider signature failure:../crypto/evp/m_sigver.c:779:ML-DSA-65 digest_verify:
```

OpenSSL 3.5.5 对原始文件验签成功，对篡改后的文件验签失败。结果符合预期。

以上过程表现出 CloudHSM 以 `external-mu` 方式对大尺寸文件生成的签名，也就是对完整文件的标准 ML-DSA 签名，设备端只需预置 ML-DSA 公钥 + 高版本 OpenSSL 库，即可完成验签。

综上所述，以上动手实验用容器方式启动 Ubuntu 26.04 的方法，适合研发环境和测试环境。在生产环境中，如果整个应用系统生态中操作系统自带的 OpenSSL 版本低，为了用 OpenSSL 做验签，建议独立编译安装一个 OpenSSL 到自定义目录，而不要覆盖操作系统自带 OpenSSL 版本，以免整个 OS 出现问题。

下个章节介绍使用 Java 代码通过 JCE Provider SDK 生成 ML-DSA 密钥。

## 五、使用 Java 代码通过 JCE Provider SDK 生成 ML-DSA 密钥并做签名和校验

### 1、构建环境与项目结构

> 本节涉及的文件：仓库根目录下的 `pom.xml`。

本章使用 Java 代码通过 CloudHSM JCE Provider SDK 5 完成与第四章相同的流程。构建与运行环境采用第三章推荐的 Amazon Corretto 25 与 Maven。执行如下命令确认版本：

```shell
java -version
mvn -v
```

返回结果如下：

```shell
openjdk version "25.0.5.1" 2026-11-17 LTS
OpenJDK Runtime Environment Corretto-25.0.5.1.2 (build 25.0.5.1+2-LTS)
OpenJDK 64-Bit Server VM Corretto-25.0.5.1.2 (build 25.0.5.1+2-LTS, mixed mode, sharing)
Apache Maven 3.9.16 (2bdd9fddda4b155ebf8000e807eb73fd829a51d5)
Maven home: /opt/maven
Java version: 25.0.5.1, vendor: Amazon.com Inc., runtime: /usr/lib/jvm/java-25-amazon-corretto
```

项目结构如下，全部 Java 源文件位于 `src/main/java/com/example/cloudhsm/mldsa/` 目录：

```shell
cloudhsm-pqc-ml-dsa
├── pom.xml
└── src/main/java/com/example/cloudhsm/mldsa
    ├── MlDsaDemo.java          # 命令行入口，解析子命令与参数
    ├── CloudHsmMlDsa.java      # 调用 JCE Provider：初始化与登录、生成密钥、检索密钥、导出公钥、签名与验签
    ├── ExternalMu.java         # 使用 JDK 内置的 SHAKE256 计算 external mu，不连接 CloudHSM
    ├── OfflineVerifier.java    # 使用 JDK 内置的 ML-DSA 实现离线验签，不连接 CloudHSM
    └── Pem.java                # 读写 PEM 格式的公钥文件
```

构建产物是一个可执行 Jar 包，通过子命令完成各个步骤。各子命令与第四章 CloudHSM CLI 操作的对应关系如下：

| Java 子命令 | 对应的第四章操作 | 是否连接 CloudHSM |
| --- | --- | --- |
| `genkey` | `key generate-asymmetric-pair ml-dsa` | 是 |
| `export-pubkey` | `key generate-file --encoding pem` | 是 |
| `sign`、`verify` | `crypto sign ml-dsa`、`crypto verify ml-dsa`，参数 `--data-type raw` | 是 |
| `compute-mu` | 第二章第 4 节使用 OpenSSL 计算 μ 的命令 | 否 |
| `sign-mu`、`verify-mu` | `crypto sign ml-dsa`、`crypto verify ml-dsa`，参数 `--data-type external-mu` | 是 |
| `offline-verify` | 第四章第 6 节使用 OpenSSL 3.5 离线验签 | 否 |

`pom.xml` 中与构建相关的配置有以下几处：

- `maven.compiler.release` 设置为 `25`，按 JDK 25 编译；
- `maven-install-plugin` 在 `validate` 阶段把 `/opt/cloudhsm/java/cloudhsm-jce-5.18.1.jar` 安装到本地 Maven 仓库，坐标为 `com.amazonaws:cloudhsm-jce:5.18.1`，作用等同于手工执行 `mvn install:install-file`。升级 SDK 时只需修改属性 `cloudhsm.version`；
- `maven-shade-plugin` 将 SDK 的 Java 类与本地库一并打包进同一个 Jar，即第三章所述的静态打包。打包时需要剔除 SDK Jar 自带的签名文件 `META-INF/*.SF`、`META-INF/*.RSA`，否则合并后的 Jar 会因签名不匹配而无法加载；
- 清单文件中加入 `Enable-Native-Access: ALL-UNNAMED`，消除 JDK 25 对 SDK 调用 `System.load` 加载本地库输出的受限方法告警（JEP 472）。

构建前需要确认本机已安装 JCE Provider SDK 的 deb 包 `cloudhsm-jce`，并且 `/opt/cloudhsm/java/` 下存在与 `cloudhsm.version` 一致的 Jar 包。在全新的开发机上，首次构建必须先单独执行一次 `mvn validate`，再执行 `mvn clean package`。原因是 Maven 会在执行插件之前先解析依赖，而 Maven 中央仓库不提供 `cloudhsm-jce`，直接执行 `mvn clean package` 会因找不到该依赖而失败。升级 SDK 版本后同样需要先执行一次 `mvn validate`。在仓库目录下执行如下命令安装 SDK：

```shell
mvn -B validate | grep -E "Installing|BUILD"
```

返回结果如下：

```shell
[INFO] Installing /opt/cloudhsm/java/cloudhsm-jce-5.18.1.jar to /home/ubuntu/.m2/repository/com/amazonaws/cloudhsm-jce/5.18.1/cloudhsm-jce-5.18.1.jar
[INFO] Installing /tmp/mvninstall491229072898652156.pom to /home/ubuntu/.m2/repository/com/amazonaws/cloudhsm-jce/5.18.1/cloudhsm-jce-5.18.1.pom
[INFO] BUILD SUCCESS
```

然后执行如下命令进行构建：

```shell
mvn -B clean package | grep -E "Building jar|BUILD"
ls -lh target/cloudhsm-ml-dsa.jar
```

返回结果如下：

```shell
[INFO] Building jar: /home/ubuntu/environment/cloudhsm/cloudhsm-pqc-ml-dsa/target/cloudhsm-pqc-ml-dsa-1.0.0.jar
[INFO] BUILD SUCCESS
-rw-rw-r-- 1 ubuntu ubuntu 11M Dec 12 08:12 target/cloudhsm-ml-dsa.jar
```

`target/cloudhsm-ml-dsa.jar` 即包含 SDK 的可执行 Jar。为了避免测试文件混入代码仓库，后续命令在独立的工作目录中执行，并通过环境变量引用该 Jar：

```shell
export JAR=<仓库目录>/target/cloudhsm-ml-dsa.jar
mkdir -p ~/mldsa-java-test && cd ~/mldsa-java-test
```

构建完成后，接下来配置 JCE Provider 与集群的连接。

### 2、配置 JCE Provider 并连接集群

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/CloudHsmMlDsa.java` 中的 `initProvider()` 方法。

JCE Provider 与 CloudHSM CLI 使用各自独立的配置文件，CLI 读取 `/opt/cloudhsm/etc/cloudhsm-cli.cfg`，JCE Provider 读取 `/opt/cloudhsm/etc/cloudhsm-jce.cfg`。第四章第 1 节中 `configure-cli` 的设置不会作用于 JCE Provider，需要使用 `configure-jce` 单独配置 HSM 地址。如果集群只有一个 HSM 节点，还需要单独禁用密钥可用性检查。如果集群是开发环境但是已经有两个节点，那么不需要执行此命令。执行如下命令：

```shell
sudo /opt/cloudhsm/bin/configure-jce -a <HSM IP 地址>
sudo /opt/cloudhsm/bin/configure-jce --disable-key-availability-check
```

在单节点集群上未禁用该检查时，本章程序的报错信息与 CLI 不同，不会直接提示可用性检查：导出公钥时报告 `java.security.spec.InvalidKeySpecException: Key encoding is not available`，签名时报告 `com.amazonaws.cloudhsm.jce.jni.exception.KeyUsageException: Key does not meet the availability requirements`。

注意：与第四章相同，生产集群应部署至少两个 HSM，并保持密钥可用性检查处于启用状态。此外，如果出现 CLI 可以正常连接、而 Java 程序连接失败的情况，应首先比较两份配置文件中的 HSM 地址是否一致。

`initProvider()` 方法负责注册 CloudHSM JCE Provider。`CloudHsmProvider` 构造函数检测到环境变量 `HSM_USER` 与 `HSM_PASSWORD` 时，会以该 Crypto User 身份隐式登录，代码中不需要编写登录逻辑。如果设置了环境变量 `CLOUDHSM_JCE_CONFIG`，则改用该路径的配置文件，适用于容器等配置文件不在默认位置的环境。代码如下：

```java
public static void initProvider() throws Exception {
    if (System.getenv("HSM_USER") == null || System.getenv("HSM_PASSWORD") == null) {
        throw new IllegalStateException("请先设置环境变量 HSM_USER 与 HSM_PASSWORD");
    }
    if (Security.getProvider(CloudHsmProvider.PROVIDER_NAME) == null) {
        String config = System.getenv("CLOUDHSM_JCE_CONFIG");
        Security.addProvider(config == null ? new CloudHsmProvider() : new CloudHsmProvider(config));
    }
}
```

执行如下命令设置登录凭证：

```shell
export HSM_USER=user01
export HSM_PASSWORD=<user01-password>
```

注意：与第四章的 `CLOUDHSM_PIN` 相同，环境变量 `HSM_PASSWORD` 中保存着明文密码，测试完成后应执行 `unset HSM_PASSWORD` 清除。

连接配置完成后，下面使用 Java 代码生成密钥。

### 3、生成 ML-DSA 密钥

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/CloudHsmMlDsa.java` 中的 `generateKeyPair()` 与 `findKeys()` 方法，由 `MlDsaDemo.java` 的 `genkey` 子命令调用。

`generateKeyPair()` 通过 `KeyAttributesMap` 分别设置公钥与私钥的属性，再交给 CloudHSM 的 `KeyPairGenerator`：

```java
KeyAttributesMap publicAttributes = new KeyAttributesMap();
publicAttributes.put(KeyAttribute.KEY_TYPE, KeyType.MLDSA);
publicAttributes.put(KeyAttribute.MLDSA_ALGORITHM, MldsaAlgorithm.MlDsa65);
publicAttributes.put(KeyAttribute.LABEL, "java-ml-dsa-65-public");
publicAttributes.put(KeyAttribute.TOKEN, true);
publicAttributes.put(KeyAttribute.VERIFY, true);

KeyAttributesMap privateAttributes = new KeyAttributesMap();
privateAttributes.put(KeyAttribute.KEY_TYPE, KeyType.MLDSA);
privateAttributes.put(KeyAttribute.MLDSA_ALGORITHM, MldsaAlgorithm.MlDsa65);
privateAttributes.put(KeyAttribute.LABEL, "java-ml-dsa-65-private");
privateAttributes.put(KeyAttribute.TOKEN, true);
privateAttributes.put(KeyAttribute.SIGN, true);
privateAttributes.put(KeyAttribute.EXTRACTABLE, false);

KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA", CloudHsmProvider.PROVIDER_NAME);
generator.initialize(new KeyPairAttributesMap(publicAttributes, privateAttributes));
KeyPair keyPair = generator.generateKeyPair();
```

各属性与第四章第 2 节 CLI 参数的对应关系如下：

- `MLDSA_ALGORITHM`：指定参数集，取值为 `MldsaAlgorithm.MlDsa44`、`MlDsa65`、`MlDsa87`，对应 CLI 的 `--mldsa-algorithm`；
- `LABEL`：密钥标签，对应 CLI 的 `--public-label` 与 `--private-label`。为了与第四章的密钥区分，本章使用 `java-ml-dsa-65-public` 与 `java-ml-dsa-65-private`；
- `VERIFY`、`SIGN`、`EXTRACTABLE`：与 CLI 的 `verify=true`、`sign=true`、`extractable=false` 含义相同；
- `TOKEN`：必须显式设置为 `true`。CLI 默认生成持久化密钥，而 JCE Provider 中 `TOKEN` 的默认值为 `false`，不设置时生成的是会话密钥，程序退出后即被销毁。

CloudHSM 允许多个密钥使用相同的标签，而后续步骤按标签检索密钥。因此 `genkey` 在生成前先调用 `findKeys()` 检索同名标签，存在同名密钥时拒绝生成。`findKeys()` 使用 SDK 提供的 `KeyStoreWithAttributes`，按标签、密钥类别和密钥类型过滤：

```java
KeyStoreWithAttributes keyStore =
        KeyStoreWithAttributes.getInstance(CloudHsmProvider.CLOUDHSM_KEYSTORE_TYPE);
keyStore.load(null, null);

KeyAttributesMap filter = new KeyAttributesMap();
filter.put(KeyAttribute.LABEL, label);
filter.put(KeyAttribute.OBJECT_CLASS, ObjectClassType.PRIVATE_KEY);
filter.put(KeyAttribute.KEY_TYPE, KeyType.MLDSA);
List<Key> keys = keyStore.getKeys(filter);
```

执行如下命令生成密钥：

```shell
java -jar $JAR genkey \
    --algorithm ML-DSA-65 \
    --public-label java-ml-dsa-65-public \
    --private-label java-ml-dsa-65-private
```

返回结果如下：

```shell
密钥对生成成功，参数集: ML-DSA-65
公钥类型: CloudHsmMldsaPublicKey，标签: java-ml-dsa-65-public
私钥类型: CloudHsmMldsaPrivateKey，标签: java-ml-dsa-65-private
公钥 SubjectPublicKeyInfo 长度: 1974 字节
私钥 getEncoded(): null
```

私钥的 `getEncoded()` 返回 `null`，说明私钥材料不会进入 JVM 内存。生成的密钥对可以用第四章的 CLI 命令 `key list --verbose` 查看，其属性与第四章 CLI 生成的密钥一致。

注意：与第四章相同，该私钥不可导出，也不能导入，唯一的恢复途径是 CloudHSM 集群备份。如需删除，可调用密钥对象的 `destroy()` 方法或使用 CLI 的 `key delete` 命令，执行前务必确认已无业务使用该密钥。

密钥对生成后，下面导出公钥。

### 4、导出公钥并校验算法

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/CloudHsmMlDsa.java` 中的 `exportPublicKey()` 方法，以及 `Pem.java` 中的 `writePublicKey()` 方法，由 `MlDsaDemo.java` 的 `export-pubkey` 子命令调用。

JCE Provider 的 ML-DSA `KeyFactory` 只支持通过 `getKeySpec` 导出公钥，不支持导入 ML-DSA 密钥。`exportPublicKey()` 的代码如下：

```java
KeyFactory keyFactory = KeyFactory.getInstance("ML-DSA", CloudHsmProvider.PROVIDER_NAME);
byte[] spki = keyFactory.getKeySpec(publicKey, X509EncodedKeySpec.class).getEncoded();
```

返回的字节数组是 DER 编码的 SubjectPublicKeyInfo，再由 `Pem.writePublicKey()` 写成 PEM 文件。执行如下命令：

```shell
java -jar $JAR export-pubkey \
    --public-label java-ml-dsa-65-public \
    --path java-ml-dsa-65-public.pem

openssl asn1parse -in java-ml-dsa-65-public.pem
```

返回结果如下：

```shell
公钥已导出到 java-ml-dsa-65-public.pem，DER 长度: 1974 字节
    0:d=0  hl=4 l=1970 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :2.16.840.1.101.3.4.3.18
   17:d=1  hl=4 l=1953 prim: BIT STRING        
```

公钥的 ASN.1 结构与算法 OID `2.16.840.1.101.3.4.3.18`（`id-ml-dsa-65`）与第四章第 3 节 CLI 导出的公钥一致，经逐字节比较，与 CLI 对同一公钥执行 `key generate-file` 得到的文件完全相同，可以直接用于第四章的 OpenSSL 命令。

公钥导出后，接下来进行签名测试。

### 5、对小文件做签名测试、并在 HSM 内验签

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/CloudHsmMlDsa.java` 中的 `sign()` 与 `verify()` 方法，由 `MlDsaDemo.java` 的 `sign`、`verify` 子命令调用。

`raw` 模式对应 JCE Provider 的签名算法名 `ML-DSA`，由 HSM 对完整消息执行纯 ML-DSA 签名。由于 JDK 25 自带的 SUN Provider 也注册了同名算法，调用 `Signature.getInstance` 时必须显式指定 CloudHSM Provider。签名与验签代码如下：

```java
Signature signer = Signature.getInstance("ML-DSA", CloudHsmProvider.PROVIDER_NAME);
signer.initSign(privateKey);
signer.update(data);
byte[] signature = signer.sign();

Signature verifier = Signature.getInstance("ML-DSA", CloudHsmProvider.PROVIDER_NAME);
verifier.initVerify(publicKey);
verifier.update(data);
boolean valid = verifier.verify(signature);
```

执行如下命令对小文件签名：

```shell
echo -n "hello ml-dsa" > data.txt

java -jar $JAR sign \
    --private-label java-ml-dsa-65-private \
    --data-path data.txt \
    --signature-path data.sig
```

返回结果如下：

```shell
签名成功，数据长度: 12 字节，签名长度: 3309 字节
```

使用 HSM 中的公钥验签，执行如下命令：

```shell
java -jar $JAR verify \
    --public-label java-ml-dsa-65-public \
    --data-path data.txt \
    --signature-path data.sig
```

返回结果如下：

```shell
验签结果: 签名有效
```

作为对照，对修改了一个字符的数据验签，执行如下命令：

```shell
echo -n "hello ml-dsb" > bad.txt

java -jar $JAR verify \
    --public-label java-ml-dsa-65-public \
    --data-path bad.txt \
    --signature-path data.sig
```

返回结果如下：

```shell
验签结果: 签名无效
```

注意：按照 JCA 规范，`Signature.verify()` 在签名不匹配时应返回 `false`，而本文实测 JCE Provider SDK 5.18.1 会抛出运行时异常 `com.amazonaws.cloudhsm.jce.jni.exception.DataException`。该异常不是 `SignatureException`，按 JCA 规范编写的异常处理无法捕获。因此 `verify()` 方法将原因为 `DATA_INVALID` 的异常转换为 `false`，其他原因继续向上抛出：

```java
try {
    return verifier.verify(signature);
} catch (DataException e) {
    if (e.getCloudHsmExceptionCause() == DataExceptionCause.DATA_INVALID) {
        return false;
    }
    throw e;
}
```

此外，JCE Provider 的 `raw` 模式数据上限与 CLI 相同，ML-DSA-65 最多为 12636 字节。超出时抛出原因为 `DATA_LEN_RANGE` 的 `DataException`，提示信息为 `The input data to a cryptographic operation has a bad length.`。

小文件的签名验签测试完成，下面介绍大体积文件的签名方法。

### 6、对大体积文件做签名、并在 HSM 内验签

#### (1) 使用 JDK 25 内置的 SHAKE256 计算 external-mu

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/ExternalMu.java` 中的 `compute()` 与 `rawPublicKey()` 方法，由 `MlDsaDemo.java` 的 `compute-mu` 子命令调用。

JDK 25 的 SUN Provider 提供名为 `SHAKE256-512` 的 `MessageDigest`，即输出 64 字节的 SHAKE256，不需要引入第三方库，也无需 OpenSSL 库，因此本机不需要升级 OpenSSL 版本。`compute()` 的核心代码如下：

```java
MessageDigest shake = MessageDigest.getInstance("SHAKE256-512", "SUN");

// tr = SHAKE256(公钥, 64 字节)
byte[] tr = shake.digest(rawPublicKey(spki));

// μ = SHAKE256(tr || 0x00 || 0x00 || 消息, 64 字节)
shake.update(tr);
shake.update(new byte[] {0x00, 0x00});
try (InputStream in = Files.newInputStream(dataPath)) {
    byte[] buffer = new byte[1024 * 1024];
    int n;
    while ((n = in.read(buffer)) > 0) {
        shake.update(buffer, 0, n);
    }
}
byte[] mu = shake.digest();
```

其中 `rawPublicKey()` 从 SubjectPublicKeyInfo 中取出 1952 字节的原始公钥，作用相当于 `openssl asn1parse -strparse 17`；两个 `0x00` 相当于 `printf '\000\000'`；文件以 1 MB 缓冲区流式读入，不会整体加载到内存。该步骤只读取 PEM 公钥文件，不连接 CloudHSM。执行如下命令：

```shell
head -c 300M /dev/urandom > firmware.bin

java -jar $JAR compute-mu \
    --public-key-path java-ml-dsa-65-public.pem \
    --data-path firmware.bin \
    --mu-path firmware.mu
```

返回结果如下：

```shell
μ 长度: 64 字节
μ (Base64): qyBaTcJ8M2O07QH7vshKpa6d7V+pyqOa+5K46HYnCiximzTt9wuCAaW/qHF+WyY4cYTyGLItAIOgOTzhpLYOYA==
```

接下来将 μ 交给 HSM 签名。

#### (2) 生成签名

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/CloudHsmMlDsa.java` 中的 `sign()` 方法，由 `MlDsaDemo.java` 的 `sign-mu` 子命令以 `ML-DSA-EXTERNAL-MU` 算法名调用。

`external-mu` 模式对应 JCE Provider 的签名算法名 `ML-DSA-EXTERNAL-MU`，`update()` 传入的是 64 字节的 μ。`sign-mu` 子命令在签名前会检查 μ 文件是否为 64 字节，避免误将原始文件传入。代码如下：

```java
Signature signer = Signature.getInstance("ML-DSA-EXTERNAL-MU", CloudHsmProvider.PROVIDER_NAME);
signer.initSign(privateKey);
signer.update(mu);
byte[] signature = signer.sign();
```

执行如下命令：

```shell
java -jar $JAR sign-mu \
    --private-label java-ml-dsa-65-private \
    --mu-path firmware.mu \
    --signature-path firmware.sig
```

返回结果如下：

```shell
签名成功，签名长度: 3309 字节
```

签名生成后，接下来在 HSM 内校验签名。

#### (3) 在 HSM 内校验签名

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/CloudHsmMlDsa.java` 中的 `verify()` 方法，由 `MlDsaDemo.java` 的 `verify-mu` 子命令以 `ML-DSA-EXTERNAL-MU` 算法名调用。

执行如下命令：

```shell
java -jar $JAR verify-mu \
    --public-label java-ml-dsa-65-public \
    --mu-path firmware.mu \
    --signature-path firmware.sig
```

返回结果如下：

```shell
验签结果: 签名有效
```

作为对照，按第四章第 5 节的方法改写文件第 150 MB 处的一个字节，重新计算 μ 后验签。执行如下命令：

```shell
cp firmware.bin firmware-bad.bin
printf '\001' | dd of=firmware-bad.bin bs=1 seek=157286400 conv=notrunc 2>/dev/null

java -jar $JAR compute-mu \
    --public-key-path java-ml-dsa-65-public.pem \
    --data-path firmware-bad.bin \
    --mu-path firmware-bad.mu

java -jar $JAR verify-mu \
    --public-label java-ml-dsa-65-public \
    --mu-path firmware-bad.mu \
    --signature-path firmware.sig
```

返回结果如下：

```shell
μ 长度: 64 字节
μ (Base64): cTts5FMgH7Vs47mJDslAAX6E7NDEX8UqG0xkrbw7v0VV3ePwwwJWw3W5CeAqpFgjx67YdjRvb3aEq0Oyv1c/2Q==
验签结果: 签名无效
```

使用 CloudHSM 在线的验签完成，下面在不连接 CloudHSM 的离线环境中用 JDK 完成验签。

### 7、离线环境使用 JDK 25 内置 ML-DSA 基于公钥做验签（模拟设备本地不连接 CloudHSM）

> 本节涉及的代码：`src/main/java/com/example/cloudhsm/mldsa/OfflineVerifier.java` 中的 `verify()` 方法，以及 `Pem.java` 中的 `readPublicKey()` 方法，由 `MlDsaDemo.java` 的 `offline-verify` 子命令调用。

JDK 24 起通过 JEP 497 内置了 ML-DSA 算法，Java 技术栈的验签方只凭 PEM 公钥即可完成标准 ML-DSA 验签，不需要 CloudHSM SDK，也不需要 OpenSSL，因此本机也无需升级 OpenSSL 库的版本。`OfflineVerifier.java` 只使用 JDK 的 SUN Provider，核心代码如下：

```java
byte[] spki = Pem.readPublicKey(publicKeyPath);
PublicKey publicKey = KeyFactory.getInstance("ML-DSA", "SUN")
        .generatePublic(new X509EncodedKeySpec(spki));

Signature verifier = Signature.getInstance("ML-DSA", "SUN");
verifier.initVerify(publicKey);
try (InputStream in = Files.newInputStream(dataPath)) {
    byte[] buffer = new byte[1024 * 1024];
    int n;
    while ((n = in.read(buffer)) > 0) {
        verifier.update(buffer, 0, n);
    }
}
boolean valid = verifier.verify(Files.readAllBytes(signaturePath));
```

验签方直接读取完整文件，不需要计算 μ，也不需要知道签名方使用了 `raw` 还是 `external-mu` 模式。分别对小文件、300 MB 原始文件和篡改后的文件验签。执行如下命令：

```shell
# 取消之前代码运行环境设置的 CloudHSM User 登录密码，由此可确认本操作完全脱离 CloudHSM
unset HSM_USER HSM_PASSWORD

java -jar $JAR offline-verify \
    --public-key-path java-ml-dsa-65-public.pem \
    --data-path data.txt \
    --signature-path data.sig

java -jar $JAR offline-verify \
    --public-key-path java-ml-dsa-65-public.pem \
    --data-path firmware.bin \
    --signature-path firmware.sig

java -jar $JAR offline-verify \
    --public-key-path java-ml-dsa-65-public.pem \
    --data-path firmware-bad.bin \
    --signature-path firmware.sig
```

返回结果如下：

```shell
运行时: Amazon.com Inc. 25.0.5.1+2-LTS，验签 Provider: SUN
验签结果: 签名有效
运行时: Amazon.com Inc. 25.0.5.1+2-LTS，验签 Provider: SUN
验签结果: 签名有效
运行时: Amazon.com Inc. 25.0.5.1+2-LTS，验签 Provider: SUN
验签结果: 签名无效
```

注意：JDK 25 的 ML-DSA 实现会把全部消息缓存在内存中再计算，即使代码以流式方式调用 `update()` 也是如此。本文实测，对 300 MB 文件验签时 `-Xmx1g` 会发生 `OutOfMemoryError`，`-Xmx1536m` 可以成功，堆内存约需文件大小的 4 到 5 倍。在内存受限的终端设备上验证大体积固件包时，需要按文件大小规划堆内存，或选择能够以流式方式计算 μ 的验签实现。

Java 生成的签名同样可以用第四章第 6 节的 OpenSSL 3.5.5 命令完成验签。同一个文件的签名，在离线验签场景，OpenSSL 库和 JDK 25 都可以做验签。

## 六、封装 PKCS#7/CMS

### 1、PKCS7与CMS

前文使用 ML-DSA 对文件签名，输出只有签名运算的结果，其中不包含签名者身份、签名算法、摘要算法和签名时间等信息，验签方必须通过额外的约定获取这些信息。在 OTA 固件分发、代码签名、电子邮件签名等场景中，通常把签名值、签名者证书和签名属性按标准格式封装在同一个文件中，这一格式就是 PKCS#7 及其后续标准 CMS。本章标题沿用 PKCS#7 这一习惯称呼，正文统一使用 CMS SignedData。

PKCS#7（Public-Key Cryptography Standards #7）是 RSA 实验室制定的公钥密码学标准系列中的第 7 号标准。其 1.5 版本于 1993 年 11 月以 RSA 实验室技术说明的形式发布，1998 年收录为 RFC 2315，该 RFC 属于信息类文档，并非 IETF 标准。此后 IETF 接手维护，并将其命名为 CMS（Cryptographic Message Syntax，密码消息语法）。RFC 2630（1999 年）是第一个 CMS 标准，后续经 RFC 3369、RFC 3852 修订，当前版本是 2009 年发布的 RFC 5652，属于互联网标准 STD 70。

CMS 由 PKCS#7 1.5 派生，并尽可能保持向下兼容。二者的主要区别如下：

| 对比 | PKCS#7 v1.5（RFC 2315） | CMS（RFC 5652） |
| --- | --- | --- |
| 制定与维护方 | RSA 实验室，已停止演进 | IETF，持续以新 RFC 扩展 |
| 被签名内容的语法 | `content [0] EXPLICIT ANY DEFINED BY contentType`，类型随内容变化 | `eContent [0] EXPLICIT OCTET STRING`，统一为字节串 |
| 签名者标识 | 只能使用签发者名称加证书序列号（issuerAndSerialNumber） | 增加主题密钥标识符（subjectKeyIdentifier） |
| 内容类型 | data、signedData、envelopedData、signedAndEnvelopedData、digestedData、encryptedData | 去掉 signedAndEnvelopedData，增加 authenticatedData，并提供扩展机制 |
| 加密消息的密钥管理 | 只支持密钥传输（key transport） | 增加密钥协商、预先分发的密钥加密密钥、口令等方式 |
| 算法规范 | 算法写在标准正文中 | 自 RFC 3369 起协议与算法分离，新算法以独立 RFC 补充，例如 ML-DSA 对应 RFC 9882 |

在签名场景下，当被签名内容为 data 类型（即任意字节串）时，二者的编码结果兼容。CMS 沿用了 PKCS#7 的对象标识符（OID），例如 SignedData 的内容类型 OID 仍为 `1.2.840.113549.1.7.2`，OpenSSL 将其显示为 `pkcs7-signedData`；文件扩展名也沿用 `.p7s`（分离式签名）、`.p7m`（包含内容的签名或加密消息）、`.p7b`（证书集合）。因此，业界经常将 PKCS#7 与 CMS 两个名称混用。

使用 ML-DSA 的 CMS 封装，要求 OpenSSL 3.5.0 及以上版本。实测 OpenSSL 3.5.5 的 `openssl cms` 命令可以校验 ML-DSA 签名，而基于旧版 PKCS#7 接口的 `openssl smime` 命令不支持 ML-DSA 算法，验签步骤会报告失败。

### 2、CMS封装结构解析和算法解析

#### (1) CMS 封装结构

CMS 在最外层使用 ContentInfo 结构标识内容类型，签名场景的内容类型为 SignedData。SignedData 中可以有多个签名者，每个签名者对应一个 SignerInfo。整体结构如下：

```shell
ContentInfo
├── contentType                  1.2.840.113549.1.7.2（signedData）
└── content [0]                  SignedData
    ├── version
    ├── digestAlgorithms         所有签名者使用的摘要算法集合
    ├── encapContentInfo         被签名的内容
    │   ├── eContentType         1.2.840.113549.1.7.1（data）
    │   └── eContent [0]         内容本身，分离式签名时省略
    ├── certificates [0]         签名证书及证书链，可选
    ├── crls [1]                 证书吊销列表，可选
    └── signerInfos              每个签名者一个 SignerInfo
        └── SignerInfo
            ├── version
            ├── sid              签名者标识：签发者名称加序列号，或主题密钥标识符
            ├── digestAlgorithm  内容摘要算法
            ├── signedAttrs [0]  签名属性，可选
            ├── signatureAlgorithm
            ├── signature        签名值
            └── unsignedAttrs [1] 非签名属性，可选
```

根据 `eContent` 是否存在，CMS 签名的封装分为两种形式：封装式签名把内容放入 `eContent`，签名文件中同时包含内容和签名，但文件体积较大。分离式签名（Detached Signature）省略 `eContent`，内容与签名文件分开存放。在 OTA 场景，由于固件包体积较大，并且设备通常需要直接读取固件文件，因此通常采用分离式签名，生成 `firmware.bin` 与 `firmware.p7s` 两个文件。

#### (2) 两种签名方式

根据签名计算方式，RFC 5652 第 5.4 节规定了两种签名计算方式，区别在于 SignerInfo 中是否包含签名属性 `signedAttrs`：

- 第一种不包含签名属性时，签名直接针对所有被签名的内容。对于纯 ML-DSA 而言，这意味着整个固件文件都要交给签名算法，因此大文件必须采用前文介绍的 external μ 方式，先用 SHAKE256 计算出 external mu 值，然后再送给 CloudHSM 计算 ML-DSA 签名；
- 第二种是包含签名属性时，签名方先用 `digestAlgorithm` 对内容计算摘要，将摘要写入 message-digest 属性，再对签名属性的完整 DER 编码做签名。DER 编码时使用 `SET OF` 的通用标签 `0x31`，而不是最终报文中隐式标签 `[0]` 对应的 `0xA0`。验签方重新计算内容摘要并与 message-digest 属性比较，再校验签名。此方式下，不涉及 SHAKE256 计算 external mu 值。

RFC 9882 推荐使用第二种签名属性。采用签名属性时，大文件的签名流程如下：

```shell
firmware.bin（300 MB）
    │  在应用服务器本地以流式方式计算 SHA-512 或 SHAKE256
    ▼
签名属性：content-type、signing-time、message-digest（64 字节）、CMSAlgorithmProtection
    │  DER 编码（本文实测为 183 字节）
    ▼
CloudHSM 以 raw 模式执行纯 ML-DSA 签名
    │
    ▼
signature（3309 字节）写入 SignerInfo
```

RFC 9882 对 ML-DSA 在 CMS 中的封装格式规定如下，表中“本文取值”一列是本章示例采用的配置：

| 字段 | RFC 9882 规定 | 本文代码例子的取值 |
| --- | --- | --- |
| signatureAlgorithm | 必须为 `id-ml-dsa-44`、`id-ml-dsa-65`、`id-ml-dsa-87` 之一，parameters 字段必须省略 | `id-ml-dsa-65`（`2.16.840.1.101.3.4.3.18`） |
| 签名模式 | 只使用纯 ML-DSA，不定义 HashML-DSA；上下文字符串为空 | 纯 ML-DSA，空上下文 |
| digestAlgorithm | 必须支持 SHA-512，应当支持 SHAKE256；ML-DSA-65 可选 SHA-384、SHA-512、SHA3-384、SHA3-512、SHAKE256；parameters 字段必须省略 | SHA-512（`2.16.840.1.101.3.4.2.3`） |
| signedAttrs | 推荐使用，使用时至少包含 content-type 与 message-digest；应当包含 RFC 6211 定义的 CMSAlgorithmProtection 属性，防止算法替换攻击 | content-type、signing-time、message-digest、CMSAlgorithmProtection |
| 不使用 signedAttrs 时 | 签名覆盖完整内容；digestAlgorithm 仍须填写 SHA-512，验签方忽略该字段 | 不采用 |

#### (3) 摘要算法强度

摘要算法的强度会限制整体签名强度。RFC 9882 规定，使用签名属性时，整体签名强度取 ML-DSA 参数集强度与摘要算法强度中的较低者。ML-DSA-65 的碰撞强度参数 λ 为 192 位，要求摘要算法提供 192 位的抗碰撞与抗第二原像强度，并且输出不少于 384 位，因此 RFC 9882 没有为 ML-DSA-65 列出 SHA-256，验签方可以拒绝使用 SHA-256 的签名。基于 ECDSA P-256 的现有 PKCS#7 代码通常使用 SHA-256，迁移到 ML-DSA-65 时需要同时更换摘要算法。

RFC 9882 要求所有实现必须支持 SHA-512，并建议支持 SHAKE256，二者都符合 CMS 规范。“必须支持”约束的是实现方的能力，并不要求签名方只能使用 SHA-512。两种算法在 CMS 中都输出 512 位，OID 分别为 `id-sha512`（`2.16.840.1.101.3.4.2.3`）与 `id-shake256`（`2.16.840.1.101.3.4.2.12`），parameters 字段都必须省略。二者的安全强度对比如下：

| 对比 | SHA-512 | SHAKE256（512 位输出） |
| --- | --- | --- |
| 内部结构 | Merkle–Damgård 结构 | 海绵结构（Keccak-f[1600]，容量 512 位） |
| 抗碰撞强度 | 256 位 | 256 位 |
| 抗原像强度 | 512 位 | 256 位 |
| 抗第二原像强度 | 约 512 − log₂(消息分组数) 位，300 MB 文件约 491 位 | 256 位 |
| 标准 | FIPS 180-4 | FIPS 202 |

签名属性场景下，伪造签名最直接的途径是寻找摘要相同的两份内容，因此起决定作用的是抗碰撞强度。两种算法的抗碰撞强度都是 256 位，高于 ML-DSA-65 的 192 位，选用任一算法都不会降低整体签名强度，整体签名强度由 ML-DSA-65 决定。实测 OpenSSL 3.5.5 的 `openssl cms -sign -md shake256` 可以生成 SHAKE256 摘要的 ML-DSA-65 签名，`openssl cms -verify` 与 Bouncy Castle 1.87 均可校验通过。

本文选用 SHA-512，原因是它是所有 ML-DSA CMS 实现都必须支持的算法，验签方的兼容性最好。如果设备端验签库已确认支持 `id-shake256`，可以将 `CmsSigner.java` 中的 `NISTObjectIdentifiers.id_sha512` 替换为 `NISTObjectIdentifiers.id_shake256`，其余代码与 CloudHSM 的调用方式不变。

无论选用哪种摘要算法，发送给 HSM 的都是 DER 编码的签名属性，本文实测为 183 字节，远小于 CloudHSM raw 模式 12636 字节的输入上限，因此可以直接以 raw 模式交给 CloudHSM 签名，不需要计算 external μ。RFC 9882 第 5 节也允许对 DER 编码的签名属性计算 external μ 后再交给 HSM，但在签名属性场景下收益有限，因为固件文件已经在本地完成摘要，不存在输入体积限制的问题。

封装格式明确后，下一节使用 JCE Provider SDK 生成符合 RFC 9882 的 CMS 签名。

### 3、如何用JCE Provider SDK实现CMS

#### (1) 引入 Bouncy Castle 库用于组装 CMS 结构

> 本节涉及的代码：`cms/pom.xml`，以及 `cms/src/main/java/com/example/cloudhsm/mldsa/cms/HsmMlDsaContentSigner.java`。

JCE Provider SDK 5 只提供 `ML-DSA`、`ML-DSA-EXTERNAL-MU` 等签名原语，SDK 的 Jar 包中没有生成 CMS 的类；JDK 也没有公开的 CMS API，`sun.security.pkcs` 包属于 JDK 内部实现，不适合在业务代码中使用，所以需要引入第三方库来做封装。因此本章使用 Bouncy Castle 的 `bcpkix` 库组装 X.509 证书与 CMS 结构，签名运算仍由 CloudHSM 完成。注意，引入的第三方库需要升级到最新版本，避免潜在安全漏洞。

本章代码放在仓库的 `cms` 子目录中，构建时作为独立的 Maven 项目构建，生成独立的 Jar 包。由此第五章介绍 sample code 使用的 `pom.xml` 与 `target/cloudhsm-ml-dsa.jar` 不需要引入 Bouncy Castle。本章代码复用第五章 `CloudHsmMlDsa.java` 中的密钥检索与 HSM 签名方法，`cms/pom.xml` 通过 `build-helper-maven-plugin` 将第五章的源码目录 `../src/main/java` 一并加入编译，不需要复制代码，也不需要先安装第五章的构建产物。项目结构如下：

```shell
cloudhsm-pqc-ml-dsa
├── pom.xml                          # 第五章的 Sample Code，不依赖 Bouncy Castle
├── src/main/java/com/example/cloudhsm/mldsa
│   └── ...                          # 第五章源码，被第六章复用
└── cms
    ├── pom.xml                      # 第六章，依赖 Bouncy Castle
    └── src/main/java/com/example/cloudhsm/mldsa/cms
        ├── CmsDemo.java             # 命令行入口，子命令 gen-cert、cms-sign、cms-verify
        ├── HsmMlDsaContentSigner.java  # Bouncy Castle 的 ContentSigner，签名委托给 CloudHSM
        ├── CmsSigner.java           # 签发证书、生成分离式 CMS 签名
        ├── CmsVerifier.java         # 设备端离线校验 CMS 签名，不连接 CloudHSM
        └── CertificatePem.java      # 读写 PEM 格式的证书文件
```

与第五章的 `pom.xml` 相比，`cms/pom.xml` 有以下几处不同：

- 增加 `bcpkix-jdk18on` 依赖，版本由属性 `bouncycastle.version` 指定为 `1.87`，该依赖会传递引入 `bcprov-jdk18on` 与 `bcutil-jdk18on`；
- 增加 `build-helper-maven-plugin`，在 `generate-sources` 阶段加入第五章的源码目录；
- `maven-shade-plugin` 的产物名为 `cloudhsm-ml-dsa-cms`，入口类为 `CmsDemo`。Bouncy Castle 的 Jar 包同样带有签名文件，剔除 `META-INF/*.SF` 等文件的配置对其同样生效；此外还剔除了 Bouncy Castle 各 Jar 包自带的 `module-info.class` 与 OSGi 清单，二者不适用于合并后的 Jar 包。

新增的依赖如下：

```xml
<dependency>
    <groupId>org.bouncycastle</groupId>
    <artifactId>bcpkix-jdk18on</artifactId>
    <version>${bouncycastle.version}</version>
</dependency>
```

`cms/pom.xml` 保留了第五章安装 JCE Provider SDK 的 `maven-install-plugin` 配置，因此在全新的开发机上同样需要先执行一次 `mvn validate`。如果已经按第五章第 1 节完成过构建，可以省略该步骤。在 `cms` 目录下执行如下命令：

```shell
cd <仓库目录>/cms
mvn -B validate | grep -E "BUILD"
mvn -B clean package | grep -E "Source directory|Building jar|BUILD"
ls -lh target/cloudhsm-ml-dsa-cms.jar
```

返回结果如下：

```shell
[INFO] BUILD SUCCESS
[INFO] Source directory: /home/ubuntu/environment/cloudhsm/cloudhsm-pqc-ml-dsa/cms/../src/main/java added.
[INFO] Building jar: /home/ubuntu/environment/cloudhsm/cloudhsm-pqc-ml-dsa/cms/target/cloudhsm-pqc-ml-dsa-cms-1.0.0.jar
[INFO] BUILD SUCCESS
-rw-rw-r-- 1 ubuntu ubuntu 19M Dec 12 14:45 target/cloudhsm-ml-dsa-cms.jar
```

回显中的 `Source directory ... added` 表示第五章的源码目录已加入编译。`cloudhsm-ml-dsa-cms.jar` 约 19 MB，其中包含 JCE Provider SDK 与 Bouncy Castle；第五章的 `cloudhsm-ml-dsa.jar` 仍约为 11 MB，不包含 Bouncy Castle 的任何类。

Bouncy Castle 与 CloudHSM 之间通过 `ContentSigner` 接口衔接：Bouncy Castle 把待签名的字节写入 `getOutputStream()` 返回的输出流，再调用 `getSignature()` 获取签名值。`HsmMlDsaContentSigner` 在 `getSignature()` 中调用第五章的 `CloudHsmMlDsa.sign()`，以 `ML-DSA` 算法名（raw 模式）将这些字节交给 HSM。核心代码如下：

```java
public HsmMlDsaContentSigner(PrivateKey privateKey, String parameterSet) {
    this.privateKey = privateKey;
    // RFC 9881 与 RFC 9882 规定 ML-DSA 的 AlgorithmIdentifier 不带 parameters 字段
    this.algorithmIdentifier = new AlgorithmIdentifier(oid(parameterSet));
}

@Override
public OutputStream getOutputStream() {
    return buffer;
}

@Override
public byte[] getSignature() {
    byte[] toBeSigned = buffer.toByteArray();
    buffer.reset();
    return CloudHsmMlDsa.sign(CloudHsmMlDsa.PURE, privateKey, toBeSigned);
}
```

下面签发签名证书。

#### (2) 使用 CloudHSM 的 ML-DSA 私钥签发签名证书

> 本节涉及的代码：`cms/src/main/java/com/example/cloudhsm/mldsa/cms/CmsSigner.java` 中的 `createSelfSignedCertificate()` 方法，由 `CmsDemo.java` 的 `gen-cert` 子命令调用。

SignerInfo 通过签发者名称加序列号或主题密钥标识符定位签名证书，OpenSSL 的 `openssl cms -verify` 也需要从 X.509 证书中获取公钥，不能直接使用 PEM 格式的裸公钥。因此生成 CMS 之前，需要先为第五章生成的 `java-ml-dsa-65-public` 公钥签发证书。

本节为了简化演示，用 CloudHSM 内的 `java-ml-dsa-65-private` 私钥签发自签名证书，该证书同时作为 CMS 的签名证书和设备端预置的信任锚。证书的主要扩展如下：

```java
builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning));
builder.addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(spki));

// TBSCertificate 的 DER 编码交给 HSM 做纯 ML-DSA 签名
return builder.build(new HsmMlDsaContentSigner(privateKey, parameterSetOf(spki)));
```

本证书只允许数字签名，扩展密钥用途为代码签名（codeSigning）。执行如下命令：

```shell
export CMS_JAR=<仓库目录>/cms/target/cloudhsm-ml-dsa-cms.jar
mkdir -p ~/mldsa-cms-test && cd ~/mldsa-cms-test

java -jar $CMS_JAR gen-cert \
    --private-label java-ml-dsa-65-private \
    --public-label java-ml-dsa-65-public \
    --subject "CN=OTA Firmware Signer ML-DSA-65,O=Example Corp,C=CN" \
    --days 3650 \
    --cert-path ota-signer.pem
```

返回结果如下：

```shell
证书已生成: ota-signer.pem，DER 长度: 5619 字节
主题: CN=OTA Firmware Signer ML-DSA-65,O=Example Corp,C=CN，有效期至: 2036-12-09T14:19:23Z
```

证书长度为 5619 字节，其中 1952 字节的公钥与 3309 字节的签名占了绝大部分。

签名证书生成后，接下来对固件文件生成 CMS 签名。

#### (3) 对固件文件生成分离式 CMS 签名

> 本节涉及的代码：`cms/src/main/java/com/example/cloudhsm/mldsa/cms/CmsSigner.java` 中的 `signDetached()` 方法，由 `CmsDemo.java` 的 `cms-sign` 子命令调用。

`signDetached()` 使用 Bouncy Castle 的 `CMSSignedDataGenerator` 生成 SignedData。Bouncy Castle 默认生成 content-type、signing-time、message-digest、CMSAlgorithmProtection 四个签名属性，满足上一节 RFC 9882 的要求。代码如下：

```java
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
```

其中 `setContentDigest()` 显式指定内容摘要算法为 SHA-512，并且构造 `AlgorithmIdentifier` 时不传入参数，确保 parameters 字段被省略。`CMSProcessableFile` 以流式方式读取文件，不会将整个文件加载到内存。执行如下命令，对 300 MB 的测试文件生成签名：

```shell
head -c 300M /dev/urandom > firmware.bin

java -jar $CMS_JAR cms-sign \
    --private-label java-ml-dsa-65-private \
    --cert-path ota-signer.pem \
    --data-path firmware.bin \
    --cms-path firmware.p7s
```

返回结果如下：

```shell
CMS 签名成功，数据长度: 314572800 字节，CMS 长度: 9308 字节
```

`firmware.p7s` 为 DER 编码的 CMS 文件，大小与固件文件无关。下面查看其内部结构。

#### (4) 用 OpenSSL 查看 CMS 封装结构确认封装（不限制 OpenSSL 版本）

ASN.1 结构解析不涉及 ML-DSA 运算，使用 Ubuntu 22.04 自带的 OpenSSL 3.0.2 即可完成。执行如下命令，查看 SignedData 的第一层字段：

```shell
openssl asn1parse -inform DER -in firmware.p7s -i | grep -E 'd=[0-3] '
```

返回结果如下：

```shell
    0:d=0  hl=4 l=9304 cons: SEQUENCE          
    4:d=1  hl=2 l=   9 prim:  OBJECT            :pkcs7-signedData
   15:d=1  hl=4 l=9289 cons:  cont [ 0 ]        
   19:d=2  hl=4 l=9285 cons:   SEQUENCE          
   23:d=3  hl=2 l=   1 prim:    INTEGER           :01
   26:d=3  hl=2 l=  13 cons:    SET               
   41:d=3  hl=2 l=  11 cons:    SEQUENCE          
   54:d=3  hl=4 l=5619 cons:    cont [ 0 ]        
 5677:d=3  hl=4 l=3627 cons:    SET               
```

各行依次对应上一节结构图中的 ContentInfo、SignedData 的 version、digestAlgorithms、encapContentInfo、certificates 与 signerInfos。encapContentInfo 只有 11 字节，只包含 eContentType，说明这是一个分离式签名；certificates 中的签名证书为 5619 字节。

执行如下命令，查看 signerInfos 部分，长度较大的十六进制内容只保留开头：

```shell
openssl asn1parse -inform DER -in firmware.p7s -i | awk '/d=3 .*SET/{n++} n==2' | cut -c1-100
```

返回结果如下：

```shell
 5677:d=3  hl=4 l=3627 cons:    SET               
 5681:d=4  hl=4 l=3623 cons:     SEQUENCE          
 5685:d=5  hl=2 l=   1 prim:      INTEGER           :01
 5688:d=5  hl=2 l=  96 cons:      SEQUENCE          
 5690:d=6  hl=2 l=  76 cons:       SEQUENCE          
 5692:d=7  hl=2 l=  38 cons:        SET               
 5694:d=8  hl=2 l=  36 cons:         SEQUENCE          
 5696:d=9  hl=2 l=   3 prim:          OBJECT            :commonName
 5701:d=9  hl=2 l=  29 prim:          UTF8STRING        :OTA Firmware Signer ML-DSA-65
 5732:d=7  hl=2 l=  21 cons:        SET               
 5734:d=8  hl=2 l=  19 cons:         SEQUENCE          
 5736:d=9  hl=2 l=   3 prim:          OBJECT            :organizationName
 5741:d=9  hl=2 l=  12 prim:          UTF8STRING        :Example Corp
 5755:d=7  hl=2 l=  11 cons:        SET               
 5757:d=8  hl=2 l=   9 cons:         SEQUENCE          
 5759:d=9  hl=2 l=   3 prim:          OBJECT            :countryName
 5764:d=9  hl=2 l=   2 prim:          PRINTABLESTRING   :CN
 5768:d=6  hl=2 l=  16 prim:       INTEGER           :4D4AE711E40E13AA231F74B1CA5FB2C5
 5786:d=5  hl=2 l=  11 cons:      SEQUENCE          
 5788:d=6  hl=2 l=   9 prim:       OBJECT            :sha512
 5799:d=5  hl=3 l= 180 cons:      cont [ 0 ]        
 5802:d=6  hl=2 l=  24 cons:       SEQUENCE          
 5804:d=7  hl=2 l=   9 prim:        OBJECT            :contentType
 5815:d=7  hl=2 l=  11 cons:        SET               
 5817:d=8  hl=2 l=   9 prim:         OBJECT            :pkcs7-data
 5828:d=6  hl=2 l=  28 cons:       SEQUENCE          
 5830:d=7  hl=2 l=   9 prim:        OBJECT            :signingTime
 5841:d=7  hl=2 l=  15 cons:        SET               
 5843:d=8  hl=2 l=  13 prim:         UTCTIME           :261212141929Z
 5858:d=6  hl=2 l=  41 cons:       SEQUENCE          
 5860:d=7  hl=2 l=   9 prim:        OBJECT            :1.2.840.113549.1.9.52
 5871:d=7  hl=2 l=  28 cons:        SET               
 5873:d=8  hl=2 l=  26 cons:         SEQUENCE          
 5875:d=9  hl=2 l=  11 cons:          SEQUENCE          
 5877:d=10 hl=2 l=   9 prim:           OBJECT            :sha512
 5888:d=9  hl=2 l=  11 cons:          cont [ 1 ]        
 5890:d=10 hl=2 l=   9 prim:           OBJECT            :2.16.840.1.101.3.4.3.18
 5901:d=6  hl=2 l=  79 cons:       SEQUENCE          
 5903:d=7  hl=2 l=   9 prim:        OBJECT            :messageDigest
 5914:d=7  hl=2 l=  66 cons:        SET               
 5916:d=8  hl=2 l=  64 prim:         OCTET STRING      [HEX DUMP]:816C98775E95F618C00441E7003DBFC841
 5982:d=5  hl=2 l=  11 cons:      SEQUENCE          
 5984:d=6  hl=2 l=   9 prim:       OBJECT            :2.16.840.1.101.3.4.3.18
 5995:d=5  hl=4 l=3309 prim:      OCTET STRING      [HEX DUMP]:9D3BEC384725B1BB2FA9C1F8D2A02714F0882
```

对照上一节 RFC 9882 的规定，可以确认以下几点：

- SignerInfo 的 version 为 1，sid 使用签名证书的签发者名称加序列号；
- digestAlgorithm 为 `sha512`，所在 SEQUENCE 长度为 11 字节，只包含 9 字节的 OID，说明 parameters 字段已省略；
- signedAttrs（`cont [ 0 ]`）共 183 字节，即 3 字节的标签与长度加 180 字节的内容，HSM 实际签名的就是这部分数据；
- `1.2.840.113549.1.9.52` 是 CMSAlgorithmProtection 属性，OpenSSL 3.0.2 不显示其名称。该属性在签名范围内再次记录了摘要算法 `sha512` 与签名算法 `id-ml-dsa-65`，用于防止算法替换；
- messageDigest 为 64 字节的 SHA-512 摘要，与 `sha512sum firmware.bin` 的结果一致；
- signatureAlgorithm 为 `2.16.840.1.101.3.4.3.18`（`id-ml-dsa-65`），同样不带 parameters 字段；signature 为 3309 字节的 ML-DSA-65 签名值。

CMS 签名生成完毕，下一节在设备端校验该签名。

### 4、终端设备如何校验CMS

#### (1) 设备端校验流程

设备端校验 CMS 签名有两个前提：设备中预置了受信任的证书（信任锚），本文为 `ota-signer.pem`，应保存在只读或受保护的存储区域；设备端的密码库支持 RFC 9882。设备收到 `firmware.bin` 与 `firmware.p7s` 后，按如下顺序校验：

```shell
解析 firmware.p7s，按 sid 在 certificates 中找到签名证书
    │
    ▼
确认签名证书由预置信任锚签发，检查有效期、密钥用途与扩展密钥用途
    │
    ▼
检查签名算法为 ML-DSA 且与证书公钥的参数集一致，摘要算法在 RFC 9882 允许的范围内
    │
    ▼
流式计算 firmware.bin 的 SHA-512，与 message-digest 属性比较
    │
    ▼
检查 content-type 与 CMSAlgorithmProtection 属性，对签名属性的 DER 编码做 ML-DSA 验签
```

任何一步失败都应拒绝安装固件。此外有两点需要在 CMS 之外设计：

- CMS 签名本身不能防止回滚。攻击者可以把旧版本固件与其合法签名一起推送给设备，因此固件版本号应放在签名覆盖的范围内，例如写入固件头或增加自定义签名属性，由设备与当前版本比较；
- 证书有效期检查依赖设备时钟。没有可靠时钟的设备需要另行确定有效期的检查方式。

校验流程明确后，下面分别使用 OpenSSL 与 JDK 实现。

#### (2) 离线校验：使用 OpenSSL 3.5 校验

因为开发本机使用 Ubuntu 22.04，其 OpenSSL 版本仅为 3.0，不支持校验 CMS 的 ML-DSA，因此在本机启用一个容器环境，容器镜像为 Ubuntu 26.04，其中自带 OpenSSL 3.5.5。整个环境模拟设备端，不连接 CloudHSM 即可校验。

执行如下命令，分别校验原始文件，同时针对原始文件第 150 MB 位置处改写了一个字节的模拟被篡改的文件做校验：

```shell
cp firmware.bin firmware-bad.bin
printf '\001' | dd of=firmware-bad.bin bs=1 seek=157286400 conv=notrunc 2>/dev/null

docker run --rm -v "$PWD":/work -w /work ubuntu:26.04 bash -c "
    apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssl >/dev/null 2>&1
    openssl version
    # 未改动的原始文件
    openssl cms -verify -binary -inform DER -in firmware.p7s -content firmware.bin \
        -CAfile ota-signer.pem -purpose codesign -out /dev/null
    # 改动过一个字节的文件
    openssl cms -verify -binary -inform DER -in firmware.p7s -content firmware-bad.bin \
        -CAfile ota-signer.pem -purpose codesign -out /dev/null"
```

返回结果如下：

```shell
OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)
CMS Verification successful
CMS Verification failure
40A70DFEE9710000:error:1700009E:CMS routines:CMS_SignerInfo_verify_content:verification failure:../crypto/cms/cms_sd.c:1083:
40A70DFEE9710000:error:1700006D:CMS routines:CMS_verify:content verify error:../crypto/cms/cms_smime.c:462:
```

原始文件校验成功，篡改后的文件因内容摘要与 message-digest 属性不一致而校验失败。各参数的含义如下：

- `-binary`：按二进制处理内容，不做 MIME 文本的换行规范化，固件等二进制文件必须指定；
- `-inform DER`：签名文件为 DER 编码；
- `-content`：分离式签名的原始文件；
- `-CAfile`：设备预置的信任锚证书；
- `-purpose codesign`：按代码签名用途校验证书。`openssl cms` 默认按电子邮件签名用途校验，而本文证书的扩展密钥用途为 codeSigning，不指定该参数时报告 `unsuitable certificate purpose`；
- `-out /dev/null`：丢弃输出的内容。分离式签名的输出就是 `-content` 指定的文件本身。

作为对照，改用基于 PKCS#7 接口的 `openssl smime` 命令，以相同参数校验未改动的原始文件。执行如下命令：

```shell
docker run --rm -v "$PWD":/work -w /work ubuntu:26.04 bash -c "
    apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssl >/dev/null 2>&1
    openssl smime -verify -binary -inform DER -in firmware.p7s -content firmware.bin \
        -CAfile ota-signer.pem -purpose codesign -out /dev/null"
```

返回结果如下：

```shell
Verification failure
40B78A9EAE760000:error:030000ED:digital envelope routines:evp_pkey_signature_init:provider signature not supported:../crypto/evp/signature.c:809:ML-DSA-65 verify_init:
40B78A9EAE760000:error:10800069:PKCS7 routines:PKCS7_signatureVerify:signature failure:../crypto/pkcs7/pk7_doit.c:1169:
40B78A9EAE760000:error:10800069:PKCS7 routines:PKCS7_verify:signature failure:../crypto/pkcs7/pk7_smime.c:344:
```

以上结果可以看出，即便升级到了 OpenSSL 3.5.5 版本，其 PKCS#7 接口不支持 ML-DSA 验签，所以不能使用 `openssl smime` 命令。设备端基于 OpenSSL 开发时，应调用 `CMS_verify()` 等 CMS 接口，而不是 `PKCS7_verify()`。

OpenSSL 的校验完成，下面使用 Java 实现相同的校验。

#### (3) 离线校验：使用 JDK 25 校验

> 本节涉及的代码：`cms/src/main/java/com/example/cloudhsm/mldsa/cms/CmsVerifier.java` 中的 `verify()` 方法，由 `CmsDemo.java` 的 `cms-verify` 子命令调用。

JDK 24 起内置 ML-DSA（JEP 497），本文使用 JDK 25，其 `CmsVerifier` 不加载 CloudHSM JCE Provider，也无需连接到 CloudHSM 加密机即可完成离线校验。Bouncy Castle 只负责解析 CMS 结构，SHA-512 摘要与 ML-DSA 验签都使用 JDK 25 内置的 SUN Provider。代码按照本节第 (1) 步的流程依次校验，核心部分如下：

```java
// 分离式签名：原始文件由验签方单独提供，并以流式方式参与摘要计算
CMSSignedData cms = new CMSSignedData(new CMSProcessableFile(dataPath.toFile()), Files.readAllBytes(cmsPath));

for (SignerInformation signer : cms.getSignerInfos().getSigners()) {
    X509CertificateHolder signerCert = cms.getCertificates().getMatches(signer.getSID()).iterator().next();

    // 1. 签名证书必须由设备预置的信任锚签发，且当前处于有效期内
    boolean chained = signerCert.getIssuer().equals(anchorHolder.getSubject())
            && signerCert.isSignatureValid(
                    new JcaContentVerifierProviderBuilder().setProvider("SUN").build(anchor.getPublicKey()))
            && signerCert.isValidOn(new Date());

    // 2. 只接受 ML-DSA 签名，且与签名证书的参数集一致
    String parameterSet = CmsSigner.parameterSetOf(signerCert.getSubjectPublicKeyInfo());
    boolean algorithmMatched = signer.getEncryptionAlgOID().equals(HsmMlDsaContentSigner.oid(parameterSet).getId());

    // 3. 重新计算文件摘要并与 message-digest 属性比较，再对签名属性做 ML-DSA 验签
    boolean valid = signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("SUN").build(signerCert));
}
```

上述代码为便于阅读省略了异常处理与结果输出，完整实现见源文件。其中 `signer.verify()` 由 Bouncy Castle 完成 message-digest 比较、content-type 与 CMSAlgorithmProtection 属性检查，以及对签名属性的 ML-DSA 验签。分别校验原始文件与篡改后的文件，执行如下命令：

```shell
# 取消 CloudHSM User 的登录凭证，确认本操作完全脱离 CloudHSM
unset HSM_USER HSM_PASSWORD

java -Xmx256m -jar $CMS_JAR cms-verify \
    --ca-cert-path ota-signer.pem \
    --data-path firmware.bin \
    --cms-path firmware.p7s

java -Xmx256m -jar $CMS_JAR cms-verify \
    --ca-cert-path ota-signer.pem \
    --data-path firmware-bad.bin \
    --cms-path firmware.p7s
```

返回结果如下：

```shell
签名证书: CN=OTA Firmware Signer ML-DSA-65,O=Example Corp,C=CN，参数集: ML-DSA-65
摘要算法 OID: 2.16.840.1.101.3.4.2.3，签名算法 OID: 2.16.840.1.101.3.4.3.18
验签结果: 签名有效
签名证书: CN=OTA Firmware Signer ML-DSA-65,O=Example Corp,C=CN，参数集: ML-DSA-65
摘要算法 OID: 2.16.840.1.101.3.4.2.3，签名算法 OID: 2.16.840.1.101.3.4.3.18
校验失败原因: message-digest attribute value does not match calculated value
验签结果: 签名无效
```

上述命令把 JVM 堆内存限制为 256 MB，仍然可以校验 300 MB 的固件文件。在本文第五章第 7 节直接对 300 MB 文件做纯 ML-DSA 验签时，JDK 25 需要约 1536 MB 堆内存；而在 CMS 中，固件文件只参与流式的 SHA-512 计算，ML-DSA 验签的对象只有 183 字节的签名属性。对于内存受限的终端设备，这是使用带签名属性的 CMS 封装的主要收益之一。

### 5、生产环境 CMS 签名改进建议——使用根 CA 与独立 OTA 签名证书

#### (1) 设置独立的证书体系 - 根 CA 与 OTA 签名证书

本章第 3 节的 Java 示例使用自签名 OTA 签名证书作为设备信任锚，适合展示 CMS 签名和验签流程，但不适合直接用于生产环境。该结构把长期信任锚与日常签名密钥合并成同一套密钥：OTA 证书到期、需要计划性轮换或发生泄露时，设备都需要更新信任锚，而下发新信任锚的软件包本身又依赖旧私钥签名。

生产环境建议采用两级证书结构，将长期信任锚与日常 OTA 签名密钥分离：

```shell
设备安全预置的根 CA 证书
    │  使用 CloudHSM 中的 ML-DSA-87 根 CA 私钥签发
    ▼
OTA 代码签名证书（CA=false，公钥为 ML-DSA-65）
    │  使用 CloudHSM 中的 ML-DSA-65 OTA 私钥签署 CMS
    ▼
firmware.p7s（携带 OTA 代码签名证书）
```

根 CA 证书与 OTA 代码签名证书承担不同职责，建议设置以下 X.509 扩展：

| 对比 | 根 CA 证书 | OTA 代码签名证书 |
| --- | --- | --- |
| 对应私钥 | ML-DSA-87 根 CA 私钥 | ML-DSA-65 OTA 私钥 |
| `BasicConstraints` | `critical, CA=true`，不设置中间 CA 时可限制 `pathLenConstraint=0` | `critical, CA=false` |
| `KeyUsage` | `critical, keyCertSign`；使用证书吊销列表时增加 `cRLSign` | `critical, digitalSignature` |
| `ExtendedKeyUsage` | 通常不设置 | `codeSigning` |
| `SubjectKeyIdentifier` | 根 CA 公钥标识符 | OTA 公钥标识符 |
| `AuthorityKeyIdentifier` | 指向自身的 `SubjectKeyIdentifier` | 指向根 CA 的 `SubjectKeyIdentifier` |
| 签名者 | 根 CA 私钥自签名 | 根 CA 私钥签名 |
| 设备中的位置 | 预置在受保护的信任存储中 | 不固定预置，由 CMS 携带 |

`CA=true`、`CA=false`、`digitalSignature` 和 `codeSigning` 都是 X.509 证书扩展，不是 CloudHSM 密钥属性。CloudHSM JCE Provider SDK 5 或 CloudHSM CLI 只负责保存密钥并执行 ML-DSA 签名；证书扩展由 Java 和 Bouncy Castle 等应用程序在构造 `TBSCertificate` 时设置。CA 私钥签名的对象也不是单独的公钥，而是包含主体公钥、签发者、主体、序列号、有效期和证书扩展的完整 `TBSCertificate` DER 编码。

根 CA 使用 ML-DSA-87、OTA 签名密钥使用 ML-DSA-65 时，设备端密码库必须同时支持两个参数集：ML-DSA-87 用于验证 OTA 代码签名证书，ML-DSA-65 用于验证固件 CMS 签名。

#### (2) 业务流程

其核心流程如下：

- 1、先创建根 CA 密钥对，使用安全强度最高的 ML-DSA-87 参数集（获得私钥和公钥），根 CA 私钥在 CloudHSM 中设置 `sign=true`、`extractable=false`，并启用使用类和管理类仲裁；
- 2、基于根 CA 密钥对创建自签名的根 CA 证书（获得根 CA 证书），在 X.509 证书中设置 `CA=true` 和 `keyCertSign`；
- 3、将根 CA 证书以硬件内置的方式植入终端设备的只读区域或其他受保护的信任存储中；

由此根 CA 证书就绪。接下来继续准备 OTA 代码签名证书：

- 4、创建专用于 OTA 升级的密钥对，使用安全强度适中的 ML-DSA-65 参数集（获得私钥和公钥）；
- 5、使用根 CA 私钥，为 OTA 专用公钥签发 OTA 代码签名证书（获得 OTA 代码签名证书），在 X.509 证书中设置 `CA=false`、`digitalSignature` 和 `codeSigning`；

由此 OTA 代码签名证书就绪。下面签发软件包：

- 6、日常发版时，使用 OTA 专用密钥对的私钥，对要发布的软件包（固件）生成 ML-DSA-65 算法的 CMS 签名；
- 7、组装 `.p7s` 签名文件，组装时携带 OTA 代码签名证书；

如果只需要续期 OTA 代码签名证书，流程是：

- 8、在 OTA 私钥仍然安全的前提下，使用根 CA 私钥为原 OTA 公钥重新签发新版 OTA 代码签名证书，并将新版证书放入最终固件的 `.p7s` 结构中。

如果需要轮换 OTA 密钥，或者原 OTA 私钥已经泄露，流程是：

- 9、创建新的 OTA 专用 ML-DSA-65 密钥对，使用根 CA 私钥为新公钥签发新的 OTA 代码签名证书，并将新证书放入最终固件的 `.p7s` 结构中；同时通过设备端的失效机制拒绝旧证书或旧密钥签署的后续固件。

#### (3) 设备预置根证书时的 CMS 校验流程

采用上述两级结构时，`firmware.p7s` 只需要携带 OTA 代码签名证书，根 CA 证书是提前内置到设备中的。CMS 中的所有证书都属于不可信输入，设备都需要校验。

设备收到 `firmware.bin` 与 `firmware.p7s` 后，建议按以下顺序校验：

```shell
从 firmware.p7s 中取得 OTA 代码签名证书
    │
    ▼
以设备预置的根 CA 证书为信任锚校验证书签名和证书链
    │
    ▼
检查 OTA 证书的有效期、CA=false、digitalSignature 和 codeSigning
    │
    ▼
检查证书公钥为允许的 ML-DSA 参数集，CMS 签名算法与证书公钥一致
    │
    ▼
流式计算 firmware.bin 的 SHA-512，与 signedAttrs 中的 message-digest 比较
    │
    ▼
使用 OTA 证书中的 ML-DSA-65 公钥校验 signedAttrs 的签名
    │
    ▼
检查固件版本、最低安全版本和防回滚计数器后再安装
```

#### (4) OTA 证书续期、密钥轮换与泄露处置

证书续期与密钥轮换是两个不同的操作：

| 场景 | 处理方式 |
| --- | --- |
| 证书即将到期，OTA 私钥仍然安全 | 可以继续使用原密钥对，由根 CA 为原公钥重新签发新版 OTA 代码签名证书 |
| 计划性轮换 OTA 密钥 | 在 CloudHSM 中生成新的 ML-DSA-65 密钥对，由根 CA 为新公钥签发新证书 |
| OTA 私钥疑似或确认泄露 | 立即生成新密钥对和新证书，并通过受信任机制使设备拒绝旧证书或旧密钥签署的后续固件 |
| 根 CA 私钥泄露 | 现有信任体系失效，需要更新设备信任锚；应预先设计双信任锚槽位或受旧根授权的根证书更新机制 |

引入根 CA 后，轮换 OTA 密钥不再要求更换设备内置的根 CA 证书，但根 CA 不会自动使旧 OTA 证书失效。只要旧证书仍在有效期内，设备仍可能接受泄露的旧私钥生成的签名。因此，生产环境还需要选择并实现至少一种失效机制，例如：

- 由根 CA 签名的证书吊销列表，并为离线设备设计可信的吊销列表更新机制；
- 保存在设备受保护存储中的 OTA 签名证书序列号拒绝列表；
- 单调递增的签名密钥代次，设备拒绝低于当前代次的签名者；
- 与最低固件安全版本结合的签名者允许列表，并防止攻击者回滚到仍信任旧证书的固件版本。

仅依赖证书有效期不能完整处理私钥泄露，尤其是设备没有可靠时钟时。设备还需要安全时钟、单调计数器或由根 CA 签名的可信时间和版本元数据，避免因时间不可信而跳过有效期检查。

#### (5) 在 CloudHSM 上对根 CA 私钥实施仲裁保护

根 CA 公钥和根 CA 证书需要分发到设备，不要求保密；需要额外保护的是根 CA 私钥。攻击者一旦控制根 CA 私钥，就可以签发任意 OTA 代码签名证书。根 CA 私钥使用频率很低，适合使用 CloudHSM Client SDK 5 的仲裁认证（quorum authentication，即 M of N 审批）限制调用。

CloudHSM 的密钥仲裁值在密钥生成、导入或解封装时设置，分为两类：

- 使用类仲裁值控制 `key sign` 等签名操作；
- 管理类仲裁值控制 `key share`、`key unshare`、`key set-attribute`、`key wrap` 和 `key unwrap`。

仲裁值不能超过与私钥关联的用户数，即密钥属主与共享用户总数，最大值为 8。下面假设已经创建属主 CU `root-ca-owner` 与两个审批人 CU `root-ca-approver1`、`root-ca-approver2`。以属主 CU 登录 CloudHSM CLI 后，执行如下命令生成根 CA 密钥对：

```shell
key generate-asymmetric-pair ml-dsa \
    --mldsa-algorithm ML-DSA-87 \
    --public-label root-ca-public \
    --private-label root-ca-private \
    --public-attributes verify=true \
    --private-attributes sign=true extractable=false \
    --share-crypto-users root-ca-approver1 root-ca-approver2 \
    --use-private-key-quorum-value 2 \
    --manage-private-key-quorum-value 2
```

各参数的含义如下：

- `--mldsa-algorithm ML-DSA-87`：根 CA 使用寿命较长，选择安全强度最高的 ML-DSA 参数集；
- `--share-crypto-users`：把根 CA 私钥共享给两名审批人，使属主和共享用户总数达到 3；
- `--use-private-key-quorum-value 2`：每次使用根 CA 私钥签名需要 2 个批准。官方示例中申请令牌的属主本人的批准也计入，因此属主之外至少还需 1 名审批人；如果要求属主之外两人批准，应设为 3；
- `--manage-private-key-quorum-value 2`：修改共享关系、密钥属性以及执行封装和解封装等管理操作需要 2 个批准，计数方式同上。

每个拟担任审批人的 CU 都需要在 HSM 外生成并妥善保管仲裁私钥，再把对应公钥注册到 CloudHSM。`user change-quorum token-sign register` 不是无参数命令，注册时需要同时提供公钥和已经签署的注册令牌：

```shell
user change-quorum token-sign register \
    --public-key <approver-public-key.pem> \
    --signed-token <signed-registration-token.json>
```

签发根 CA 证书或 OTA 代码签名证书时，属主 CU 先为根 CA 私钥生成 `key-usage` 仲裁令牌。生产环境建议使用唯一的 `key-reference`，避免重复标签选中错误密钥：

```shell
export ROOT_CA_KEY_REFERENCE=<root-ca-private-key-reference>

quorum token-sign generate \
    --service key-usage \
    --token /tmp/root-ca-token.json \
    --filter key-reference=${ROOT_CA_KEY_REFERENCE}
```

属主把未签名令牌交给审批人。审批人在 HSM 外使用各自的仲裁私钥签署令牌中的待签名数据，并将审批人用户名和 Base64 签名按 CloudHSM 令牌格式写入审批文件。达到仲裁值后，属主在同一个 CloudHSM CLI 登录会话中提交审批文件并签署 `TBSCertificate`：

```shell
crypto sign ml-dsa \
    --key-filter key-reference=${ROOT_CA_KEY_REFERENCE} \
    --data-type raw \
    --hash-function shake256 \
    --data-path tbs.der \
    --approval /tmp/root-ca-token-signed.json \
    | jq -r '.data.signature' | base64 -d > certificate.sig
```

该命令只输出 ML-DSA 签名值，不会自动生成 X.509 证书。应用程序还需要把原始 `TBSCertificate`、不带 parameters 字段的 ML-DSA 签名算法标识符和 `certificate.sig` 组装为完整证书。根 CA 证书和 OTA 代码签名证书都遵循这一过程，区别在于 `TBSCertificate` 的字段与扩展不同。

仲裁令牌与当前 CloudHSM CLI 登录会话、`key-usage` 服务和指定根 CA 私钥绑定，并且成功执行一次操作后失效。但是，生成令牌时没有传入 `tbs.der`，因此仲裁审批不等于审批人已经审核了具体证书内容。组织流程还应要求审批人在签署仲裁令牌前核对以下信息：

- `tbs.der` 的 SHA-256 或 SHA-512 摘要；
- 证书主题、签发者、序列号和有效期；
- 主体公钥指纹与 ML-DSA 参数集；
- `BasicConstraints`、`KeyUsage` 和 `ExtendedKeyUsage`；
- 变更工单、签发原因和证书使用范围。

#### (6) 仲裁不能覆盖的风险与当前示例范围

CloudHSM 仲裁认证不能覆盖所有根 CA 风险，还需要配合以下措施：

- `key delete` 不属于密钥管理仲裁保护范围，并且只有密钥属主可以删除密钥。`root-ca-owner` 的凭证应单独保管、平时不登录；根 CA 上线后应确认集群备份已经包含该密钥，并定期演练从备份恢复集群后的证书签发；
- CloudHSM admin 可以在不提供原密码的情况下修改其他用户密码。仅妥善保管单个 admin 密码不足以满足 M of N 管理目标，应创建多个独立 admin，并对 `user` 服务启用管理员仲裁，使 `user create`、`user delete`、`user change-password` 和 `user change-mfa` 等操作也需要多人批准；
- CloudHSM 仲裁令牌只能在 CloudHSM CLI 中使用，不能传递给 JCE Provider 应用程序。因此，根 CA 证书自签名和 OTA 代码签名证书签发需要通过 CloudHSM CLI 完成，日常固件 CMS 签名仍使用 JCE Provider SDK 5 与 OTA 私钥；
- 根 CA 私钥应只用于签发根 CA 自签名证书、OTA 代码签名证书和必要的吊销数据，不能用于日常固件 CMS 签名。

综上所述，本节介绍了生产环境证书体系设计，将本节方案投入生产前，需要补充根 CA 证书生成、OTA 代码签名证书签发、CLI 签名值回填、证书链验证、证书用途约束及旧签名密钥失效机制。

至此，本章完成了使用 CloudHSM 中的 ML-DSA 私钥生成 RFC 9882 格式的 CMS 签名，分别使用 OpenSSL 3.5 与 JDK 25 在不连接 CloudHSM 的环境中完成校验，并说明了生产环境中分离根 CA 与 OTA 签名密钥、使用仲裁保护根 CA 私钥以及轮换 OTA 签名密钥的方法。

## 七、整体环境升级 PQC 时关于 AWS 基础服务的升级建议

### 1、调用 AWS API 的服务的升级建议

在 AWS 环境上，除了 CloudHSM 使用的算法要升级到 PQC，基础环境也需要同步升级。这包括：所有调用 AWS API 的程序嵌入的 AWS SDK（如读写 S3 的程序），用户流量入口的 CloudFront CDN 服务和 ELB 负载均衡（含七层负载均衡 ALB 和四层负载均衡 NLB）。

在整个应用系统体系中，多个应用组件可能分别调用了 S3、消息服务、非关系型/键值数据库 DynamoDB 等。这些服务的接口包括控制平面和数据平面，它们都是 RESTful 形式的接口，与 HTTPS 端点建立 TLS 连接的过程都需要升级到 PQC 算法。AWS 正在所有面向客户的服务端点上逐步部署 ML-KEM 混合密钥交换，因此需要在客户端程序中，更新嵌入的 AWS SDK 到当前最新版，并重新构建编译软件代码。由此，应用程序调用 API 时，将会使用 TLS 1.3 和 PQC 算法与 AWS 的控制平面和数据平面建立联系。

此外，与本文讨论的 JDK 版本选择问题类似，如果您使用的开发语言框架的网络层是依赖 OpenSSL 的，您还需要升级 OpenSSL  到 3.5 或更高版本。如果您用到的开发框架是自身有网络库不依赖 OpenSSL，那么直接升级到最新版开发框架即可。

### 2、AWS 托管服务升级建议

针对七层负载均衡 ALB，为了保持对老客户端 TLS 1.2 的向下兼容，推荐使用 `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` TLS 安全策略。该策略同时支持 TLS 1.3 和 TLS 1.2，并提供混合后量子密钥交换。客户端同时支持 TLS 1.3 与 ML-KEM 时，可以协商 `X25519MLKEM768`、`SecP256r1MLKEM768` 或 `SecP384r1MLKEM1024` 混合密钥交换组；支持 TLS 1.3 但不支持 ML-KEM 的客户端会使用经典密钥交换；仅支持 TLS 1.2 的旧客户端仍可连接，但该连接不具备后量子密钥交换能力。如果业务要求使用 FIPS 安全策略，应选择 `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`。

针对四层负载均衡 NLB，推荐使用相同的 `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` TLS 安全策略；需要 FIPS 安全策略时，选择 `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`。这些策略仅适用于配置了 TLS 监听器、由 NLB 终止 TLS 连接的场景。如果 NLB 使用 TCP 监听器透传加密流量，TLS 与 PQC 算法由后端应用负责配置，NLB 本身不参与协商。

针对 CloudFront CDN 服务，为支持 TLS 1.3 且向下兼顾 TLS 1.2 客户端，推荐使用 `TLSv1.2_2025` 安全策略；如果能够确认所有客户端均支持 TLS 1.3，可以选择更严格的 `TLSv1.3_2025`。CloudFront 的查看器到边缘节点连接默认支持 TLS 1.3，并在客户端支持时使用混合后量子密钥交换；安全策略主要决定允许回落到的最低 TLS 版本和密码套件。需要注意，本策略只针对绑定了自有域名 CNAME 的发布点才有效，此时自定义 SSL/TLS 证书时才能选择上述安全策略，如果一个 CDN 发布点没有绑定任何域名，而是使用 AWS 默认的 `*.cloudfront.net` 证书时，CloudFront 会把安全策略固定为 `TLSv1`。

## 八、参考文档

NIST FIPS 204，Module-Lattice-Based Digital Signature Standard（ML-DSA 标准，含 external μ 的计算定义）

[https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)

NIST FIPS 203，Module-Lattice-Based Key-Encapsulation Mechanism Standard（ML-KEM 标准）

[https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)

NIST FIPS 202，SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions（SHAKE256 定义）

[https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)

NIST IR 8547，Transition to Post-Quantum Cryptography Standards（RSA、ECDSA 等算法的弃用与禁用时间表）

[https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)

欧盟委员会与 NIS Cooperation Group，A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography（欧盟成员国和关键基础设施迁移时间表）

[https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)

英国国家网络安全中心，Timelines for migration to post-quantum cryptography（英国 PQC 迁移阶段与 2035 年目标）

[https://www.ncsc.gov.uk/guidance/pqc-migration-timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)

加拿大政府，Migrating the Government of Canada to Post-Quantum Cryptography: Security Policy Implementation Notice（联邦政府系统的强制里程碑、采购与报告要求）

[https://www.canada.ca/en/government/system/digital-government/policies-standards/spin/migrating-government-canada-post-quantum-cryptography.html](https://www.canada.ca/en/government/system/digital-government/policies-standards/spin/migrating-government-canada-post-quantum-cryptography.html)

澳大利亚信号局，Planning for post-quantum cryptography（ISM 配套迁移时间表）

[https://www.cyber.gov.au/business-government/secure-design/planning-post-quantum-cryptography](https://www.cyber.gov.au/business-government/secure-design/planning-post-quantum-cryptography)

RFC 9881，ML-DSA 在 X.509 公钥基础设施中的算法标识符（SubjectPublicKeyInfo 结构与禁用 HashML-DSA 的规定）

[https://www.rfc-editor.org/rfc/rfc9881](https://www.rfc-editor.org/rfc/rfc9881)

RFC 9882，ML-DSA 在密码消息语法（CMS）中的使用规范（签名属性、摘要算法与算法标识符的要求）

[https://www.rfc-editor.org/rfc/rfc9882](https://www.rfc-editor.org/rfc/rfc9882)

RFC 5652，Cryptographic Message Syntax (CMS)（STD 70，含与 PKCS#7 的演进关系及签名计算方法）

[https://www.rfc-editor.org/rfc/rfc5652](https://www.rfc-editor.org/rfc/rfc5652)

RFC 2315，PKCS #7: Cryptographic Message Syntax Version 1.5

[https://www.rfc-editor.org/rfc/rfc2315](https://www.rfc-editor.org/rfc/rfc2315)

RFC 6211，CMS 算法标识符保护属性（CMSAlgorithmProtection）

[https://www.rfc-editor.org/rfc/rfc6211](https://www.rfc-editor.org/rfc/rfc6211)

RFC 8702，在 CMS 中使用 SHAKE 单向哈希函数（`id-shake256` 摘要算法标识符）

[https://www.rfc-editor.org/rfc/rfc8702](https://www.rfc-editor.org/rfc/rfc8702)

NIST SP 800-107 Rev.1，Recommendation for Applications Using Approved Hash Algorithms（SHA-2 系列的安全强度）

[https://csrc.nist.gov/pubs/sp/800/107/r1/final](https://csrc.nist.gov/pubs/sp/800/107/r1/final)

AWS CloudHSM 官方文档：Client SDK 5 与 HSM 机型的兼容性

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/sdk5-hsm-types.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/sdk5-hsm-types.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 生成 ML-DSA 密钥对

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-generate-asymmetric-pair-mldsa.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-generate-asymmetric-pair-mldsa.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 以 ML-DSA 机制生成签名（含 OpenSSL 计算 external μ 的示例）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-sign-mldsa.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-sign-mldsa.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 校验 ML-DSA 签名

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-verify-mldsa.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-verify-mldsa.html)

AWS CloudHSM 官方文档：CloudHSM CLI 的 quorum 命令类别（各服务受仲裁保护的操作）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-qm.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-qm.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 为 CU 设置密钥仲裁认证

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/key-quorum-auth-chsm-cli-first-time.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/key-quorum-auth-chsm-cli-first-time.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 导出非对称密钥（key generate-file）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-generate-file.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-generate-file.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 列出密钥（key list）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-list.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-list.html)

AWS CloudHSM 官方文档：Client SDK 5 配置工具参数（configure-cli、configure-jce 等）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/configure-tool-params5.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/configure-tool-params5.html)

AWS CloudHSM 官方文档：客户端密钥持久性设置（密钥可用性检查）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/working-client-sync.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/working-client-sync.html)

AWS CloudHSM 官方文档：安装 Client SDK 5 的 JCE Provider（支持的 JDK 版本与登录凭证）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-library-install_5.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-library-install_5.html)

AWS CloudHSM 官方文档：Client SDK 5 JCE Provider 支持的机制（ML-DSA 签名类型与 KeyFactory 限制）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-lib-supported_5.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-lib-supported_5.html)

AWS CloudHSM 官方文档：Client SDK 5 JCE Provider 支持的密钥类型（ML-DSA 在 FIPS 模式下的可用时间）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-lib-keys_5.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-lib-keys_5.html)

AWS CloudHSM 官方文档：Client SDK 5 JCE Provider 支持的密钥属性（TOKEN 等属性的默认值）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-lib-attributes_5.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/java-lib-attributes_5.html)

AWS CloudHSM 官方文档：Client SDK 历史版本发布说明

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/client-version-previous.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/client-version-previous.html)

AWS CloudHSM JCE 官方示例代码（sdk5 分支）

[https://github.com/aws-samples/aws-cloudhsm-jce-examples/tree/sdk5](https://github.com/aws-samples/aws-cloudhsm-jce-examples/tree/sdk5)

AWS CloudHSM JCE 官方示例代码：ML-DSA 生成密钥、纯 ML-DSA 与 external μ 签名示例 MldsaOperationsRunner.java

[https://github.com/aws-samples/aws-cloudhsm-jce-examples/blob/sdk5/src/main/java/com/amazonaws/cloudhsm/examples/MldsaOperationsRunner.java](https://github.com/aws-samples/aws-cloudhsm-jce-examples/blob/sdk5/src/main/java/com/amazonaws/cloudhsm/examples/MldsaOperationsRunner.java)

AWS KMS 官方文档：AWS KMS 中的后量子密钥（ML-KEM 与 ML-DSA）

[https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html)

AWS SDK 与工具官方文档：启用混合后量子 TLS（含 AWS CRT HTTP 客户端要求）

[https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html](https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html)

Amazon Corretto 25 下载列表

[https://docs.aws.amazon.com/corretto/latest/corretto-25-ug/downloads-list.html](https://docs.aws.amazon.com/corretto/latest/corretto-25-ug/downloads-list.html)

OpenJDK JEP 497：Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm（JDK 内置 ML-DSA）

[https://openjdk.org/jeps/497](https://openjdk.org/jeps/497)

OpenJDK JEP 527：TLS 1.3 的后量子混合密钥交换

[https://openjdk.org/jeps/527](https://openjdk.org/jeps/527)

OpenJDK JEP 472：为限制使用 JNI 做准备（Enable-Native-Access 清单项的来源）

[https://openjdk.org/jeps/472](https://openjdk.org/jeps/472)

OpenSSL 3.5 发布说明（内置 ML-DSA、ML-KEM、SLH-DSA）

[https://openssl-library.org/news/openssl-3.5-notes/](https://openssl-library.org/news/openssl-3.5-notes/)

OpenSSL 3.5 `openssl cms` 命令手册（含 `-verify`、`-binary`、`-purpose` 等参数）

[https://docs.openssl.org/3.5/man1/openssl-cms/](https://docs.openssl.org/3.5/man1/openssl-cms/)

Bouncy Castle Java 版本下载与发布说明

[https://www.bouncycastle.org/download/bouncy-castle-java/](https://www.bouncycastle.org/download/bouncy-castle-java/)

Ubuntu 各版本 OpenSSL 软件包发布记录（Launchpad）

[https://launchpad.net/ubuntu/+source/openssl](https://launchpad.net/ubuntu/+source/openssl)

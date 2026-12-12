# 在 CloudHSM 上使用 PQC 量子安全算法 ML-DSA 密钥做签名和校验

## 一、背景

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

对小文件做签名时候，可以直接把整个文件用 `raw` 模式通过网络传给 CloudHSM，但此时单次签名的数据长度存在上限。本文实测 ML-DSA-65 密钥在 `raw` 模式下最多可以签名 12636 字节的数据，数据达到 12637 字节时，CLI 返回 `An error occurred while signing`，CLI 日志 `/opt/cloudhsm/run/cloudhsm-cli.log` 中记录的固件错误如下：

```shell
ML-DSA Sign operation received firmware error: Input data or parameter is not valid for this operation. Internal error code: 0x00000081
```

该文件大小上限未在官方文档中公布，可能随参数集、SDK 与固件版本变化。因此，对于大文件签名，例如固件升级包这类几十 MB 到几百 MB 的文件，应先对被签名文件做处理，然后再送给 CloudHSM的模式。

过去用的比较多的是在应用层先计算 SHA-256 摘要再签名的做法，再以 `raw` 模式将整个摘要送进 CloudHSM 做签名，这样得到的签名是事实上是对 SHA256 摘要的签名。验签方在校验时候，必须按照预先约定的相同的摘要算法计算摘要。这种方式与标准 ML-DSA 验签流程不兼容，因此不推荐使用。

#### (2) FIPS 204 中定义的两种对大文件签名的方法

FIPS 204 中定义了两种方式，一种是外部 μ（External μ），另一种是 HashML-DSA（预哈希）。二者均采用 SHAKE-256 算法。

SHAKE256 是 NIST 在 FIPS 202 标准（2015 年）中定义的一种可扩展输出函数（XOF，全称 Extendable-Output Function），属于 SHA-3 家族，底层采用 Keccak 海绵结构（Sponge Construction）。SHAKE256 的输出长度由调用方指定，可以是 32 字节、64 字节，也可以是任意更长的字节流。输出 64 字节就是 512 位（64 × 8 = 512），因此 FIPS 204 规定的 64 字节输出已经满足强度要求。

预哈希变体 HashML-DSA 可使用不同的域分隔符，但 CloudHSM 目前不支持，此外 RFC 9881 标准也禁止在 X.509 证书中使用 HashML-DSA。因此，目前在 CloudHSM 上完成 ML-DSA 签名时候，必须选择 external mu 算法，并严格遵循 CloudHSM 的计算要求。 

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

- 使用最新 JDK 25.0.5 以上版本，其网络库内置了 TLS 1.3 和 PQC 算法支持，在连接 AWS 服务 API 时候会自动启用 PQC 算法；具体发行版可以是 OpenJDK，也可以是 Amazon 的 JDK 发行版 Corretto；
- 使用 CloudHSM CLI 5.18.1 版本或更高；
- 使用 CloudHSM JCE Provider SDK 5.18.1 版本或更高，并开启静态编译，将 SDK 打包到 Jar 中；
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

Ubuntu LTS 版本在生命周期内只向 OpenSSL 实施安全补丁，不会升级大版本，因此 Ubuntu 22.04 与 24.04 无法通过 `apt` 升级 OpenSSL 获得支持 ML-DSA 的 OpenSSL。虽然如此，本文生成 ML-DSA 密钥并签名是不需要升级 OpenSSL 的。系统自带的 OpenSSL 3.0 虽然无法解析 ML-DSA 公钥和证书，但不影响 CloudHSM CLI 和 SDK 工作生成密钥和签名：CloudHSM CLI 与 JCE Provider SDK 的 ML-DSA 运算都在 HSM 内完成，客户端程序也不链接系统的 OpenSSL 库。执行如下命令查看 CloudHSM CLI 的动态库依赖：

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
- 如果希望不调用 CloudHSM ，而是在加密机之外的应用代码中用 OpenSSL 库解析 ML-DSA 公钥、用 OpenSSL 库 + 公钥进行验签，那么此时才需要最新 OpenSSL 3.5以上版本。

针对第二个场景，可不替换本机 OpenSSL 库，而是独立安装一个OpenSSL 3.5 版本，采用从源代码做编译并安装到 `/opt` 下的独立目录，这样不会覆盖系统自带的库。此外，也可以用容器方式，在本机启动一个 Ubuntu 26.04 容器，在其中运行 OpenSSL 软件库。

### 3、JDK 版本说明

调用 CloudHSM 有两层问题需要解决：

- Java 应用程序如何连接 CloudHSM 的 API，这个 TLS 连接是否支持 PQC 算法;
- 在 CloudHSM 加密机内如何生成 ML-DSA 密钥并签名。

需要区分的是，JDK 的版本是否内置后量子 TLS（PQ-TLS），影响的是应用通过 JSSE 连接到 CloudHSM 的 API 端点时候发起或接收的 TLS 连接，这是一个网络通道需求。第二点 CloudHSM 上的 ML-DSA 运算在 CloudHSM 内完成，并不依赖当前 JDK 是否支持 PQC 算法。所以二者是两个独立问题。虽然如此，第二点，JDK 的版本也有最低要求，受到整个 CloudHSM JCE Provider SDK 5.18.0 最低版本要求是 JDK 17。

如果选择 JDK 17 版本的话，由于内置的 JSSE 网络库是不支持 PQC 算法的，因此连接到 CloudHSM API 是不安全的。此时可以使用 AWS SDK for Java 2.x 的 AWS CRT HTTP 客户端（2.35.11 及以上版本默认启用 PQ-TLS），这样建立 TLS 的过程不再由 JDK 17 的 JSSE 负责，而是改由 AWS CRT 实现。此时的集成工作更加麻烦，只添加 pom.xml 依赖不会改变 AWS SDK 的行为，而是代码里要用 `AwsCrtAsyncHttpClient.builder().build()` 构建 HTTP 客户端，并传给 KMS、S3 等服务客户端的 `.httpClient(...)`，才会走让当前 JDK 的网络连接满足 PQC 算法要求。这一个步骤会带来显著的应用程序改造需求。所以选择支持 PQC 的 JDK 版本意味着更少的改动。

此外，选择 JDK 版本的另一个考量点是长期支持（Long-Term Support，LTS）版本。OpenJDK 项目本身不对某个版本承诺长期维护，LTS 是 Oracle、Amazon、Red Hat 等发行方提供的支持承诺，各发行方均将 8、11、17、21、25 作为 LTS 版本，自 17 起按每两年一个 LTS 的节奏发布。Amazon Corretto 的 LTS 版本按季度提供性能与安全更新，并在季度周期之外发布紧急安全修复。所以选择 JDK 版本不能光考虑 PQC 支持，也要考虑 LTS 长周期支持。

综上所述，确认最低 JDK 版本的刚需是来自 JCE Provider SDK 5.18 系列要求的 JDK 17。在不改动网络连接代码的情况下，强烈选择高版本 JDK 25（OpenJDK 25.0.5）版本，内置了最新 TLS 库，满足以 TLS 1.3 和 PQC 算法连接到 AWS API。否则只选择最低 JDK 17 的话，还需要引入 AWS CRT 并改动网络连接池，工作量较大，因此不推荐 JDK 17版本。

综合对比如下：

| JDK 版本 | 代码兼容性 需要改造应用代码 | 满足 JCE Provider SDK 最低版本要求 | JDK 自身 JSSE PQC 支持 | 需要额外使用 AWS CRT改动网络栈 | 推荐 |
| --- | --- | --- | --- | --- | --- |
| 8或11 | 不用改造 | 否 | 否 | N/A |  |
| 17或21 | 需要改造 | 是 | 否 | 是 | |
| 25.0.5 | 需要改造 | 是 | 是 | 否 | 最佳推荐 |

基础环境介绍完毕，现在开始跑代码。

## 四、使用 CloudHSM CLI 生成 ML-DSA 密钥并做签名和校验

### 1、集群初始化和连接

假设已经创建好 CloudHSM，并完成了设备激活，同时创建了用于操作密钥的普通权限用户 `user01`。现在以 `user01` 身份登陆。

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

以上例子对小体积数据文件（raw模式传入）、大体积数据文件（external mu 模式计算 SHAKE-256）的验签都是采用的 CloudHSM CLI 来连接加密机做验签。ML-DSA 标准也允许不通过加密机，只在 OpenSSL 层面基于公钥做验签。这类需求因为设备端或第三方验签程序通常是终端设备，位于外部的网络环境、甚至是离线断网的环境，由此就不能连接到 CloudHSM 核心应用。因此这种场景校验时候，需要由高版本的 OpenSSL 来完成，要求版本大于 3.5，即可在本地完成离线校验。

本文前边所有实验运行环境是在 Ubuntu 22.04 的操作系统中，前文介绍过不方便升级本机 OpenSSL，因此选择在本机操作系统上，临时启动一个容器环境，容器镜像是 Ubuntu 26.04 系统，此镜像中系统自带的 OpenSSL 是 3.5.5 版本，满足对 ML-DSA 模式验签。

注意：OpenSSL 对 ML-DSA 的验签过程，不涉及 μ 的计算。

执行如下命令：

```shell
docker run --rm -v "$PWD":/work -w /work ubuntu:26.04 bash -c "
    apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssl >/dev/null 2>&1
    openssl version
    # 未改动的原始文件
    openssl pkeyutl -verify -pubin -inkey cli-ml-dsa-65-public.pem -rawin -in firmware.bin -sigfile firmware.sig
    # 前一个实验改动过几个字节的文件
    openssl pkeyutl -verify -pubin -inkey cli-ml-dsa-65-public.pem -rawin -in firmware-bad.bin -sigfile firmware.sig"
```

返回结果如下：

```shell
OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026) # 验证 OpenSSL 版本
Signature Verified Successfully # 原始文件校验成功
Signature Verification Failure  # 改动过几个字节的文件校验失败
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

JDK 25 的 SUN Provider 提供名为 `SHAKE256-512` 的 `MessageDigest`，即输出 64 字节的 SHAKE256，不需要引入第三方库，也无需 OpenSSL 库，因此本机不需要升级  OpenSSL 版本。`compute()` 的核心代码如下：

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
# 取消之前代码运行环境设置的 CloudHSM User 登陆密码，由此可确认本操作完全脱离 CloudHSM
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

Java 生成的签名同样可以用第四章第 6 节的 OpenSSL 3.5.5 命令来做验签成功。同一个文件的签名，在离线验签场景，OpenSSL 库和 JDK 25 都可以做验签。

## 六、封装 PKCS#7

### 1、PKCS7和CMS是什么，区别是什么

第四章与第五章生成的是 3309 字节的裸签名值，其中只有签名运算的结果，不包含签名者身份、签名算法、摘要算法和签名时间等信息，验签方必须通过额外的约定获取这些信息。在 OTA 固件分发、代码签名、电子邮件签名等场景中，通常把签名值、签名者证书和签名属性按标准格式封装在同一个文件中，这一格式就是 PKCS#7 及其后续标准 CMS。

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

但是对 ML-DSA 而言，需要明确区分这两个名称：

- RFC 9882 定义的是 ML-DSA 在 CMS 中的使用规则，没有针对 PKCS#7 1.5 的规范；
- 密码库中的 PKCS#7 与 CMS 往往是两套独立的实现。本文实测，OpenSSL 3.5.5 的 `openssl cms` 命令可以校验 ML-DSA 签名，而基于旧版 PKCS#7 接口的 `openssl smime` 命令对同一文件验签失败，详见本章第 4 节。

所以，本章标题沿用 PKCS#7 这一习惯称呼，正文统一使用 CMS SignedData。在选择签名方与设备端的密码库时，须确认其 CMS 实现支持 RFC 9882。下一节介绍 CMS SignedData 的封装结构。

### 2、CMS封装结构是什么、ML-DSA的封装格式是什么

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

根据 `eContent` 是否存在，CMS 签名分为两种形式：封装式签名把内容放入 `eContent`，签名文件中同时包含内容和签名；分离式签名（Detached Signature）省略 `eContent`，内容与签名文件分开存放。OTA 固件包体积较大，并且设备通常需要直接读取固件文件，因此本文采用分离式签名，生成 `firmware.bin` 与 `firmware.p7s` 两个文件。

RFC 5652 第 5.4 节规定了两种签名计算方式，区别在于 SignerInfo 中是否包含签名属性 `signedAttrs`：

- 不包含签名属性时，签名直接覆盖被签名的内容。对于纯 ML-DSA 而言，这意味着整个固件文件都要交给签名算法，大文件必须采用第二章第 4 节的 external μ 方式；
- 包含签名属性时，签名方先用 `digestAlgorithm` 对内容计算摘要，将摘要写入 message-digest 属性，再对签名属性的完整 DER 编码做签名。DER 编码时使用 `SET OF` 的通用标签 `0x31`，而不是最终报文中隐式标签 `[0]` 对应的 `0xA0`。验签方重新计算内容摘要并与 message-digest 属性比较，再校验签名。

RFC 9882 推荐使用签名属性。采用签名属性时，大文件的签名流程如下：

```shell
firmware.bin（300 MB）
    │  在应用服务器本地以流式方式计算 SHA-512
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

| 字段 | RFC 9882 规定 | 本文取值 |
| --- | --- | --- |
| signatureAlgorithm | 必须为 `id-ml-dsa-44`、`id-ml-dsa-65`、`id-ml-dsa-87` 之一，parameters 字段必须省略 | `id-ml-dsa-65`（`2.16.840.1.101.3.4.3.18`） |
| 签名模式 | 只使用纯 ML-DSA，不定义 HashML-DSA；上下文字符串为空 | 纯 ML-DSA，空上下文 |
| digestAlgorithm | 必须支持 SHA-512，应当支持 SHAKE256；ML-DSA-65 可选 SHA-384、SHA-512、SHA3-384、SHA3-512、SHAKE256；parameters 字段必须省略 | SHA-512（`2.16.840.1.101.3.4.2.3`） |
| signedAttrs | 推荐使用，使用时至少包含 content-type 与 message-digest；应当包含 RFC 6211 定义的 CMSAlgorithmProtection 属性，防止算法替换攻击 | content-type、signing-time、message-digest、CMSAlgorithmProtection |
| 不使用 signedAttrs 时 | 签名覆盖完整内容；digestAlgorithm 仍须填写 SHA-512，验签方忽略该字段 | 不采用 |

关于摘要算法，需要注意以下两点：

- 摘要算法的强度会限制整体签名强度。ML-DSA-65 的碰撞强度参数 λ 为 192 位，要求摘要输出不少于 384 位，因此 RFC 9882 没有为 ML-DSA-65 列出 SHA-256，验签方可以拒绝这类组合。基于 ECDSA P-256 的现有 PKCS#7 代码通常使用 SHA-256，迁移时必须同时修改摘要算法；
- CMS 层的 SHA-512 与 ML-DSA 内部的 SHAKE256 属于两个层次。前者对固件内容计算摘要并写入签名属性，后者是 ML-DSA 算法对签名属性计算 μ 时使用的哈希函数。

签名属性只有一二百字节，远小于 HSM 在 raw 模式下 12636 字节的上限，因此直接以 raw 模式交给 HSM 签名即可，不需要计算 external μ。RFC 9882 第 5 节也允许对 DER 编码的签名属性计算 external μ 后再交给 HSM，但在签名属性场景下收益有限。

CMS SignedData 与第四章、第五章的独立签名文件对比如下：

| 对比 | 独立签名文件（第四章、第五章） | CMS SignedData（本章） |
| --- | --- | --- |
| 签名文件内容 | 签名值 | 签名值、签名证书、签名属性、算法标识 |
| 签名者与算法信息 | 需要在签名文件之外约定 | 签名文件自描述 |
| 发送给 HSM 的数据 | 完整文件（raw）或 64 字节的 μ | 183 字节的签名属性 |
| 签名方对大文件的处理 | 使用公钥与 SHAKE256 计算 μ | 计算 SHA-512 摘要 |
| 验签方对大文件的处理 | 纯 ML-DSA 验签需处理整个文件，JDK 25 实测需要约 4 到 5 倍文件大小的堆内存 | 流式计算 SHA-512，再对签名属性验签，实测 256 MB 堆内存可以校验 300 MB 文件 |
| 签名文件大小 | 3309 字节 | 本文实测 9308 字节，其中签名证书 5619 字节 |

封装格式明确后，下一节使用 JCE Provider SDK 生成符合 RFC 9882 的 CMS 签名。

### 3、如何用JCE Provider SDK实现CMS

#### (1) 引入 Bouncy Castle 组装 CMS 结构

> 本节涉及的代码：`cms/pom.xml`，以及 `cms/src/main/java/com/example/cloudhsm/mldsa/cms/HsmMlDsaContentSigner.java`。

JCE Provider SDK 5 只提供 `ML-DSA`、`ML-DSA-EXTERNAL-MU` 等签名原语，SDK 的 Jar 包中没有生成 CMS 的类；JDK 也没有公开的 CMS API，`sun.security.pkcs` 包属于 JDK 内部实现，不适合在业务代码中使用。因此本章使用 Bouncy Castle 的 `bcpkix` 库组装 X.509 证书与 CMS 结构，签名运算仍由 CloudHSM 完成。

为了不让第五章的程序引入 Bouncy Castle，本章代码放在仓库的 `cms` 子目录中，作为独立的 Maven 项目构建，生成独立的 Jar 包。第五章仓库根目录的 `pom.xml` 与 `target/cloudhsm-ml-dsa.jar` 保持不变。本章代码复用第五章 `CloudHsmMlDsa.java` 中的密钥检索与 HSM 签名方法，`cms/pom.xml` 通过 `build-helper-maven-plugin` 将第五章的源码目录 `../src/main/java` 一并加入编译，不需要复制代码，也不需要先安装第五章的构建产物。项目结构如下：

```shell
cloudhsm-pqc-ml-dsa
├── pom.xml                          # 第五章，不依赖 Bouncy Castle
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

签发证书时写入输出流的是 TBSCertificate（证书中待签名的部分），生成 CMS 时写入的是 DER 编码的签名属性，二者都只有几 KB 以内。固件文件的 SHA-512 摘要由 Bouncy Castle 调用 JDK 的 SUN Provider 在本地计算，固件内容不会发送给 HSM。

依赖与签名适配完成后，下面签发签名证书。

#### (2) 使用 HSM 内的 ML-DSA 私钥签发签名证书

> 本节涉及的代码：`cms/src/main/java/com/example/cloudhsm/mldsa/cms/CmsSigner.java` 中的 `createSelfSignedCertificate()` 方法，由 `CmsDemo.java` 的 `gen-cert` 子命令调用。

SignerInfo 通过签发者名称加序列号或主题密钥标识符定位签名证书，OpenSSL 的 `openssl cms -verify` 也需要从 X.509 证书中获取公钥，不能直接使用 PEM 格式的裸公钥。因此生成 CMS 之前，需要先为第五章生成的 `java-ml-dsa-65-public` 公钥签发证书。

本节为了简化演示，用 HSM 内的 `java-ml-dsa-65-private` 私钥签发自签名证书，该证书同时作为 CMS 的签名证书和设备端预置的信任锚。证书的主要扩展如下：

```java
builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning));
builder.addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(spki));

// TBSCertificate 的 DER 编码交给 HSM 做纯 ML-DSA 签名
return builder.build(new HsmMlDsaContentSigner(privateKey, parameterSetOf(spki)));
```

证书不是 CA 证书，只允许数字签名，扩展密钥用途为代码签名（codeSigning）。执行如下命令：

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

注意：生产环境不建议使用自签名的签名证书作为设备信任锚。推荐的做法是由离线保管的 ML-DSA 根 CA 签发 OTA 签名证书，设备只预置根 CA 证书，签名证书到期或泄露时可以更换而不必修改设备中的信任锚。根 CA 私钥同样可以生成在 CloudHSM 中，也可以使用支持 ML-DSA 的 AWS Private CA。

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

#### (4) 查看 CMS 封装结构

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

#### (2) 使用 OpenSSL 3.5 校验

与第四章第 6 节相同，本节在 Ubuntu 26.04 容器中使用其自带的 OpenSSL 3.5.5 模拟设备端，不连接 CloudHSM。执行如下命令，分别校验原始文件与第 150 MB 处改写了一个字节的文件：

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

OpenSSL 3.5.5 的 PKCS#7 接口不支持 ML-DSA 验签，这就是本章第 1 节强调区分 PKCS#7 与 CMS 的原因。设备端基于 OpenSSL 开发时，应调用 `CMS_verify()` 等 CMS 接口，而不是 `PKCS7_verify()`。Ubuntu 22.04 与 24.04 自带的 OpenSSL 3.0 不支持 ML-DSA，无法完成本节的校验，处理方法见第三章第 2 节。

OpenSSL 的校验完成，下面使用 Java 实现相同的校验。

#### (3) 使用 JDK 25 校验

> 本节涉及的代码：`cms/src/main/java/com/example/cloudhsm/mldsa/cms/CmsVerifier.java` 中的 `verify()` 方法，由 `CmsDemo.java` 的 `cms-verify` 子命令调用。

`CmsVerifier` 不加载 CloudHSM JCE Provider。Bouncy Castle 只负责解析 CMS 结构，SHA-512 摘要与 ML-DSA 验签都使用 JDK 25 内置的 SUN Provider。代码按照本节第 (1) 步的流程依次校验，核心部分如下：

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

上述命令把 JVM 堆内存限制为 256 MB，仍然可以校验 300 MB 的固件文件。第五章第 7 节直接对 300 MB 文件做纯 ML-DSA 验签时，JDK 25 需要约 1536 MB 堆内存；而在 CMS 中，固件文件只参与流式的 SHA-512 计算，ML-DSA 验签的对象只有 183 字节的签名属性。对于内存受限的终端设备，这是使用带签名属性的 CMS 封装的主要收益之一。

至此，本章完成了使用 CloudHSM 中的 ML-DSA 私钥生成 RFC 9882 格式的 CMS 签名，并分别使用 OpenSSL 3.5 与 JDK 25 在不连接 CloudHSM 的环境中完成校验。

## 七、参考文档

NIST FIPS 204，Module-Lattice-Based Digital Signature Standard（ML-DSA 标准，含 external μ 的计算定义）

[https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)

NIST FIPS 203，Module-Lattice-Based Key-Encapsulation Mechanism Standard（ML-KEM 标准）

[https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)

NIST FIPS 202，SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions（SHAKE256 定义）

[https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)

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

AWS CloudHSM 官方文档：Client SDK 5 与 HSM 机型的兼容性

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/sdk5-hsm-types.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/sdk5-hsm-types.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 生成 ML-DSA 密钥对

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-generate-asymmetric-pair-mldsa.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-key-generate-asymmetric-pair-mldsa.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 以 ML-DSA 机制生成签名（含 OpenSSL 计算 external μ 的示例）

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-sign-mldsa.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-sign-mldsa.html)

AWS CloudHSM 官方文档：使用 CloudHSM CLI 校验 ML-DSA 签名

[https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-verify-mldsa.html](https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-verify-mldsa.html)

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

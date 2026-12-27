# string-enc — dex 层字符串常量加密模块

构建期把「用户选中类」的 `const-string` 字面量加密，运行期由注入的解密桩解密。
目标：`strings`/静态特征扫描看不到明文（URL/API key/日志文案）。
**定位是防静态可见性，不是密码学安全**——密钥流派生材料同在包内，
懂格式者仍可解；真正的密钥材料请走服务端/白盒方案。

## 两层拆分（2026-10，stringenc↔dex2c 联动引入）

桩已拆成「壳 + 内核」，配合 `--dex2c-stub` 可把算法整体转译进 `libnc.so`：

| 层 | 方法 | 内容 | 联动后去向 |
|---|---|---|---|
| 壳 | `d()` | try/catch 兜底 + 转调 `dn()` | **进 so**（2026-12 起全抽） |
| 内核 | `dn()` / `mix64()` / `keyByte()` | 算法本体、splitmix64 常量、密钥流 | **进 so**（勾选 `--dex2c-stub`） |

**为什么还保留两层拆分**（2026-12 更正）：原设计理由"dex2c 不支持异常表"
已被实测证伪——T1~T8 八个 try/catch 形态全部转译成功，生成
`EX_LandingPad` + `d2c_is_instance_of` 分发，`catch(Throwable)` 兜底在
C 侧完整保留（`goto` 返回原密文）。故联动已改为**全抽**：filter 覆盖
`d`/`dn`/`mix64`/`keyByte` 四条，`d()` 的 try/catch 壳也进 so。
保留拆分的现理由：①算法与兜底分层可读；②失败兜底语义在 C 侧仍由
`d2c_is_instance_of(Throwable)` 分发承担，与 Java 等价；③`dn()` 是报错
二十二的寄存器自检锚点（真正调用系统 Base64 解码的方法）。
**全抽后的变化**：`d()` 变成 native 方法，dex 内只剩壳；失败兜底从
Java catch 变为 C 侧 `d2c_is_instance_of(Throwable)` 分发。已验证
`Throwable` 宽类型通过，具体子类（IllegalArgumentException 等）的继承链
匹配未做针对性验证，建议真机用损坏密文包验一次降级路径。

**为什么 filter 要写 4 条而不是 1 条**：dex2c 只转译 filter 命中的方法，
未命中的方法即使被调用也只是留一个 JNI 反调。只写 `dn` 时
`mix64`/`keyByte` 留在 dex 被 `D2C_RESOLVE_STATIC_METHOD` 反调，
splitmix64 常量与密钥流逻辑仍可读——"算法进 so"名不副实。
故 `--emit-stub-filter` 固定产出 d/dn/mix64/keyByte 四条。

联动机制与代价见 `docs/流程文档.md` §3.7；不变量由 `tests/test-link-dex2c.sh`
的 7 项断言锁死。

> 2026-10-12 验收注记：真机实测本模块成本 ≈10-20ms（非冷启动主因），体积代价
> ≈0.95MB dex（Base64 +33% 膨胀）。曾短暂讨论下线，最终保留（防静态可见性仍有
> 价值，且 L1 缓存已消除性能顾虑）。实测数据见 `docs/变更历史/03-stringenc与anti-diff.md`。

## 文件与数据流

```
StrDec.java ──build-stub.sh──► stub-src/StrDec.smali（桩骨架,哨兵种子）
                                     │
encrypt-strings.py ◄─────────────────┘
   │  ①解析桩骨架(双锚点注入 SEED)  ②按规则扫 const-string  ③加密+改写+注入桩
   │  ④--emit-stub-filter:产出桩内核的 dex2c filter 规则(联动用)
   ▼
<解包目录>/smali/**(密文 const-string + StrDec 桩) ──apktool b──► 加壳包
```

| 文件 | 职责 |
|---|---|
| `stub-src/StrDec.java` | **唯一源码真相**。算法只改这里，然后重跑 `build-stub.sh` |
| `csrc/nc_strdec.c` / `.h` | **纯 C 解密桩**（2026-11-09 新增）：Base64(4-way) + splitmix64 密钥流 + 无 JNI。用于不依赖 dex2c 的路线，见下方「纯 C 桩」节 |
| `build-stub.sh` | 编译链 javac → d8 → baksmali → 桩骨架 smali（含三道自检） |
| `stub-src/StrDec.smali` | **自动生成的中间产物，人永远不要手改**（报错二十一/二十二/二十五） |
| `encrypt-strings.py` | 构建期主脚本：找字符串 → 加密 → 改写 → 注入桩（最大单体） |
| `scripts/string-enc/tools/d8.jar` | 固定版本 D8（r8 9.3.16，与 apktool.jar 同待遇，勿换版） |
| `tests/` | 冒烟 / 密钥流对拍 / 结构与续跑 / 桩随机化 / 联动端到端 五套件 + P3/P5 宿主工具 |

## 选类语法与硬排除

规则语法完全复用 dcc 那套解析（scripts/filter/rules-to-filter.py）：
`com.app.MainActivity`（精确）/ `com.test.**` / `com.test.*` / `com.test*` /
`activity*`（需 --classes，从 Manifest 动态提取）/ `!排除` / `# 注释` / 空行。

**硬排除（用户要求：全量通配也不许动）**——即使规则写了 `**`，下列前缀的类一律
不加密（系统类与框架依赖）：`android. androidx. android.support. com.android.
com.google.android. dalvik. java. javax. kotlin. kotlinx. org.jetbrains.
org.apache. org.json. org.w3c. org.xml. sun.` 外加解密桩自身。`!` 排除行在非系统类
范围内优先级最高；命中系统前缀的类无条件硬排除。

常用第三方依赖（反射/注解序列化/网络协议/跨进程绑定库）同列硬排除——此类库的
const-string 承载类名/字段名/协议/序列化标记（反射与注解处理必需），加密后
`Class.forName`/`getAnnotation`/序列化匹配、甚至网络协议会失效；加固只保护自家
代码，第三方字符串本非重要资产。

### 注入类排除（2026-11-25，`inject-excludes.py`）

本仓库自己的注入类**必须**排除出加密，否则会触发一个死锁：

```
SigFixApp.attachBaseContext() → SigFix.install()   ← 装「去校验」的 native hook
  → 打日志用到 TAG 字段
    → TAG 由 stringenc 桩解密（--stringenc 加密过）
      → 桩类 static { System.loadLibrary("nc") }
        → libnc.so 的 constructor 立即跑 sig_verify（六路读证书）
          → 此时 libusign 的 hook 还没装 → 六路全读真 base.apk → 诱饵失效
```

真机实测（`--so-max --antidiff --envcheck`，原 `--guard-max`）：`sig_verify` 六路在 `06:47:04.292` 跑完，
而 `SigFix.install()` 在 `06:47:04.300` 才开始 —— 早 9 毫秒。

**做法**：`protect.sh` 的 STEP5 在调用 `encrypt-strings.py` 前，先跑
`inject-excludes.py`，它读注入器留下的两个清单（`javacheck-components.json` /
`uncheck-components.json`）推导类名，生成 `!类名` 排除行。

**为什么不硬编码白名单**：类名有三重动态性 —— javalink 的包装类是自适应命名
（R8 包 → `f5.aa` 这类短名）、stringenc 的桩名每包随机（包名 3 段 + 类名 1 段）、
去校验载荷类将来也可能改。清单是注入时的真实产物，不是猜的。

⚠️ 安全边界：清单文件名在 `MANIFESTS` 里**定死**（不扫任意 `*-components.json`）——
否则一个来历不明的同名文件就能让攻击者把任意类排除出加密。

⚠️ **不吃 `sites`/`calls`**：那是目标 App 自己的类（被注入的 LAUNCHER /
Application），排除它们等于不加密业务类。测试 T3 钉住这一点。

## 密文形态

`b64 = Base64( offset_be24 || cipher_bytes )`（NO_WRAP）

- `offset` — 该条明文 UTF-8 字节在「全包虚拟密钥流」里的起始下标（3 字节大端）
- `cipher[k] = plain_utf8[k] ^ keyByte(SEED, offset + k)`
- 分配器保证全包各条密文的 `[offset, offset+len)` 区段互不重叠

## 密钥流定义（Python/Java 必须逐字节一致，由 P3 对拍锁定）

```
splitmix64:  z ^= z >>> 30; z *= 0xBF58476D1CE4E5B9L;
             z ^= z >>> 27; z *= 0x94D049BB133111EBL; return z ^ (z >>> 31);
keyByte(seed, i) = (mix64(seed + (i >>> 3) * GAMMA) >>> ((i & 7) * 8)) & 0xFF
GAMMA = 0x9E3779B97F4A7C15L
```

易错点（历史事故，改代码前必读）：
1. Java 用 `>>>`（无符号右移），long 溢出天然 = mod 2^64；Python 侧每步 `& MASK64`，
   且 `>>` 只作用在已掩码的非负数上。
2. `d()` 的块展开里，内层 `j` 必须从 `(offset+k)&7` 起，不能固定从 0——offset 未必
   是 8 的倍数，块索引按 `offset+k` 算（§计划书 2.3 原样代码的缺陷，曾致 offset%8≠0
   的每条字符串全部解错）。
3. 解码必须 `byte[]` + `new String(byte[], "UTF-8")`——`char[]` 形态是 Latin-1 语义，
   中文/emoji 多字节 UTF-8 会乱码。
4. `d()` 的块展开与 `keyByte()` 是同一密钥流的两份代码：**运行期唯一实现是 d() 的
   块展开**（一次 mix64 产 8 字节），keyByte 仅供 A1 第 1 层反射对拍；不让 d() 逐
   字节调 keyByte 是刻意的——未命中 keystream 成本会 ×8。两份实现的一致性由
   A1 第 2 层全链往返 + A3 真闭环（真实分配器产物）双向钉死；offset 样本覆盖
   %8 全部 8 个 residue，gen_plan 内置断言防样本集退化（2026-10-13 复核加固）。

## SEED 注入契约（build-stub.sh ↔ encrypt-strings.py 共同维护，勿单方面改）

build-stub.sh 用**哨兵种子** `0x5EED000000000000L` 编译（源码里 SEED 初值是占位形态
`0L /*%SEED_LITERAL%*/`，编译前在临时副本替换，绝不回写仓库源文件）。d8 实测行为：

- 种子非 0 → 保留 `.field private static final SEED:J = 0x…L`
- 同时把种子**内联**到每个使用点（`const-wide vX, 0x…L`）

所以 encrypt-strings.py 必须做**双锚点一致性注入**：`.field` 初值与所有内联常量
同时改写为真种子，且改写数量守恒（错一个 → 运行期与构建期密钥流不一致，全包乱码）。
build-stub.sh 产出后自检两个锚点存在（缺失 fail-fast）；encrypt-strings.py 侧另有
终检（改写前后锚点数守恒）。

**绝不允许把种子写成运行期回填**：那需要把解密提前到 `<clinit>`，而字段常量回填链
必须在 SEED 就绪之后执行——顺序会被迫打乱（报错二十四同型）。

## 运行期流程（加壳产物在设备上到底发生什么）

先回答最容易疑惑的问题：**解密严格按需（lazy），没有"启动集中解密"；缓存有且
只有一个 —— 进程内 L1，冷启动时永远是空的。** 本模块运行期唯一参与的就是
`StrDec` 这一个类（无回调注册、无 ContentProvider、无后台线程，不与壳层交互）。

### 冷启动时间线

```
进程创建 → dex 就绪（壳场景由壳层解密加载，与本模块无关）
   │  此刻：没有任何字符串被解密，L1 为空，StrDec 尚未初始化
   ▼
业务代码执行到被加密的调用点（三指令形态，process_file 产出）:
   const-string vX, "<payload>"     ← payload 是字符串池普通常量，零成本
   invoke-static/range {vX..vX}, Lcom/nc/strdec/StrDec;->d(...)
   move-result-object vX
   ├─ 全进程首次 invoke → 触发 StrDec <clinit>：只 new 一个空 ConcurrentHashMap
   ├─ d() 查 L1：未命中 → Base64 解码 + splitmix64 XOR + new String(UTF-8) → 写缓存
   └─ 同一调用点再执行（上限内）→ 缓存命中，~50-100ns 零分配返回同一实例
   ▼
static final String 字段：在所属类 <clinit> 里回填（inject_clinit_backfills 产出）:
   const-string v0, "<payload>" → d() → intern() → sput-object
   （类首次被主动使用才跑；这是字段值的唯一来源）
```

### 种子在运行期实际在哪

**d() 从不读 `.field SEED`** —— d8 把种子内联进了方法体指令流（smali 里
`const-wide/high16 v12, 0x5eed…L`），运行期用的是内联常量。`.field SEED` 初值
只在构建期有意义：它是双锚点注入的结构锚点 + 续跑时 `read_stub_seed` 的读取源。
这正是"双锚点必须同时改写"的原因：漏改内联锚点 = 运行期密钥流全错；漏改字段
锚点 = 续跑读到旧种子、旧密文解不开。

### 谁在什么时机调用 d()

| 落点 | 触发时机 | intern |
|---|---|---|
| 方法体调用点（每条 const-string → 三指令） | 该指令首次执行；此后同站点走 L1 | 否 |
| static final String 字段 | 所属类 <clinit>（类首次主动使用） | 是（回填链显式 intern） |

### d() 单次调用内部（StrDec.java）

**联动前（桩全在 dex）**：

```
d() {
  try {
    dn(payload)          ← 同一方法体内联
  } catch (Throwable t) {
    return payload       ← 兜底
  }
}
```

**联动后（`--dex2c-stub`，dn/mix64/keyByte 进 so）**：

```
d() {                      ← dex 里的壳,三行
  try   { return dn(payload); }
  catch (Throwable t) { return payload; }
}

dn(payload) {              ← so 内(Java_*_dn__Ljava_lang_String_2)
  CACHE.get(payload) 命中 → 直接返回（稳态，~50-100ns，零分配）
  未命中 → Base64.decode(payload, NO_WRAP)
         → len<4 ？→ 原样返回（兜底，不缓存）
         → offset_be24 → 块展开 XOR（一个 mix64 产 8 字节，内层 j 从 (offset+k)&7 起）
         → new String(out, "UTF-8")
         → size<30000 ？→ CACHE.put（racy 检查，极端并发略超无害）
  任何异常 → 向上抛给 d() 的 catch，原样返回 payload，不缓存（防毒缓存）
}

mix64(J)J                  ← so 内,由 dn 经 JNI 反调(dcc.py 不用
keyByte(JJ)I               --dynamic-register 时 dex 内 Java 调用一律按
                             JNI 短名解析,故多一次 JNI 往返,非本地调用)
```

> 联动后 dex 侧只剩壳 `d()` + `<clinit>`（建缓存），算法/常量/密钥流全部不可读。
> JNI 反调的额外开销未实测；要消除需给 dex2c 传 `--dynamic-register`
> （`protect.sh` 当前未传，属于已知未优化项）。

### 缓存事实清单（有 / 没有）

**有的（仅 L1 一个）**：

| 性质 | 事实 |
|---|---|
| 结构 | `StrDec` 内的 raw ConcurrentHashMap，key=密文 payload，value=明文 String |
| 生命周期 | 随进程（严格说随加载 StrDec 的 ClassLoader）；**不落盘、不持久化，进程死即空** |
| 填充 | 懒填充：哪条密文先被用到才进缓存；无预热、无后台线程 |
| 上限 | 30000 条；超限后**不再写缓存**，该条退化为每次现算（正确性不变，只是变慢） |
| 失败 | 失败/退化结果原样返回且不进缓存 |
| 线程 | CHM 线程安全；两线程同时未命中同一条 → 各算一遍、一个写入胜出（无锁良性竞争） |

**没有的（别找了）**：

- ❌ L2/L3 缓存 —— 只存在于已归档的设计稿，从未实现（L2 判定"缓行"）
- ❌ 磁盘/持久化缓存 —— 明文从不落盘
- ❌ 启动期集中解密/预热 —— 没有任何代码在启动时扫密文
- ❌ 跨进程共享 —— 每个进程各自从空缓存开始
- ❌ KEYS 密钥表 —— S2 桩零表，唯一密钥材料是编进指令流的 8 字节 SEED
- ❌ 运行期种子回填 —— 种子构建期写死（SEED 注入契约明令禁止运行期回填）

### 语义细节（容易疑惑的点）

1. **冷启动永远付"首次成本"**：缓存不跨进程，每次冷启动，启动路径触碰到的每条
   字符串都要现算一次（Base64 解码 + O(len) XOR + 2 次分配）。2026-10-12 真机
   实测全部字符串首解总成本 ≈10-20ms（简盒报告 §六）—— 这就是"有缓存但冷启动
   收益≈0"的原因：缓存优化的是**稳态重复执行**，不是冷启动首帧。
2. **跨站点 `==` 语义**：分配器不按明文去重，同一明文在两个调用点 = 两个不同
   payload = 两个不同 String 实例，`==` 为 false（原生 const-string 同池同实例）。
   同站点重复执行在缓存上限内恒返回同一实例。**字段链显式 intern()**，字段引用
   语义与原生一致；方法体链无 intern（已知边界：业务若在字面量上依赖 `==` 需知悉）。
3. **失败静默语义**：解密失败一律返回密文本身（不抛异常/不崩溃/无日志）——
   这就是空串禁止加密的原因：3 字节 payload 会被兜底原样返回，把 Base64 串
   当"明文"用，语义错误。
4. **构建期"缓存"与运行期无关**：`stub-src/StrDec.smali` 是桩骨架的构建期产物
   缓存（改 StrDec.java 后重跑 build-stub.sh 刷新），别与运行期 L1 混淆。

## L1 解密缓存（2026-10-12）

`d()` 缓存优先：`CACHE`（ConcurrentHashMap，key=密文 payload，value=明文），
命中 ~50-100ns 零分配，并恢复原生 const-string 的 intern 语义。

- **仅成功结果进缓存**；失败/退化结果原样返回不缓存（防毒缓存）
- `CACHE_CAP=30000` 上限守卫（racy 检查，极端并发略超无害）
- **桩内用 raw 类型**：泛型字段会让 javac 产出 `.annotation Signature` 块，撞桩骨架
  "类体顶层裸指令"守卫；缓存读写整体在 try 内（报错二十二守卫禁止向参数寄存器写常量）
- 实测（2026-10-12 真机）：缓存生效但冷启动持平——stringenc 全模块成本 ≈10-20ms，
  非冷启动主因（详见 `docs/变更历史/03-stringenc与anti-diff.md`）；L1 保留的理由是
  无回归 + CPU/PSS 改善 + intern 语义，而非当初的 ~200ms 假设
- ⚠️ **C 桩（`nc_strdec_jni.c`）的缓存路径另有前提**：`nc_fnv1a` 等热路径小函数
  必须留在 `+no_obf` 白名单里。漏一个就可能变成主页 8 秒卡顿，
  见上方「性能：真机实测」节

## 桩随机化（2026-10-13,防引擎固定签名）

字符串加密防住了「字符串内容特征」,但桩自身曾是新特征:固定类名
`com.nc.strdec.StrDec` + 固定方法名 `d` 全包统一 —— 杀毒引擎可直接收录
`Lcom/nc/strdec/StrDec;->d` 精确签名,一查一个准。**桩随机化**消灭它:

- 生产默认(不传参数):每包随机生成包名(3 段)/类名/方法名,R8 混淆风短名
  (如 `La7x/k2m/Q9;->b3`),伪装成混淆产物的一部分;组合空间 >10^5,防精确签名
- `--stub-name '包名.类名[:方法名]'`:固定名,仅供测试/复现(三个既有测试传
  `com.nc.strdec.StrDec:d` 复现 legacy,断言零改动)
- 续跑复用:随机名写入组件标记(stringenc-components.json 的 desc/src),
  二次跑从标记+桩文件读回 —— 与种子复用同机制;标记在但恢复失败 = fail-fast
  (悄悄换名 = 旧调用点全部指向不存在的类)
- 替换范围:仅 .class 描述符(含桩内自引用全量 6 处)与解密主方法名;
  字段名(SEED/CACHE)与私有方法名(mix64/keyByte)是双锚点/P3 对拍契约,不动
- **联动下 dn/mix64/keyByte 三个方法名不随机化**(2026-10):随机化只改 `d()`,
  内核三方法名固定 —— dex2c 的 filter 由 `--emit-stub-filter` 按类描述符
  + 固定方法名产出,方法名若也随机则规则形态要跟着变,收益为零(类描述符
  已经每包随机,精确签名防不住)。
- 派生物同源重建(报错四十八):STUB_DOT 与密文/回填引用/非法形态三个正则由
  `_rebuild_desc_derived()` 随主变量一起重建——漏重建的后果:续跑水位线失明
  (offset 复用=静默乱码)、`**` 规则下桩被当业务类二次加密、两条既有防线失明
- 语义不变:算法、种子注入、缓存、落点形态全部与 legacy 相同 —— 随机的是名字,
  不是行为。验收:`tests/test-stub-randomize.sh`(随机生效/零痕迹/续跑复用/
  改名拒绝/派生物同步/续跑水位线 六断言组)
## 历史教训索引



| 事件 | 教训 |
|---|---|
| v1 冷启动首帧卡死（2026-09-11） | 每条解密 = Base64 + N 次 MessageDigest + intern + 查表，1.3 万条在 debuggable 解释执行下炸首帧——**慢的首次成本，缓存救不了**；S1/S2 先把密钥生产降到纳秒级，缓存才重新安全 |
| 报错二十一 | 手写 smali 的寄存器宽度陷阱：const-string 21c 格式 8 位寄存器 |
| 报错二十二 | 桩自检：参数寄存器不得被当临时槽覆盖（运行期传脏参数 → 闪退且无 FATAL 日志） |
| 报错二十四 | 字段常量回填引用的非法形态（初值指向 StrDec 字段）；构建期防线：产物 .field 初值禁止桩字段引用 |
| 报错二十五 | 桩骨架三防线（占位符残留/类体顶层裸指令/so 名合法性）——泛型字段也会撞它（Signature 注解） |
| 报错四十八 | 桩随机化只改 4 个主变量，import 期派生物（STUB_DOT 与 3 个引用正则）不随重建 → 随机名下续跑水位线失明（offset 复用=静默乱码）、`**` 规则下桩被二次加密、报错二十二/二十四防线失明；**凡派生自主变量的东西，改名时必须同源重建并有断言锁住** |
| 2026-10 联动三层拆分 | ① `dn()` 拆出 try/catch 后 `new String(out,"UTF-8")` 的受检异常暴露 → 内核须显式 `throws UnsupportedEncodingException`；② 报错二十二自检锚点须从 `d` 改到 `dn`（真正调 Base64 的是内核，沿用旧锚点会误报壳的 `move-result-object` 并放过内核真实风险）；③ **只转 `dn` 不够**——`mix64`/`keyByte` 会留在 dex 被 JNI 反调，splitmix64 常量仍可读，filter 必须三条齐上 |

## 纯 C 解密桩（2026-11-09）

`csrc/nc_strdec.c` 是解密算法的 C 实现，与 `stub-src/StrDec.java` **并列**（不是替换）：
Java 桩走 dex2c 联动，C 桩走"不依赖引擎"的路线。

### 为什么要它

| | Java 桩（现有） | 纯 C 桩（新增） |
|---|---|---|
| 进 so 的方式 | dex2c 转译，要吃**额外一次 apktool 往返**（+30~60s） | 直接编进 `libnc.so` |
| 依赖 | dex2c 引擎（版本漂移即翻车） | 无 |
| 算法可见性 | dex2c 全抽后 dex 侧只剩 native 声明 | 同（dex 侧也只有 native 声明） |

**净收益是工程性的（省一个引擎、省一次回编），不是安全性的。** 安全边界见下。

### 两个强度档位（`NC_STRDEC_NKEYS`）

```
NKEYS=1（默认）：块密钥流 = mix64(key[0] + blk*GAMMA)
                ↔ 与 StrDec.java / encrypt-strings.py 逐字节等价
                用途：分阶段验证（C 能替换 Java 的直接凭证）

NKEYS=4        ：块密钥流 = XOR over t of mix64(key[t] + (blk+t)*gamma[t])
                256 位秘密，猜中一条明文只能解出那一条
```

**改档位必须两侧同步**（C 的 `NC_STRDEC_NKEYS` ↔ `encrypt-strings.py` 的同名逻辑），
否则构建期加密与运行期解密不一致 → **全包乱码**，且构建期不报错。

### 已知安全边界（如实记录，别高估）

`NKEYS=1` 时，**若攻击者已拿到算法**（解开了 `.ncx`，或 dump 内存），
则猜中任意一条明文 → 算出该段密钥流 → 反演 `mix64`（可逆双射）→ 得到种子 → 全包沦陷。

实测：这一步约 6 微秒。`NKEYS=4` 把未知数从 1 个提到 4 个，反推退化为一维搜索
（2^192），这是唯一有效的加强方式。

⚠️ **加轮数无效**：`mix64` 的每一步（乘法、异或右移）都可逆，
叠多少层整体仍可逆，攻防成本同比例上涨。实测加 512 轮，攻/防成本比仍是 3.4e-05。

### Base64 为什么保留、又为什么要重写实现

必须保留：payload 要落进 smali 字符串字面量，原始字节可能含 `0x00`/`"`/`\`，会破坏语法。
代价是体积 +37% —— 这笔交易是必要的。

但**实现必须 4 字符一组**：逐字符版在真实负载下慢约 20 倍
（1.11 ms vs 0.05 ms / 1.3 万条），而它是整条解密链路里最大的一笔开销，
**比密钥流生成本身大一个数量级**。

```
现状整包第一次全解： 密钥流 0.07ms + Base64 1.11ms = 1.18ms
4-way 之后：         密钥流 0.07ms + Base64 0.05ms = 0.12ms
```

### 测试

| 套件 | 覆盖 | 依赖 |
|---|---|---|
| `tests/test-cstrdec.sh` | **287 断言**：C↔Python 三方对拍（Base64/密钥流/往返），含 offset%8 全部 residue、emoji、5188B 长串、非法输入、fail-closed | clang + python3 |
| `tests/test-cstrdec-vs-java.sh` | **152 条**：C vs **真实 StrDec.java**（反射调 `dn()`）逐字节一致 | clang + JDK（缺失 skip） |

**反向验证**（必须做，否则是假绿）：
- 把块展开内层 `j` 改成固定从 0 起（历史事故原型）→ 152 条里 133 条变红
- 把 Base64 4-way 的字符顺序互换 → 全部解析失败

### 接入流水线（2026-11-09，真机验证通过）

`protect.sh --stringenc-native` 走这条路。默认关闭（`--stub-impl java`）。

**dex 侧最终形态**（只有两行，零算法零密钥）：

```
.method static constructor <clinit>()V
    const-string v0, "nc"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    return-void
.end method
.method public static native <随机名>(Ljava/lang/String;)Ljava/lang/String;
.end method
```

**密钥在哪**：编译进 so（`nc_strdec_cfg.h` 的 `NC_STRDEC_KEY_BYTES`），
由 `nc_ensure_key()` 在首次解密时惰性装载。**dex 里完全没有密钥**。

### 五个真机实测踩过的坑（每个都是硬崩溃，别再踩）

| # | 症状 | 根因 | 修法 |
|---|---|---|---|
| 1 | 构建失败：`无法得知本次的随机桩名` | STEP3（编 so）在 STEP5（注入桩）之前，组件标记还不存在 | 新增 `emit-stub-decl` 子命令：**只算桩名不注入**，STEP3 用它预算，STEP5 用 `--stub-name` 复用 |
| 2 | `dlopen failed: library "libnc.so" not found` | STEP5 放 so 的条件漏了 `WANT_NATIVE_STUB` | 条件加 `\|\| $WANT_NATIVE_STUB -eq 1` |
| 3 | `UnsatisfiedLinkError: JNI_ERR returned from JNI_OnLoad` | 桩 `<clinit>` 里 `loadLibrary` 时**类正在初始化中**，ART 不允许 `FindClass` 自己 | **删掉自建 OnLoad**，改 JNI 短名绑定 |
| 4 | `NoSuchMethodError: No static method ncSetKey([B)V` | ART 解析 native 方法短名发生在**类链接阶段**，早于 `<clinit>` —— 那时 so 未加载 | **密钥编译进 so**，dex 侧不再调 setKey |
| 5 | App 能起但功能全废，Room 报 `no table with name <密文>` | `bootstrap` 只在 `JNI_OnLoad` 里调，纯 native 桩组合没有 OnLoad → **密钥永远没设** → 全部静默 fail-closed | `nc_ensure_key()` **惰性注入**（CAS 幂等，首次 decrypt 时触发） |

**#5 最危险**：解密失败是静默的（返回原密文，不崩不报错）。为此加了
`nc_strdec_fail_count()` 计数器 —— **排障时非 0 就说明加固在静默劣化**。

### JNI 绑定方式：短名，不用 RegisterNatives

```
构建期按已知随机类名生成 nc_strdec_bind.c：
  Java_<mangled_pkg_cls>_<随机方法名>  →  nc_strdec_jni_decrypt
```

为什么必须这样（#3+#4 的共同教训）：
- `RegisterNatives` 需要 `FindClass`，而类初始化期间 `FindClass` 自己会失败
- 即使注册成功，ART 在**类链接阶段**就解析 native 方法，那时 so 未加载
- 短名绑定由 ART 在**首次调用时** dlsym，天然满足"so 已加载"

代价（如实）：两个短名符号会进 `.dynsym`。名字是随机包名 + 随机方法名，
不含业务语义；这是 JNI 短名绑定的固有代价（dex2c 产物同样如此）。

### 验收（真机实测，2026-11-09）

```
--stringenc ** --stringenc-native
  ✅ 进程存活，界面全部中文正常显示（控制台/设计与UI/推荐/工具/外网/待定…）
  ✅ nc_strdec_fail_count() == 0（零解密失败）
  ✅ dex 里 GAMMA/keyByte/mix64 命中 0 处
  ✅ so 导出符号只有 Java_<随机>（无 ncDec/ncSetKey 泄漏）
  ✅ .ncx 加密段在位（arm64 0x460）
```

### 性能：真机实测（2026-11-26）

**结论：字符串加密 + so 四项全开，冷启动与不加密包持平。**

| 指标 | 修复前 | 修复后 | 原包（无 stringenc） |
|---|---|---|---|
| 解密线程 pool-10 CPU | 805 ticks = **8.05 s** | 50~60 ticks = **0.5~0.6 s** | 无此线程 |
| 首个网络请求延迟 | **8.5 s** | **0.7~0.9 s** | ~1 s |

五次冷启动复测（`am force-stop` → 启动 → 读 `/proc/<tid>/stat`）：50/60/70/70/50 ticks，稳定。

#### 唯一的根因：`nc_fnv1a` 漏出 `+no_obf` 免混淆白名单

`nc_fnv1a` 是 L1 缓存的哈希函数，按**每字节**做一次 64 位乘法
（`h ^= s[i]; h *= 0x100000001b3;`）。密文 60~200 字节 → 单次 120~400 条指令。
它不在白名单里 → 被混淆 pass 处理 → 主页卡 8 秒。

为什么慢：`mba` 只处理 Add/Sub/And/Or/Xor（上游 Amice 仓库 `crates/amice/src/aotu/mba/region.rs:24`，该目录零处 `Op::Mul`；
amice 源码不在本仓库，引用行号为 2026-11-26 核对时的状态），**不碰乘法**；真正放大它的是 `vm_flatten` —— 它把基本块改成状态机，每次块转移都要经 `.amice.vm_flatten_dispatcher` 重算混淆后的目标地址（`index_program.rs` / `target_table.rs` 里 3~7 个含 Multiply/Rotate 的运算）。fnv1a 是**按字节的循环**，每轮都要过一次分发 → 单字节开销 × 密文长度 × 调用次数。⚠️ 如实记录：具体到 70μs/次这个量级，我**无法从源码精确推出**，上面的机制是与实测现象一致的唯一候选，不是被我验证过的完整解释。

**与 so 四项全开的关系不是设计联动，是配置遗漏**：混淆 pass 按函数处理，
不知道 `nc_fnv1a` 是缓存用的。而 `AMICE_OBF_SKIP_SECTIONS` 默认只排除 `.ncx`，
`.text` 里的函数默认全部被处理 —— 所以凡是留在 `.text` 的热路径函数，
**必须显式打 `annotate("+no_obf")`**，否则就吃混淆代价。

#### 两条纪律

1. **免混淆/免 VMP 白名单要按「调用链」列，不能只列入口函数。**
   事故时 `decrypt` / `cache_get` / `cache_put` 都豁免了，唯独它们调的
   `nc_fnv1a` 没豁免——等于没豁免。现在由
   `tests/check-obf-whitelist.py` **从源码派生调用链闭包**逐成员校验
   （不是 grep 白名单文本：那种断言在函数改名后仍然全绿 = 什么都没测）。
   四条反向验证：删 `fnv1a` / 函数改名 / 加拼错成员 / 删掉一次性守卫
   → 各自变红。
2. **埋点只能证明「包住的那段」快，不能证明整条路径快。**
   哈希发生在 `nc_cache_get` 第一行之前，永远落在埋点圈外，所以实测一直是
   「探测 1.46 个槽却有 64μs」而无法解释。判定这类问题用**改代码看窗口时间**
   （把 `nc_cache_get` 改成 `return NULL`），比 simpleperf/ART 采样/自建埋点
   都可靠——它不可能被测量工具污染。

完整排查过程与五次错误归因作废的记录见
`docs/变更历史/01-架构演进-2026-11.md`（2026-11-26 条目）。

### 环境约束：验证必须走云端（2026-11-09 实测）

| 构建环境 | 产物真机表现 |
|---|---|
| **云端 CI（r27d）** | ✅ 跑通（业务页全对，进程稳定 30 分钟+） |
| **云端 CI（r29）** | ✅ 跑通（同上，实测过） |
| **本地 Termux（r29）** | ❌ **SIGILL**，且**连纯 `--sigcheck`（完全不含本模块代码）也崩** |

**结论：本地 Termux 环境无法产出可用 so，与 NDK 版本无关。**
- 不是 C 桩的问题（纯 sigcheck 也崩）
- 不是段标记的问题（关掉段标记照样崩）
- 不是 NDK 版本的问题（云端 r29 正常）

因此：

> ⚠️ **本地装机测试的结论一律不可采信。**
> 任何"能跑/不能跑"的判断必须用云端构建产物 + 真机验证。

这条踩了很多次：曾据此误判过"锁箱失败""clang 版本不兼容"，都不是真因，
白花了两轮排查。

### 已验证 / 未验证

**已真机验证**（2026-11-09）：
- `--sigcheck --stringenc --stringenc-native`（云端 r27d 与 r29 各一次）
  → 进程稳定 30 分钟+、业务页全中文正确、`nc_strdec_fail_count()==0`
- dex 内 `GAMMA/keyByte/mix64/nc_strdec` 命中 **0 处**
- so 导出符号只有随机短名（无 `ncDec`/`ncSetKey`）
- `.ncx` 锁箱生效（arm64 0x1e70）

**未验证**：
- `armeabi-v7a` 真机（本机只有 arm64，v7a 仅离线编译验证）
- ~~**纯 `--stringenc-native`（不带 `--sigcheck`）会崩** —— 该组合下 `.ncx`
  只有算法（1120 字节）、缺 `.ncxr`，锁箱解锁链不完整。**必须配 `--sigcheck`。**~~
  → **2026-12-27 复核：已不是问题**。2026-11-11 起密钥常量已放 `.ncxr`
  （`nc_strdec_jni.c` 的 `nc_strdec_key_cipher`，锁箱器一并加密），纯
  `--stringenc`（纯 C 桩、不勾 `--sigcheck`）本机整链路构建通过：
  `libnc.so` 含 `.ncx`/`.ncxr`/`.ncxhr`，锁箱成功；不再要求配 `--sigcheck`。
  （构建级已验证；真机启动未单独复测）
- **UI 层互斥**（`dex2c_stub` × 纯 C 桩）：`dex2c_stub` 已 `hidden:true`（UI 不渲染）；
  若有人直传 CLI，`trigger_build.py` / `protect.sh` 两层 fail-fast 兜底（已实测
  返回 1）。schema 没有表达「互斥」的能力，故靠 `hidden` + CLI 兜底，`test-resolve-config.py`
  的 T20–T22 钉住该契约。
- ~~算法可选框（splitmix64 / ChaCha20）未实现~~ → **2026-11-09 已实现**：
  `stringenc.algo`（横向单选；原 `visible_when{stub_impl,c}` 依赖已随
  `stub_impl` 一起删除，现在是恒显示）。
  ChaCha20 抗「猜中一条明文反推全包」，体积零增长（offset 当 counter）。
  块粒度 8→64 字节带来 **7.6~8.3×** 加速（理论值精确 8.0×：旧版每 8 字节
  重跑一次 20 轮，白算 7/8），整包增量 0.15~0.77 ms。
  ⚠️ 这里刻意不写绝对 MB/s —— 宿主是共享的移动设备，负载与 CPU 频率浮动
  会让绝对值失真到无法复现（详见 docs/AI接手文档.md §9.5② 的更正说明）。
  要对比就同进程交替测，只信比值 —— 复现用
  `bash scripts/string-enc/tests/bench-chacha20-blocksize.sh`（会把两版块粒度
  实现内联进同一程序交替跑 5 轮，输出比值与判定）。

## 依赖与环境

- `javac`（JDK）、`scripts/string-enc/tools/d8.jar`、`tools/apktool.jar`（提供 baksmali）
- 编译期 classpath 需要 `android.util.Base64`：默认找
  `$HOME/tmp/toolchain/android-all.jar`，可用 `STUB_ANDROID_JAR` 覆盖；
  本机缺失时用 `tests/shims/android/util/Base64.java` 编一个最小 jar 即可
  （`javac -d <dir> tests/shims/android/util/Base64.java && jar cf a.jar -C <dir> android`）

## 测试

| 套件 | 覆盖 |
|---|---|
| `tests/test-encrypt-smoke.sh` | 全链加密→解密往返 + 桩自检（27 断言） |
| `tests/test-keystream-crosscheck.sh` | Python ↔ Java 对拍：第 1 层反射 keyByte/mix64 纯算术；**第 2 层真实编译桩 d() 全链往返**（4 种子 × 117 例，offset 覆盖 %8 全部 8 个 residue） |
| `tests/test-structure-resume.sh` | 续跑（offset 分配器）/ 桩结构不变量（含 L1 缓存断言） |
| `tests/test-stub-randomize.sh` | 桩随机化：随机生效/产物零 legacy 痕迹/续跑复用随机名/改名 fail-fast/派生物同步/** 规则两轮水位线（6 断言组） |
| `tests/test-link-dex2c.sh` | **联动端到端**（2026-10）：随机桩名 → `--emit-stub-filter` → dex2c 转译 → 算法进 so。7 项断言：dn/mix64/keyByte 三方法转译、壳 `d()` 与构造器不转译、splitmix64 常量内联进 C、dn→mix64 反调指向 so 内导出符号。不依赖 android.jar/NDK/真机 |
| `tests/test-cstrdec.sh` | **【C 桩】三方对拍（291 断言）**：C ↔ Python 的 Base64/密钥流/加解密往返；含 offset%8 全部 residue、emoji、5188B 长串、非法输入、fail-closed。另断言"不得回退到 RegisterNatives" |
| `tests/test-cstrdec-vs-java.sh` | **【C 桩】vs 真实 Java 桩（184 项）**：反射调用 `StrDec.dn()`，逐字节比对 + UTF-8→UTF-16 码元比对。这是"C 实现能替换 Java 实现"的唯一凭证 |
| `tests/test-cstrdec-e2e.sh` | **【C 桩】端到端闭环（13 项）**：真实 `encrypt-strings.py --stub-impl native` 产物 → 抠出密文 → C 解开 → 与原文比对；含 apktool 真汇编往返与结构断言 |

> 联动套件只证明**联动语义**（filter 命中 + 转译产物正确），不覆盖全流程
> （apktool 回编 + NDK 编译 + 真机启动）——后者需 CI/真机环境。

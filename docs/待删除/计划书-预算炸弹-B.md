# 计划书：预算炸弹 B（anti-REA budget exhaustion）

> ⛔ **状态：已回滚（2026-11-28，代码撤销，本文留档）**
>
> 效果实测证伪：518 个空笼对 jadx 耗时 +1.6%（24.3s→24.7s），
> 对反编译输出 +14 个三行空类——**jadx 对空类零成本，堆量路线无效**。
> 用户亲口结论“没看出来效果”。三个提交（e16dfc7 / 2c32cf3 / 779f2c8）
> 已 reset 回 9548944，本文件仅保留完整实验数据与踩坑档案。
>
> **后续若要重做 dex 层 anti-REA，方向是 BLA（已克隆到 防御仓库/bla）
> 的 callgraph-labyrinth / obligation-flooder 结构，不是空笼堆量。**
> BLA 实测：对我们的 APK 拒绝处理（ZIP flags），对裸 dex 只读估算
> 不落盘（protect 后 md5 不变）——也不可直接用，但结构思路值得抄。

> 2026-11-28 立项。威胁模型转移：**对手从"人类逆向"变成"AI 逆向代理
> (REA) + LLM"**——GPT-4.1/Qwen3-Coder 在混淆代码上直接推 Pass@1 保持
> ~90%（ISSRE 2026, arXiv 2609.04220）；BLA（qybaihe/bla，7.4k star）
> 把"防 REA"产品化为 Poison→Exhaust→Entangle→Truman 四支柱。
>
> 本项目 .ncx 段加密 + Amice VMP 已被实测证明是 AI 的墙（2026-11 用户
> 实验：AI "摸到 .ncx 就差一步，进去跳转 VMP，从未有人活着走到解密"）。
> 但 **dex 层是 REA 的第一跳**——jadx 反编译 dex 全部文本进 LLM 上下文
> （~800K，用户实测超限即压缩；同一处失败多次 agent 自行停止）——
> dex 侧的预算击穿目前空白。

## 1. 威胁模型与设计目标

| 项 | 内容 |
|---|---|
| 敌人 | REA pipeline：jadx/Ghidra 默认预算 + LLM 上下文预算 |
| 目标 | **不是"不可破解"，是"让它在关键区域撞满预算后放弃或得出错误结论"**（BLA Exhaust 原理，用户实测的 agent 停止行为印证） |
| 成本约束 | 磁盘体积增量 ≤ 10KB 级（垃圾必须是**高可压缩结构**——dex 在 APK 内 DEFLATE，重复的空 class_def 被压到近零；bcf 翻车教训是不可压缩垃圾 +127KB） |
| 运行约束 | ART 启动零成本（伴生类只被调用一次空方法）、零语义变化（不改任何既有类的行为） |
| 红线 | 不碰系统/第三方硬排除名单；不动 dex2c 的 native 壳（无方法体可埋）；不在 so 层做（so 层的预算击穿已由 nox 诱饵段组承担，且 bcf 体积教训/T34 判据在盯 .text） |

## 2. 埋点策略：重点类的"伴生笼"（cuckoo pattern）

**重要类不需要用户填规则**——从流水线现成产物推导（dex2c_stub 先例：

从产物读信号，不从用户读信号）：

```
重点类 = compiled_methods.txt 里被转译类的【调用方】(smali grep invoke)
       + stringenc-components.json 命中加密的类
       + javalink 注入点类(Application / LAUNCHER)
```

为什么不埋被转译类本身：**native 壳没有方法体**（mark-native 后只剩声明），
无处可埋；埋它的调用方 = 埋在"围绕防御核心的业务代码"上，正是攻击者
第二步要读的。

**每个重点类旁生成 2~3 个伴生类**（命名贴近真类，如 `$Nc0`/`$Nc1`
后缀 + 另一枚独立命名风格，防按后缀一刀切）：

```
真类   Lcom/app/SigGuard;        ← 攻击者真正要啃的
伴生1  Lcom/app/SigGuard$Nc0;    ← 空类(无字段无方法)
伴生2  Lcom/app/SigGuard$Nc1;
伴生3  Lcom/app/SigGuardImp;     ← 独立风格命名
```

**命门设计：伴生类必须被真类静态引用一次**。真类 `<clinit>` 插入
`invoke-static {v0}, ……/SigGuard$Nc0;->nop()V`（方法体 return-void）。
这一句同时解三个问题：

| 没有它 | 有它 |
|---|---|
| 攻击者"剔除未使用类"清空炸弹 | 进调用图，jadx/LLM 标记 used，删不掉 |
| ART 察觉异样 | 运行时一次空调用，零成本零痕迹 |
| 死类单独成堆、按结构 grep 一刀切 | 死类**散落在重点类旁边与真业务交错**，切不干净 |

## 3. 形态选择：为什么独立模块，不并入 anti-diff

| | anti-diff（现有） | budget-bomb（本模块） |
|---|---|---|
| 威胁模型 | MT 人工逐文件 diff | REA/LLM 预算击穿 |
| 核心哲学 | **零语义零新增**（改动全是有内容的） | **故意新增结构**（无内容，纯预算） |
| 调度 | 全包逐类变换 | 类名单制 + 定点生成 |
| 幂等标记 | `# nc-antidiff-applied v1` | 独立标记 `# nc-budget-bomb v1` |

并入会污染 anti-diff 的"语义无损"心智模型（其 docstring 红线明写
"不注入死代码/新类"——那是 MT 模型的正确契约），且两套调度哲学硬融
易出 bug。按 AGENTS.md §4 独立成模块：独立脚本 + 明确 CLI + 自带测试。

## 4. 第一阶段范围（代码已回滚，仅存档描述了做什么）

> ⛔ 以下两个文件已随回滚删除（git show e16dfc7 可取出原文），
> 本节保留是为了记录“当初设计过什么、为什么证伪”。

> ⚠️ 路径一律用「目录/文件名」纯文字书写，不加反引号——test-docs-paths
> 会抽取反引号内路径并核对存在性，已删除的代码不能用反引号写
> （2026-11-28 回滚时实测：加了反引号 → CI 第一批红）。

当时的交付物（代码已删除，git show e16dfc7 可取出原文）：
- scripts/budget-bomb/bomb.py（已删）：重点类名单推导（三来源）、伴生
  类生成、真类引用钉死（幂等）、--bomb-trial N 参数化
- scripts/budget-bomb/tests/test-budget-bomb.py（已删）：23 断言，
  含 T9 零孤儿命门与两路反向验证
- protect.sh 的 STEP5 追加调用（已随回滚移除）
  - 反向验证：拔掉"真类引用" → 断言红
- `protect.sh` STEP5 追加调用（勾选 `--budget-bomb N` 才跑）
- 小样实测：N=500 构建，量三个数（APK 实际增量 / jadx 全包反编译耗时 /
  反编译产物文本行数）——**数据说话再决定上不上量产**

## 5. 明确不做（后续看数据）

- 语义镜像诱饵（假实现，压缩比差）——第一阶段只做空笼
- so 层/VM 层假字节码（归 Amice/nox，另案）
- LLM in-band 指令诱饵（效果不可控）
- schema 勾选项（先 CLI 开关，实测通过再上 UI）
- jadx/Ghidra 硬上限炸弹（需先做工具链扫描，另案）

## 6. 验收判据

1. `test-budget-bomb.py` 全绿（含反向验证）
2. anti-diff / dex-capacity / mark-native 现有回归不红（保护范围隔离验证）
3. N=500 小样：APK 增量 ≤ 10KB、`apktool b` 回编通过、幂等（重跑逐字节稳定）
4. 三个实测数记入本文件 §7，量产 N 由数据定

## 7. 实测记录（开工后填）

| N | APK 增量 | jadx 耗时 | 反编译文本行数 | 结论 |
|---|---|---|---|---|
| | | | | |
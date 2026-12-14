# qubit-redact 设计文档

[English Design](design.md) · [中文用户手册](user_guide.zh_CN.md) · [README](../README.zh_CN.md)

当前 runtime：qubit-redact ^0.11；仓库 derive：qubit-redact-derive 0.10。runtime 要求 derive 0.10 系列；两个包的版本号独立。Rust 1.100.1，默认空 feature。

## 1. 目标与边界

`qubit-redact` 为日志、错误信息和技术支持诊断提供策略驱动、有资源上限的脱敏。它处理字段、
领域对象、JSON、URI、HTTP、环境变量、argv 和进程描述，并保证启用脱敏时所有已发布文本在
`Complete`、`Truncated`、`Exhausted` 三种完成状态下都不泄露未获准的原值。

本 crate 不负责内存擦除、不修改源对象，也无法保护绕过本运行时的输出。字段敏感性属于下游领域
知识：领域模型必须显式标记敏感字段，框架不会从 Rust 类型或当前内容猜测。

## 2. 核心不变量

设计由以下不变量约束：

1. `Redactor` 持有不可变的 `Arc<RedactionPolicy>` 快照；已创建的对象不受应用默认值后续替换影响。
2. 每个 composer、batch 或 inspection 拥有独立事务和独立预算账本。
3. 启用脱敏时，解析错误、输入截断和预算耗尽均 fail closed，只发布安全替代文本及原因。
4. 标量 key 先通过结构长度与输入字节准入，再做敏感判定；判定先于惰性值访问和格式化。
   标量 inspection 先准入根节点与原始 key 字节，再准入输入字节并分类。
5. 结构深度、节点数、集合项、输入字节、JSON 值和输出字节由同一事务统一计费。
   每个 transparent 领域值在字段回调前作为结构 scope 准入，计一个节点和一层深度；字段仍遵循普通准入规则。
6. 只有完成事务才能构造公开摘要；内部 parser 和 format executor 不发布第二套结果类型。
7. `RedactionPolicy::disabled()` 是显式调试逃生口，会恢复原值；授权和使用时机由下游负责。
8. 隐藏的结构化 Serde adapter 在直接调用时建立根准入 scope，嵌套调用则复用已有 scope；隐藏
   capability 在没有 scope 时必须 fail closed，不能绕过资源上限。

## 3. 总体架构

```text
调用方
  │
  ▼
Redactor + 不可变 RedactionPolicy 快照
  ├── RedactedTextComposer ── TextSession ──► RedactionTextOutput
  ├── redact_* ────────────── TextSession ──► RedactionTextOutput
  ├── DiagnosticRedactionBatch ──────── BatchSession ─► diagnostics + handles
  └── inspect_* ───────────── InspectionSession ─► Result<RedactionInspection, Error>
                                  │
                                  ▼
                  RuntimeCore：预算、摘要、事务阶段
                                  │
                 ┌────────────────┼────────────────┐
                 ▼                ▼                ▼
              domain           formats          output
       RedactionWriter       JSON/HTTP/...   转义与安全标记
```

源码按职责分为：

- `facade`：公开入口、composer、batch、输出和摘要；
- `policy`：字段规则、上下文规则、掩码与资源上限；
- `runtime`：共享事务状态、预算、结构准入、operation sink 和发布；
- `domain`：`Redact`、`RedactionWriter`、容器适配及可选 Serde 桥接；
- `formats`：argv、env、process、JSON、URI、HTTP 的解析与渲染；
- `output`：日志转义、掩码文本和完成状态。

依赖方向是 façade/domain/formats 指向 runtime 与 policy。runtime 不依赖公开 façade 的操作模型，
各 format 只返回内部 `RenderedOperation`，最终发布始终由父事务完成。

### 3.1 消费视图与两个执行账本

```mermaid
flowchart TD
    A[Redactor / Composer / Batch] --> S[scalar_operation]
    S --> R[RuntimeCore 结构与 key 准入]
    S --> C[InputCapture 原子片段准入]
    C --> O[OperationSink 转义及终结]
    O --> T[TextSession / BatchSession 发布]
    V[RedactedView] --> P[借用字段投影]
    D[派生源 Serialize] --> H[RedactSerialize]
    H --> B[共享结构化 Serde scope 与预算]
    P --> B
    B -- 直接 Serialize --> X[外部 Serializer]
    J[to_json] --> P
    B -- 仅 to_json --> Y[to_json 使用的 serde_json Serializer]
    Y --> W[BoundedJsonWriter 最终编码额度]
```

view 借用源并拥有不可变策略快照；创建不访问源，每次格式化或序列化重新执行。
文本通过 `Redact`，view 的结构化 Serde 使用隐藏的 `RedactSerializeSource` 投影能力，
可在当前序列化调用中借用字段。只有字段的普通放行模式才要求源对象实现 `Serialize`。
`#[redact(serde)]` 还会通过旧的 `RedactSerialize` 桥替换源对象的普通序列化行为。
derive 显式 level 由领域类型定义，在 strict 下保持固定。手写
`sensitive_at_least` 表示最低等级，与运行时分类取更强者，因此 strict 可以提高该下限；
无属性字段通常保持普通表示。derive 归一化时，若字段没有 redact 属性或自定义 Serde serializer，
且其语法匹配受支持的自递归形状，则自动标记为 `nested`；显式 `unmarked` 会阻止该处理。
这是语法归一化，不是运行时敏感性推断；宏不会解析任意别名或跨类型递归图。文本识别覆盖直接递归及
`Option`、`Box`、`Vec`、tuple、array 和括号等支持包装；Serde 投影仅支持直接递归、`Option<Box<Self>>`
和 `Vec<Box<Self>>`。

嵌套 view 投影使用 `RedactSerializeSource`，其泛型关联 view 允许 Option、Vec 等支持的
容器在当前调用中借用数据。除字段普通放行模式所需能力外，源类型不必实现普通
`Serialize`。对于 `serialize_with` adapter，生成的字段 carrier 只保留字段类型或 adapter 路径引用的
泛型，以及传递所需的约束；无关源类型参数不会被复制。另外，`#[redact(serde)]` 通过旧的 `RedactSerialize` 桥保留源类型普通序列化；
该路径有自己的能力边界，不等同于 view 投影。缺少 view 所需能力时在请求序列化处报错，
纯文本派生仍然有效。

受支持容器中的自递归 `nested` 字段（例如 `Option<Box<Node>>` 或
`Vec<Box<Node>>`）通过惰性子投影工厂打断递归关联类型约束。`redact_view()` 与
`to_json()` 仍遵循普通投影的字段能力要求，不会因此要求源对象一律实现普通 `Serialize`。
投影辅助类型会保留源泛型约束，并将其绑定到原始源类型。递归 `Vec` 投影会在创建或遍历序列前
准入容器节点和累计元素数；节点拒绝使用安全替代，元素拒绝则在元素回调开始前返回 serializer 错误。

每层 Option 投影也会在发送 `serialize_some` 或 `serialize_none` 前准入自身的节点和深度，不额外计为集合项。
显式 Display 标量 adapter 会在调用源 formatter 前执行结构准入。拒绝时使用现有安全结构替代；disabled 策略仍执行结构预算。
递归 `skip_serializing_if` 谓词中的 `Self` 会绑定到原始源类型，在惰性递归投影中保持相同路径语义。

脱敏序列化保留源 Serde 事件形状：`Option::Some` 使用 `serialize_some`，level 模式切片使用 sequence，通过准入的固定数组使用
tuple，包装器透传目标 serializer 的 human-readable 选择。JSON 输出形状保持不变，非 JSON
serializer 则收到预期的 Option、tuple 和表示方式事件。
derive 生成的 transparent、adjacent-tagged 与 untagged 表示也遵循 Serde 生效后的事件和名称。
transparent 投影忽略 `skip_serializing_if`，与原生 Serde 的字段转发一致；脱敏专有的 `skip` 行为保持独立。derive 的脱敏属性定义在容器和字段上，因此 variant 级属性会被拒绝。
adjacent tag 保留枚举名、变体索引和序列化变体名。本次修正的 `Some` 与固定数组 Tuple 事件同时适用于
`#[redact(serde)]` 启用的源对象序列化和借用 view。这些修正不改变 JSON 结构，但非 JSON serializer
观察到的事件流会变化；使用旧事件写入的持久化数据可能需要旧 decoder 或显式格式版本。迁移时应由旧实现
读取旧数据，再用修正后的实现重编码；不能假设新事件布局能直接解码旧数据。其中
`Option<Map>::Some` 会发出包住 map 的 `Some` 事件。持久化数据应由旧 decoder 读取后重编码，
或使用应用级格式版本；库不会自动识别或解码旧布局。

文本 RuntimeCore 与同步 Serde scope 生命周期不同，分别拥有账本。Serde scope 使用
PolicyFrame 的 Arc 快照和线程局部 guard；嵌套及普通 serializer 复用活动预算，错误或
panic 展开会释放 scope。原始策略地址仅作为快照复用的提示，策略内容仍须与持有的
快照相等，避免 guard 被遗忘后，同一地址上的新策略误用旧快照。不能预序列化测量后
再执行第二次。每个 guard 都关联自己的策略 frame。非栈顶 frame 被释放时只标记为已释放，
在更新的 frame 仍活动期间会保留其策略和预算；最后的活动内层 frame 释放后，再清除自身
以及连续已释放的祖先，并且只在移除对应 frame 时释放其独立预算。这样可在非逆序释放时
保留活动策略、共享预算消耗和 reason observer。scope 仍是线程亲和的；正常返回和 panic
展开会执行清理。`mem::forget` 会跳过 guard 清理，并可能使 frame 与预算保留到该线程生命周期结束。

## 4. 策略模型

`RedactionPolicy` 聚合字段规则、掩码、格式策略和 `RedactionLimits`。`standard()` 提供确定性默认
策略，`strict()` 将未知字段按 `Secret` 处理，`disabled()` 明确关闭保密脱敏。

字段解析先应用基础规则，再应用 HTTP header/query/body 等上下文规则。上下文只能增强敏感度，
不能削弱已经判定为更敏感的基础结果；统一的 `ResolvedField::stronger` 实现承担该合并语义，避免
不同格式各自复制安全逻辑。

`RedactionFloor` 组合时保留相互独立的规则层，并按匹配保护中的最高敏感度解析。通过
builder 编辑组合 floor 时只修改可编辑层，其他层及其 matching/fallback 行为均保留；重新
构建后仍保持原组合语义。

`Redactor::application_default()` 从进程级槽读取快照，
`replace_application_default()` 线性化替换该槽并返回旧值。替换不会追溯改变已有 redactor、composer
或 batch。

## 5. 事务与发布模型

### 5.1 Composer

`RedactedTextComposer` 按调用顺序把 literal 和脱敏操作组合成一个结果。`literal` 只接受
`&'static str`，动态数据必须进入脱敏操作。`finish(self)` 消费 composer，并发布单个
`RedactionTextOutput`。

### 5.2 Batch

`DiagnosticRedactionBatch` 在一个共享预算内创建多个独立 item。每个操作立即返回只在该 batch 内有效的
handle；`finish_with_marker(self, marker)` 发布诊断视图：完整 item 保留安全文本，不完整、
缺失或来自其他 batch 的 handle 统一解析为已转义 marker。诊断视图同时保留 batch 聚合摘要。
摘要等价且用量为零的成功空结果可以共用结果槽和 handle，解析后仍是空文本。空失败项仍解析为
rejected marker，所有实际用量仍按操作累计。handle 引用结果而非调用序号；需要调用顺序时由调用方
另行保留输入位置。这种复用不构成 batch 内存的通用硬上限。

### 5.3 Inspection

inspection 复用策略和结构预算，返回策略是否禁用、完整遍历发现的最高敏感度及资源用量，
不发布原始值，也不提供逐字段规则命中轨迹。`RedactionPolicy::classify_field` 解释首条匹配的
应用规则；`RedactionPolicy::sensitivity_for` 才根据应用规则和匹配的 floor 求出最终等级。
inspection error 表示结论不完整；若用于安全决策，应按敏感处理。

对于已准入的 JSON 值树，inspection 会分类每个对象字段和适用的无键标量，包括敏感父字段的后代。
因此标准策略对 `{"token":{"password":"example"}}` 返回 `Secret`，而渲染仍可整体遮蔽
`token` 子树。该行为适用于 JSON 文本/值、HTTP JSON、NDJSON、multipart JSON part，以及领域
writer 显式委派的 JSON 值。HTTP 分类继续使用 body 上下文规则。分类只遍历已准入的值树：不会
再次解析、重复计入结构预算或创建子事务。其他格式保留其声明式检查规则和 opaque 边界；inspection
不会格式化任意源值来挖掘隐藏内容。精确等级调用方可能观察到结果从 `High` 变为 `Secret`；API、
渲染和预算计费保持不变。

### 5.4 RuntimeCore

`RuntimeCore` 保存策略快照、`RedactionBudget`、聚合 `SummaryBuilder`、事务阶段和可选 item 摘要。
`TextSession`、`BatchSession`、`InspectionSession` 在其上实现不同发布方式。operation sink 负责把
格式结果提交给父事务，避免子格式创建独立预算或摘要。

## 6. 准入、预算、渲染和发布

一次结构化操作遵循固定流水线：

```text
输入元数据检查
  → 预算预检
  → 共享结构预检
  → 严格 JSON 解码并物化值树
  → 正式共享与 JSON 专属准入
  → 策略判定
  → 有界渲染与日志转义
  → 记录 usage/reason/completion
  → 父事务发布
```

预检发生在推进不可信迭代器之前。对于 JSON 文本，只读共享结构预检会在值树物化前检查语法以及
共享的深度、节点和集合项上限；它不计入真实账本。预检通过后，唯一 decoder 自行进行词法校验并
严格构造值树，随后 seed 才正式计入一次共享结构用量。因此只物化一次不代表只扫描一次；
parser-entry 测试计数器不统计 decoder 内部的词法扫描。输入字节在结构预检前通过准入时计费，
被拒绝的树不会增加共享 `visited_nodes` 或集合项用量。节点/集合项拒绝会关闭本事务遍历，
共享深度拒绝不会关闭。失败优先级为输出/输入准入、共享结构预检、JSON 专属准入/物化。

HTTP JSON、NDJSON 和 multipart 渲染会借用本次操作已准入的结构，不再构造掩码 `Value` 树，
也不修改源值。有界 writer 直接从借用节点序列化结果。

JSON visitor 保留首个结构拒绝原因：共享结构深度拒绝映射为
`DepthLimitReached`；共享节点/集合拒绝，以及 JSON 专属预算或事务提交拒绝仍映射为
`TraversalLimitReached`。借用 `Value` 入口因此会保留与 JSON 文本 inspection 和渲染相同的共享深度原因，
不会把所有失败折叠为布尔遍历结果。JSON 文本和 `Value` writer 的准入失败会保留已记录的原因，
不会再额外添加 traversal 原因；安全替代无法写入时，实际输出耗尽可再增加 `OutputLimitReached`。

领域对象嵌入 JSON 时，JSON 根深度等于当前领域深度加一。借用 Value 的准入与 usage
会将每个 JSON 相对深度加到这个基数；JSON 文本的预检和 decoder seed 使用相同的绝对根深度。
独立 JSON 根从深度 1 开始，`max_json_depth` 仍相对 JSON 根计量。因此领域深度 2 中的 JSON 深度 2
会占用共享深度 4，`max_depth` 必须允许组合后的深度。
共享 `max_key_bytes` 限制领域字段及受支持的非 JSON 格式分类键；解码后的 JSON 对象键使用独立的
`max_json_key_bytes`。两种范围都需要限制时应分别配置。JSON 文本、借用 `Value` 和 HTTP JSON
使用 JSON 上限。URI 查询项包含 `=` 时，第一个 `=` 前经解码的文本作为分类键，并受通用格式键上限约束。
不含 `=` 的查询项保持不透明；脱敏和 inspection 仍会校验它，但不执行字段分类，也不受键字节上限限制。
所有 URI 查询项仍消耗输入和结构预算。form 键使用通用格式键上限。
argv heuristics 的 option 或 assignment 分类键不受 `max_key_bytes` 限制。argv 输入仍消耗共享输入字节和结构预算。需要限制获准的参数输入时配置 `max_input_bytes`；`max_key_bytes` 不是 CLI 参数名长度上限。

严格文本契约按解码后的字符串拒绝重复对象键；负整数必须装入 `i64`，非负整数必须装入 `u64`，
小数/指数必须是有限 `f64`。decoder 使用配置的共享和 JSON 专属深度预算，没有额外固定的 127 层容器上限。
借用 `Value` 跳过原始文本校验，因此无法还原源输入字节或检测源文本中的重复键。
测试期间合并启用 `serde_json/arbitrary_precision` 是为了保护数字契约，不表示支持任意精度输入。

派生类型中每个由 `serde_json::Value` 承载的 `#[redact(json)]` 字段，分别针对完整值树检查
JSON 专属限制，不跨字段累计。通用 Serde 结构与载荷限制仍在活动 Serde scope 中累计。
策略 disabled 时跳过这项新增 JSON 专属检查；既有 Serde scope 计量和最终输出限制仍照常生效。
`String` 与 `Value` 保留不同线路类型：前者序列化为字符串，后者序列化为 JSON 结构。`to_json`
限制最终编码字节；直接序列化 view/源对象时，最终编码大小由调用方 serializer 和 writer 控制。

argv、环境变量列表等扁平结构格式通过同一个 runtime admission helper 计费根节点、集合项、子节点
和源字节。composer 与 batch 保留不同发布模型，但同一输入迭代器的推进和计费规则不能各自漂移。

输出不足时只保留完整 UTF-8 前缀和安全标记。`Truncated` 表示仍有安全但不完整的表示，
`Exhausted` 表示预算无法容纳完整替代。调用方应读取 `RedactionSummary`，不能通过解析标记文本
推断原因。

`Complete` 只表示输出完整，不证明源格式有效，也不表示没有 reason：完整安全解析错误替代可以带有
`InvalidUri`。`complete_text` 和 marker helper 按完成状态选择；要求输入有效的调用方应使用
inspection 或检查对应解析原因。

### 6.1 标量准入、失败事实与输出关闭

one-shot、composer、batch 共享 `runtime/scalar_operation.rs`，依次进行输出预检、根节点
准入、key 长度检查、key 输入字节准入、分类、必要时格式化。拒绝 key 只增加 presented，
不增加 inspected，不规范化或访问值；脱敏启用时，High/Secret 准入 key 后直接输出固定掩码。
标量 inspection 则先准入根节点和 key 的原始 UTF-8 字节，再计入字段和值的 input 字节；所有准入
成功后才分类。任一准入拒绝都会让 inspection 结论不完整并阻止分类，disabled 也一样。
`InputCapture` 按完整 UTF-8 片段计量，首次拒绝后永久锁存。已接受前缀仍计费，失败时全部
丢弃原文；`ScalarFailure` 区分 InputLimit 与 FormatterFailure，不携带完成状态。
显式 Low/Medium 领域文本在共享输入字节额度下只格式化源值一次；即使 formatter 失败，已接受的
UTF-8 字节仍计入输入账本。High/Secret 和 inspection 不访问源 formatter；disabled 显式文本仍受输入额度限制。

OperationSink 负责安全替代和最终状态。输入拒绝或 formatter 错误的 `<truncated>` 能完整
容纳时为 Truncated，仅保留真实原因；不能容纳时为 Exhausted，并记录实际 OutputLimitReached。
真实输出截断且标记可容纳时为 Truncated + OutputLimitReached。正常掩码为 Complete。
`RenderedOperation` 独立保存 output_closed，merge 合并该事实、原因和完成状态。
发布层不从泛化失败推断输出超限，也不丢弃前序安全文本。Exhausted 在构造边界必有输出原因。

输入失败项允许后项在剩余预算内继续，aggregate summary 仍不完整；空失败 batch item 使用不占结果
槽位的 rejected handle，整批摘要仍累计每次拒绝的原因和用量。用量为零且等价的成功空项也可共用
结果槽和 handle，但解析后是空文本；所有实际用量仍逐项累计。这项优化不构成 batch 内存的通用硬上限。
真实输出拒绝或恰好用尽额度关闭后续输入访问。发布后的调用方 marker 会转义，但不计入原事务输出额度。

### 6.2 Serde 载荷与最终编码

`max_input_bytes` 默认 64 KiB，`max_serde_payload_bytes`（serde feature）与
`max_output_bytes` 各默认 16 KiB；均允许 0，后两者不能超过 isize::MAX。
载荷沿 Serde 事件计量：字符串/字符 UTF-8、bytes 切片、数字/bool 标量表示，none/unit 为 0，
动态 map key 和标量形式的 unit variant 名称计入，静态字段名、标点、转义及 framing 不计入。
`collect_str` 格式化失败时仍会扣除已接受的 input 前缀；payload 只为转发给下游 serializer 的标量文本计费。
每个逻辑标量载荷只计费一次；嵌套脱敏值经另一层预算 adapter 转发时也不会重复计费，
输入和结构准入仍照常执行。
每层 `Some` 或 `None` 投影都会消耗一个共享结构节点和一层深度。disabled 策略仍执行共享结构与深度
限制；JSON 文本中的字符串叶子节点仍各计一个节点并占用其深度，即使 JSON 专属限制被跳过。

旧式 `RedactSerialize` hook 在根调用时使用显式传入的策略，嵌套调用则加入活动 scope。裸的
`RedactSerializeSource` 投影只借用字段、不保存策略；缺少活动 scope 时序列化会返回不含原值的
serializer 错误。普通调用方应使用 `redact_view()` 或 `to_json()`。直接序列化 view/source
使用结构、输入和逻辑载荷额度；最终编码由调用方 serializer/writer 控制。`to_json` 使用相同字段投影并通过独立 BoundedJsonWriter 限制全部最终编码字节，
包括标签、转义、引号、标点和掩码。它一次遍历，只有完整编码成功才返回 String；原有
Result<String, serde_json::Error> 保留。结构降级可以产生合法安全替代，故成功不代表完整。
同一源状态且两者均成功时，to_json 与直接序列化 view 输出一致；成功条件不等价。

启用 `json` feature 后，`Redactor::to_json_with_status` 会用同一投影和编码器执行一次，
返回包含完整 JSON 与本次观察原因的 `RedactionJsonOutput`。普通掩码、显式 skip、条件省略和
disabled 策略不会标记为不完整；disabled 仍可能暴露源值。库观察到资源或格式化失败并采用
安全替代时，会加入相应的具体原因。编码、payload 或 serializer 错误仍返回 `Err`，不返回半截
结果。该状态不能证明自定义 serializer 输出了全部业务字段。

每次调用都会在活动 Serde 账本注册 observer，并由 RAII 在正常返回、错误或 panic 时注销。
共享同一账本的嵌套调用只报告其注册期间观察到的事件；活动父调用也会收到子调用事件。
不同账本之间不会互相污染。原有 `to_json` 不注册 observer，保持既有返回类型与行为。

文本字段、手写领域节点及 Serde 事件各有输入准入单位；usage 不是源对象内存大小。
预算无法抢占用户 Display/Serialize 内部任意计算，也不限制调用前分配。

## 7. 领域对象与 Serde

`Redact::write_redacted` 只能通过 `RedactionWriter` 写入当前事务。writer 支持 record、sequence、
map、嵌套对象、按敏感等级写入、按运行时 key 分类、JSON 值和显式 skip。所有 scope 共享父事务
预算，深度或集合上限失败时关闭对应结构，不创建旁路输出。

`derive` feature 导出 `#[derive(Redact)]` 和 `#[derive(RedactScalar)]`；生成的序列化适配还需要 `serde` feature。隐藏的支撑
trait 与借用 adapter 覆盖标量、可选值、引用、常用容器、tuple、map 和 JSON ownership 形态。
这些符号保持公开只是因为生成代码会在下游 crate 中展开，并不是另一套面向用户的序列化 API。
根 adapter 建立或复用 thread-local 结构预算。借用字段投影通过 `RedactSerializeSource` 支持
Option、Vec、固定数组和 tuple 等已有容器；切片不支持 nested 投影。切片能力属于显式 level
脱敏，level 模式切片序列化为 sequence，通过准入的固定数组序列化为 tuple。投影要求已有
scope；缺少 scope 时，即使容器为空，也返回不含原值的 serializer 错误。因此直接构造
不能跳过集合、深度、节点和输入准入。internally tagged serializer 接受 map/struct、unit 和 unit struct；
后两者编码为仅含 tag 的 map。newtype struct 会转发到同一 adapter，因此包装的 map/struct 仍受原预算约束，
包装标量仍拒绝。其他不支持的 Serde shape 返回明确错误而不是猜测表示。枚举 newtype 字段遵循原生
Serde 表示，不调用 `skip_serializing_if`；tuple 和 struct 字段仍执行谓词。此修正可能改变旧数据 wire shape，
调用方需先用旧格式解码持久化数据，再重新编码。

## 8. 格式层

- argv：启用脱敏时，启发式模式对未分类的非 Unicode 参数按 Secret 处理。显式模式保留
  `ArgvItem::plain` 的内容，并以有损 Unicode 转换展示；调用方必须显式分类敏感内容，或选择
  启发式模式。跨平台的非 Unicode OS 参数在 Unix 上包括非法 UTF-8，在 Windows 上包括未配对的
  UTF-16 surrogate。非 UTF-8 环境变量名独立于 argv 规则，仍保守分类为 Secret；disabled inspection
  跳过环境变量名分类。disabled 策略按既有契约恢复内容。进程脱敏对参数使用启发式 argv 规则，
  而不是 `redact_argv` 的显式模式；
- JSON：严格构造值树、递归字段分类、显式数字范围和共享结构预算；
- URI：使用 `fluent-uri` 解析，并分别处理 identity、path、query、fragment；
- HTTP：处理 URL、header 和 body，所有结果回到父事务。URL query 参数使用 query 规则；
  `application/x-www-form-urlencoded` body 中的 form 字段使用 body 规则。

`UriRedactionBoundary` 从应用策略快照派生有效 URI policy：强制启用保密策略、追加标准 URI
floor 并采用标准 masks，同时保留应用 limits 及 path/fragment 配置。标准字段 floor 不会强制隐藏
所有 path 或 fragment。准入决策应使用 inspection，并拒绝敏感或无法确定的结果；完整的脱敏文本也
不能证明 URI 语法有效。
通用 URI 查询 inspection 对组件只解码一层，并仅按解码后的外层键分类值；不会把值递归解析成 URL。
应用可将 `redirect` 等已知 URL 容器字段分类为 Secret，从而保护整个值。HTTP URL inspection 和渲染是
独立入口，会识别嵌套 HTTP URL。这是有意保留的格式边界，不代表通用 URI 已搜索所有值中的秘密。

HTTP body 内部实现按职责拆分：

- `src/formats/http/internal/http_policy_executor/body.rs`：准入结果分派和最终 publication；
- `json_body.rs`：JSON 与 NDJSON；
- `form_body.rs`：`application/x-www-form-urlencoded`；
- `multipart_body.rs`：multipart part、嵌套 content type 和文件内容；
- `text_body.rs`：text、binary 和 unsupported fallback；
- `url.rs`：URL、nested URL 和 query；
- `headers.rs`：header；
- `diagnostics.rs`：有界诊断文本与完成状态。

native `HeaderValue` 与文本 Content-Type inspection 都先原子准入 body capture 和 metadata 字节，
之后才解码或检查 metadata。输入被拒绝时只记录真实准入原因，不报告 `InvalidContentType`；
准入成功但 native header 非法时，先计费再记录该原因。

Body 准入阶段只解析一次顶层 Content-Type metadata，并保留其分类供渲染复用。Multipart 准入成功后，
还会将已校验的 boundary 和 form-data 要求与准入的 parts 一并保留。Renderer 复用这些 metadata；
独立的 inspection 操作仍自行分类。Header 参数扫描使用借用分段游标，校验每个参数值，只解码调用方
请求的值，并保留大小写不敏感的重复检测。

HTTP URL inspection 与 renderer 共用路径脱敏判定：非空 opaque path 可脱敏，hierarchical 根路径保留，
空 opaque path 本身不会被判为敏感。

这些模块共享私有 `HttpPolicyExecutor`，它只借用父 session 的 policy，不拥有 session，也不产生
公开 HTTP result。无效 content type、缺失 multipart boundary、非法 JSON/NDJSON 和截断输入均
通过安全 marker 与结构化 reason 表达。

Multipart 内嵌 JSON/NDJSON 的解析失败保留 `InvalidJson`，资源准入失败保留对应 limit reason。
嵌套 URL 渲染则把子操作的 `InvalidUri` 和 `DepthLimitReached` 原因合并到父结果。
Multipart framing 会先由借用的 segment 游标完整校验，再逐段消费。辅助 segment 状态不随原始
segment 数量增长；admitted slot 只为通过准入的 part 增长。顶层 form 字段使用深度 2，multipart
part 内的 form 字段在 inspection 与渲染中都使用深度 3。已准入的 JSON 与 NDJSON 值会保留并在渲染时复用。
form inspection 与渲染共享相同的原始段准入，因此段额度不足优先于语法分类，已准入段在两条路径中都只计费一次。
NDJSON 只保存非空值及其源行索引，空行单独计数，使连续空行的辅助空间保持常量；渲染通过有界 writer
恢复换行，multipart NDJSON 也保留源行位置。
非文本 opaque multipart part 无需 UTF-8 解码；敏感的非 UTF-8 part 使用其最终敏感等级对应的 opaque mask。

### 8.4 URL 解析基准结论

基准输入在计时外构造，分别测量 one-shot 和单项 batch。Criterion 每项使用 30 个样本、1 秒预热、
2 秒测量；环境为 Linux x86_64、Rust/Cargo 1.94.0。每轮命令为
`cargo bench --bench http_uri_bench --features http,uri -- --save-baseline rr04-before-N --sample-size 30 --warm-up-time 1 --measurement-time 2`。
下表各数值为均值点估计及 95% 置信区间，单位微秒，按第 1/2/3 轮排列。

| 场景 | One-shot 第 1 / 2 / 3 轮 | 单项 batch 第 1 / 2 / 3 轮 |
| --- | --- | --- |
| 短 URL | 28.92 [23.37, 34.82] / 43.63 [31.46, 57.88] / 39.09 [31.75, 47.10] | 26.75 [22.86, 31.06] / 29.85 [23.45, 36.37] / 53.58 [42.27, 65.48] |
| 128 项 query | 484.35 [374.84, 623.90] / 1040.61 [926.06, 1169.31] / 3605.74 [2812.33, 4453.14] | 1803.58 [1648.05, 1957.43] / 701.74 [535.35, 885.03] / 2967.35 [1593.08, 4852.11] |
| 三层嵌套 URL | 104.33 [88.78, 120.71] / 75.57 [58.85, 93.35] / 208.09 [165.37, 254.83] | 142.44 [115.09, 172.99] / 89.06 [63.23, 126.42] / 170.58 [123.05, 223.77] |

轮次间波动远大于预设的 5% 收益门槛，区间无法支撑稳定的优化前基线，因此没有测量或保留根 URL
复用候选。RR-04 以“核查完成，不做生产优化”闭环；基准保留，供后续受控对比使用。

来源截断元数据只由 `BodyCapture` 持有。当已捕获 body 超过父 runtime 的剩余输入额度时，父事务
会原子拒绝整段 body；renderer 不再维护第二套“部分输入”状态。native 与文本 inspection 的
Content-Type 字节也与 body 一起原子准入。已解析的来源截断 body 会保留
`SourceTruncated`；若输出也无法容纳，则同时报告 `OutputLimitReached`。URL 和 form
渲染发生输出截断时报告 `OutputLimitReached`，不会标为 `Complete`。

### 8.5 RRD-02 受控测量

一次受控测量使用 Rust/Cargo 1.94.0、x86_64 Linux。分配计数来自 test profile（`opt-level=0`、
`debug=0`）下的 HTTP 公共 body API；输入、策略和 native `HeaderValue` 均在每个计数窗口外构造。
以下为 alloc/realloc 调用数与累计请求字节，不是峰值内存：

| 工作负载与入口 | 优化前 | 优化后 |
| --- | --- | --- |
| 2,000 个未知参数，native/text/composer | 8,674 / 492,547 B | 2,326 / 99,497 B |
| 2,000 个未知参数，batch | 8,675 / 492,952 B | 2,327 / 99,902 B |
| 2,000 个未知参数，inspection | 4,336 / 246,158 B | 2,316 / 99,214 B |
| 100 个未知参数，native/text/composer | 474 / 28,179 B | 134 / 5,393 B |
| 16 KiB 未知 quoted 值，native/text/composer | 50 / 66,685 B | 20 / 622 B |

2,000 参数渲染场景的调用数下降 73.2%，请求字节下降 79.8%。独立 Criterion 测量使用 release bench profile、
`http,uri` features、30 个样本、1 秒预热及每个 workload 2 秒测量。数值为均值与 95% 置信区间，单位纳秒：

| 工作负载 | 优化前 | 优化后 |
| --- | --- | --- |
| 短 form metadata | 3,088.97 [3,058.76, 3,122.63] | 2,643.79 [2,622.07, 2,670.74] |
| 100 参数 form metadata | 54,763.99 [54,383.04, 55,166.29] | 24,404.54 [24,231.43, 24,601.92] |
| 2,000 参数 form metadata | 1,243,963.11 [1,236,343.94, 1,252,333.94] | 746,418.72 [701,032.48, 796,303.31] |
| Multipart metadata | 6,183.59 [6,064.10, 6,332.86] | 6,960.05 [6,587.75, 7,372.58] |

这些数据是单一环境中的实现观测，不构成其他平台的延迟或分配保证。本次 form workload 有改善；multipart workload 未显示延迟收益。

## 9. Feature 与兼容性

默认 feature 为空：

- `derive`：派生宏；
- `serde`：领域序列化适配；
- `bigdecimal`：BigDecimal 标量和等级能力，同时启用 `serde`；
- `json`：Serde JSON 与 `qubit-json`；
- `http`：包含 `json`，并增加 HTTP、URL、form/multipart 支持；
- `uri`：`fluent-uri` URI 支持。

公开入口位于 `Redactor`、composer、batch、inspection、policy 和 domain writer。format executor、
admitted tree、runtime session 和 sink 保持 crate-private。

0.8 的公开批处理入口为 `diagnostic_batch()`；`finish()` 使用默认诊断标记，
`finish_with_marker(marker)` 使用自定义标记。BigDecimal 能力通过独立的 `bigdecimal`
feature 启用，不再随仅需结构化序列化的 `serde` 消费者一同引入。直接 Serde 沿用 0.6 之后
引入的独立 `max_serde_payload_bytes` 预算；`max_output_bytes` 限制最终文本和 `to_json()`
编码。文本失败标记与原因按真实准入及输出拒绝生成。

开发期间，runtime 和 derive 包通过同仓库路径依赖相连，并保留现有版本约束供发布清单使用。
根包、derive doctest、fuzz 和 consumer fixture 因而都绑定到当前检出的候选源码。Cargo
规范化发布清单时会移除本地路径覆盖，保持先 derive、后 runtime 的发布顺序，且不产生 registry
依赖环。包回归会构建两个规范化 archive，并让临时 consumer 仅 patch 到解包 archive，运行
skip、keyed_by 和递归投影回归；这能验证 archive 内容，不代表 registry 解析已验证。先发布
derive 0.10，再移除 derive patch、针对 registry 重跑 consumer 回归，最后发布 runtime 0.10。
`cargo publish --workspace --dry-run --all-features` 也会验证规范化发布包，但不会上传。

## 10. 验证策略

`.infra/ci/cargo-matrix.json` 定义 `.infra/bin/ci-check.sh` 执行的兼容性检查；权威的
条目选择及其理由记录在 `.infra/ci/feature-matrix.md` 和 `.infra/ci/feature-matrix.zh_CN.md`。
该矩阵是精选集合，不是 feature 笛卡尔积：保留 derive 包和
`serde_json/arbitrary_precision` 专项检查、边界构建，以及
覆盖独立 feature 交互的定向测试。评审或修改矩阵项前应先阅读该说明；执行器在读取矩阵
的位置也提示了这一点。CI 会将项目 hook 和矩阵检查作为独立任务执行；Python 标准库校验器
检查矩阵配置结构以及 manifest feature、workspace package 引用是否有效，但不判断某个 feature 组合是否
合理或完整。新增条目的独有 `cfg`、API 或行为覆盖须记录在 feature-matrix 设计中。配置校验
只检查结构和引用，仍需 CI 实际成功执行每个配置项。
文档示例按真实依赖设置 feature gate。
项目 CI hook 还会运行 hook 接线测试、发布包检查器及其测试、文档示例校验，以及 fuzz crate 测试。

下游负向编译测试读取 Cargo JSON compiler message。只有在 fixture 源码具有 primary span、
且匹配预期 API 或 trait 的 rustc error 才算预期拒绝；指定错误码时还必须精确匹配。
Cargo 依赖解析失败和工具链失败均不能作为 API 拒绝证据。正向消费 fixture 同时验证
受支持 API 在相同环境下能够编译。

runtime 覆盖率门禁不使用文件白名单。单元与集成测试覆盖公开策略 builder、限制、领域 writer、sealed
capability、Serde shape、所有格式的正常与 fail-closed 路径，以及 composer/batch/inspection
发布约束。覆盖率要求为函数至少 95%、行和 region 均严格大于 90%。

fuzz target 分别覆盖直接 URI/URL、命令输入、混合事务序列、JSON 文本、HTTP body、multipart
body、隐藏的结构化 Serde map adapter，以及 derive/view/to_json 消费入口。
混合事务使用小预算边界并断言 inspected/output 上限及 Exhausted 原因；有效 NDJSON 还验证公开字段和无 InvalidJson。固定敏感值断言验证“不泄露”，任意字节路径验证确定性、
UTF-8 输出、直接 adapter 的有界行为和无 panic。Criterion workload 除标量、领域对象和 JSON 外，
还覆盖下游重度使用的 argv、环境变量、进程、HTTP 和 URI。CI 还执行格式、style、Clippy、测试、
rustdoc 与 doctest。消费 benchmark 分别测 view 创建、重复 Display/Serde、redact_text、to_json、
集合规模和输入/载荷/最终编码边界，构造置于计时外，不把耗时当作正确性门槛。

## 11. 有意不做的事情

- 不自动推断领域字段敏感性；
- 不提供绕开事务的公开 formatter 或可伪造摘要；
- 不承诺原值内存清零；
- 不把 `disabled()` 包装成授权系统；
- 不为 HTTP 或 JSON 建立独立于事务的公开输出模型；
- 不在预算耗尽后继续遍历不可信输入以追求更完整的诊断。

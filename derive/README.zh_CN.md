# qubit-redact-derive

[![Rust CI](https://github.com/qubit-ltd/rs-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/qubit-ltd/rs-redact/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://qubit-ltd.github.io/rs-redact/coverage-badge.json)](https://qubit-ltd.github.io/rs-redact/coverage/)
[![Crates.io](https://img.shields.io/crates/v/qubit-redact-derive.svg?color=blue)](https://crates.io/crates/qubit-redact-derive)
[![Rust](https://img.shields.io/badge/rust-1.94+-blue.svg?logo=rust)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![English Document](https://img.shields.io/badge/Document-English-blue.svg)](README.md)

`qubit-redact-derive` 为领域对象生成借用脱敏能力，为标量值对象生成 `RedactScalar`。
常规字段由业务开发者决定敏感性，复杂对象使用 `nested` 委托内部规则。

## 安装

推荐通过 runtime 重导出使用宏，无需再单独声明 derive crate：

<!-- redact-example: kind=cargo features=derive,serde,json -->
```toml
[dependencies]
qubit-redact = { version = "^0.12", features = ["derive", "serde", "json"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

此 runtime 版本使用 `qubit-redact-derive` ^0.12，与工作区共享版本一致。直接依赖
`qubit-redact-derive` 的应用应使用匹配的 `^0.12` 版本要求。

## 快速开始

<!-- redact-example: kind=run features=derive,serde,json -->
```rust
fn main() {
use qubit_redact::{Redact, Redactor};

#[derive(Redact)]
#[redact(serde, debug)]
struct Login {
    user: String,
    #[redact(level = "secret")]
    password: String,
}

let login = Login { user: "ada".into(), password: "raw-secret".into() };
let redactor = Redactor::standard();
let view = redactor.redact_view(&login);
assert!(!format!("{view}").contains("raw-secret"));
assert!(!format!("{login:?}").contains("raw-secret"));
let json = redactor.to_json(&login).expect("redacted JSON");
assert_eq!(json, r#"{"user":"ada","password":"<redacted>"}"#);
assert!(!serde_json::to_string(&login).expect("business JSON").contains("raw-secret"));
let output = redactor.redact_text(&login);
assert!(!output.text().as_str().contains("raw-secret"));
}
```

## 字段与容器属性

| 字段属性 | 作用与类型要求 |
| --- | --- |
| 无属性 | 文本使用普通 `Debug`；启用 runtime 的 `serde` feature 后，只要字段支持 Serde，视图即可按生成的脱敏投影序列化。 |
| `unmarked` | 使用普通 `Debug` 输出该字段，并阻止自动递归 `nested` 归一化；仍受普通输出所需 trait 约束。 |
| `level = "low"/"medium"/"high"/"secret"` | 对各叶子应用最终等级；支持基本标量、`RedactScalar` 和支持的递归容器。 |
| `level = "...", display` | 显式按 `Display` 文本处理，不要求该类型实现 `Debug` 或普通 `Serialize`。 |
| `skip` | 启用时省略；disabled 恢复字段。 |
| `nested` | 委托 `Redact`；结构化输出使用嵌套值生成的视图投影。 |
| `map` | 支持 key 为 `String`、`&str`、`Cow<str>` 的 `HashMap`/`BTreeMap`，以及外层 `Option`；value 需具备等级能力，放行文本还需 `Debug`。 |
| `map_key_level = "..."` | 固定每个 key 的等级，value 保持普通输出；键掩码可能碰撞并导致结构化序列化失败。类型约束和错误处理见[敏感 map 键说明](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.zh_CN.md#敏感-map-键)。 |
| `map_key_level = "...", map_value_level = "..."` | 分别固定 key、value 等级。 |
| `keyed_by = key` | 按实现 `AsRef<str>` 的兄弟 key 分类，仅用于具名字段；value 需具备等级能力和 `Debug`。 |
| `json` | 支持 JSON `String`/`str`/`Cow<str>`、已解析 `serde_json::Value`、引用和 `Option`；需要 `json` feature。 |

没有属性的受支持自递归字段会归一化为 `nested`，以继续应用子字段的脱敏规则。该识别基于语法，
不会解析任意类型别名。显式 `unmarked` 或自定义 Serde serializer 不触发此归一化。Serde view
投影支持直接自递归、`Option<Box<Self>>` 和 `Vec<Box<Self>>`；文本派生可识别的其他形状不一定
具备 Serde 递归投影能力。

容器属性包括 `debug`、`display`、`serde`、`transparent` 和 `crate = path`。
derive 会通过 Cargo metadata 查找 `qubit-redact` runtime；直接依赖 `qubit-redact-derive`
或重命名 runtime 依赖本身都不需要额外配置。只有 Cargo metadata 无法发现 runtime，或
wrapper crate 需要指向与自动解析结果不同的 runtime 路径时，才使用 `crate = path`。
runtime 的 `serde` feature 会为每个派生类型生成 `redact_view()` 的结构化脱敏能力。
`#[redact(serde)]` 额外让源对象自身的普通 `Serialize` 输出脱敏；未标注时，单独派生的普通
`Serialize` 保持原有行为。源对象本身不必可序列化，view 与 `to_json()` 只要求其脱敏投影
能够序列化。需要启用 runtime 的 `serde` feature；生成代码本身不要求直接依赖 Serde。
只有自己的代码使用 Serde trait 或派生宏时，才需直接声明 `serde`。
`transparent` 要求恰好一个字段，委托该字段的表示，本身不声明标量能力。
transparent 类型会像原生 Serde 一样忽略 `skip_serializing_if` 并转发所选字段事件。此前错误输出为 `null` 的空字段会恢复为字段本身的表示。脱敏专有的 `skip` 模式仍独立生效：启用时使用安全替代，disabled 时恢复字段。
derive 生成的 Serde 输出遵循 transparent 类型及 tagged/untagged enum 的标准表示事件和生效名称；JSON 结构形状保持不变。
`redact` 属性支持放在容器和字段上，不支持放在 enum variant 上。请把字段行为标注到 variant 内的字段；unit variant 没有可脱敏字段，应移除该属性。
内部标签变体支持 map/struct、unit、unit struct，以及包装 map/struct 的 newtype 载荷；标量包装仍拒绝。
表示说明见
[Serde 表示说明](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.zh_CN.md#内部标签枚举与-newtype-载荷)。
`debug` 不应与普通 `Debug` 派生同时使用，`serde` 不应与普通 `Serialize` 派生同时使用。

## 标量值对象

<!-- redact-example: kind=run features=derive,serde,json -->
```rust
fn main() {
use qubit_redact::{Redact, RedactScalar, Redactor};

#[derive(RedactScalar)]
struct Id(u64);

#[derive(RedactScalar)]
struct UserId { value: String }

#[derive(Redact)]
#[redact(serde)]
struct Account {
    #[redact(level = "secret")]
    id: Id,
    #[redact(level = "secret")]
    user_id: UserId,
}

let account = Account { id: Id(42), user_id: UserId { value: "raw-id".into() } };
assert_eq!(Redactor::standard().to_json(&account).expect("account JSON"),
    r#"{"id":"<redacted>","user_id":"<redacted>"}"#);
}
```

`RedactScalar` 要求恰好一个标量字段，支持具名和 tuple struct、多层标量包装。
它不生成普通 Debug、Display 或 Serialize，也不设置敏感等级；容器不能作为其内部标量。
第三方类型采用 `#[redact(level = "secret", display)]`。

`max_serde_payload_bytes` 限制结构化 Serde 的逻辑标量载荷；`max_output_bytes` 限制库生成的
最终文本或 `to_json()` JSON。两者默认均为 16 KiB，独立配置。直接序列化 view 或派生源对象时，
最终编码长度由调用方 serializer/writer 控制。详见用户手册的预算矩阵。

## 延伸阅读

参见[中文用户手册](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.zh_CN.md)、[英文用户手册](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.md)
与[运行时 README](https://github.com/qubit-ltd/rs-redact/blob/main/README.zh_CN.md)，了解预算、Serde 兼容性、快照和 disabled 行为。

## 测试

以下命令在仓库根目录（`derive/` 的上一级）运行。

```bash
# 使用默认 feature 集运行测试
cargo test

# 使用项目声明的全部 feature 运行测试
cargo test --all-features

# 格式化并运行完整项目 CI 检查（含 feature 矩阵）
./.infra/bin/align-ci.sh
./.infra/bin/ci-check.sh

# 检查代码覆盖率
./.infra/bin/coverage.sh
```

## 许可证

Copyright (c) 2025 - 2026. Haixing Hu. All rights reserved.

本项目基于 Apache License 2.0 授权。完整许可证文本请参阅
[LICENSE](LICENSE)。

## 贡献

欢迎贡献。请遵循 Rust API 指南，及时更新公共 API 文档与测试，并在提交
Pull Request 前运行 `./.infra/bin/align-ci.sh`格式化代码，运行`./.infra/bin/ci-check.sh`对齐CI要求。

## 作者

**Haixing Hu** - *Qubit Co. Ltd.*

仓库地址：[https://github.com/qubit-ltd/rs-redact](https://github.com/qubit-ltd/rs-redact)

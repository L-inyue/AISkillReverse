# AISkillReverse

面向 Web 接口与加密参数逆向的 **AI 技能库**。按平台分目录沉淀可复用的技能描述、方法论、逆向中间产物和工具脚本，方便 AI 助手在不同目标上复用同一套分析流程。

> 本项目仅用于**自有或已授权**平台/账号的技术研究与回归验证。请遵守目标站点协议与 robots.txt，控制请求频率，勿用于未授权访问、绕过风控或批量滥用。

## 目录结构

```text
AISkillReverse/
├── README.md
└── Xhs/                              # 小红书（Xiaohongshu）
    ├── reverse_process/              # 逆向中间产物：原始 JS、字节码、字符串表
    │   ├── fp_script.js              #   指纹采集相关脚本
    │   ├── main_interp.js            #   JSVMP 解释器片段
    │   ├── mnsv2_bytecode.hex        #   主 VM 字节码
    │   ├── mnsv2_eval.js             #   表达式/哈希求值相关脚本
    │   ├── small_bytecode.hex        #   SMALL VM 字节码
    │   ├── small_strings.json        #   SMALL VM 字符串表
    │   ├── small_vm_script.js        #   SMALL VM 完整壳
    │   └── vendor_dynamic.js         #   含签名入口的 vendor bundle
    └── reverse_toolkit/              # 可复用技能包
        ├── SKILL.md                  #   AI Skill 描述（七阶段方法论）
        ├── references/               #   详细方法论与案例
        │   ├── phases.md             #     七阶段流程详解
        │   ├── pitfalls.md           #     常见坑点与规避
        │   ├── controlled-experiments.md #  单变量对照实验方法
        │   └── case-study-xhs.md     #     小红书案例复盘
        └── scripts/                  #   通用分析脚本
            ├── crypto_primitives.py  #   RC4 / XXTEA / ARX / 自定义 Base64
            ├── recover_base64.py     #   从明文-密文配对反推字母表
            ├── vm_disasm.py          #   JSVMP 字节码反汇编框架
            └── experiment_ledger.py  #   对照实验台账
```

新增平台时按同样约定建顶层目录，例如 `Bilibili/`、`Douyin/` 等；目录名使用平台英文缩写或通用简称，并在该目录下保持 `reverse_toolkit/` + `reverse_process/`（必要时再加 `samples/`、`signer/`）的结构。

## 技能包怎么用

`reverse_toolkit/SKILL.md` 是面向 AI 助手的技能描述，定义了从“定义成功”到“沉淀归档”的七阶段流程。可以把它放到 CodeBuddy 的技能目录让助手自动加载：

```bash
mkdir -p ~/.codebuddy/skills/xhs-web-sign
cp Xhs/reverse_toolkit/SKILL.md ~/.codebuddy/skills/xhs-web-sign/SKILL.md
cp -r Xhs/reverse_toolkit/references Xhs/reverse_toolkit/scripts ~/.codebuddy/skills/xhs-web-sign/
```

工具脚本只依赖 Python 标准库，可直接运行：

```bash
cd Xhs/reverse_toolkit/scripts
python3 crypto_primitives.py      # 原语自检
python3 recover_base64.py         # 自定义字母表反推示例
python3 vm_disasm.py --help       # 字节码反汇编框架（需自备 opcode 表）
```

逆向中间产物（`reverse_process/`）用于改版比对和复杂原语还原。注意部分文件不是自包含的：例如 `main_interp.js` 需要依赖 vendor 脚本中的解码器与字符串表上下文，归档时应连同来源信息一起使用。

## 当前状态

- [x] 小红书：方法论、案例复盘、通用原语脚本、逆向中间产物
- [ ] 小红书：生产级签名器与脱敏回归样本
- [ ] 更多平台目录与平台专属技能

脚本为通用分析示例，接入具体平台时需要补充该平台的黑盒自检向量、真实样本和 opcode 表；结论必须带接口、版本、日期范围，禁止把单次观察写成绝对断言。

## 贡献规范

1. 一个平台一个顶层目录，目录内按 `reverse_toolkit/`（技能与工具）、`reverse_process/`（原始产物）、`samples/`（脱敏样本）、`signer/`（交付实现）组织。
2. 提交样本前必须脱敏：不得包含真实 Cookie、Token、账号密码、内网地址或个人数据。
3. 结论标注范围与强度：接口、版本、日期；观察 / 支持 / 排除 / 证明。
4. 中间产物保留来源 URL、抓取时间、文件哈希和版本号，便于改版后回归。

## 免责声明

本项目为技术方法论与工具沉淀，不提供任何未授权访问服务。使用者需自行确保其行为符合适用法律法规及目标平台条款；因使用本项目造成的任何后果由使用者自行承担。

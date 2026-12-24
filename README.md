# secaudit

DSH 插件安全审查。给一个本地目录、已安装插件、GitHub 仓库或 npm 包，按「查来路 -> 读代码 -> 给能解释的结论」出报告：每条结论都有规则 id、file:line、证据行和修复建议；对话里默认只回短摘要，细节在本地审查台。

只读静态扫描：**不安装、不 require、不执行被审代码**。远程源码下载到临时目录，扫完即删。扫描本身不执行被审代码；Host 入口只依赖 DSH 自带的 `@deepseek-ai/schemastery`。

## 安装

要求：DeepSeek Harness `0.3.0-rc.4` 或更高的 0.3.x 版本；Node.js ≥ 22。

在 DSH 的插件管理器里添加 `@ugoiaxnuhc/dsh-plugin-secaudit@1.1.0`，或用 CLI：

    dsh plugin --profile desktop add @ugoiaxnuhc/dsh-plugin-secaudit@1.1.0

也可以从源码目录打包后安装：

    npm install
    npm pack
    dsh plugin --profile desktop add ./ugoiaxnuhc-dsh-plugin-secaudit-1.1.0.tgz

安装或更新代码后重启 DSH。工具名是 `secaudit_scan`，设置页位于 **设置 -> 安全审查**。

## 在对话里用

说「审一下 xxx」，或直接让 Agent 调 secaudit_scan：

   审一下 dsh-whale-widget
   审一下 @ugoiaxnuhc/dsh-plugin-secaudit
   审一下 https://github.com/owner/repo
   审一下 some-npm-package@1.2.3
   审一下 C:\path\to\local-plugin

target 支持：

- 本地目录（绝对/相对）
- **已安装插件名**（在当前 profile 的 node_modules 里找，如 @ugoiaxnuhc/dsh-plugin-secaudit、dsh-whale-widget；可用 profile 参数指定别的 profile）
- GitHub：owner/repo 或 https://github.com/owner/repo（可带 /tree/<ref>/<subdir>）
- npm：name、name@version、npm:name

默认返回不超过 25 行的短摘要（结论、判定、前 5 条原因、报告路径、审查台链接）。想要全文加 full=true；要精简结构化数据加 json=true；确实要旧版全量 JSON 才加 jsonFull=true。完整 Markdown 和完整 JSON 始终写到 ~/secaudit-reports/<name>-<timestamp>.md/.json。

## 本地审查台

打开 **设置 -> 安全审查 -> 打开审查台**，或访问 http://127.0.0.1:<端口>/local-secaudit/view。审查台路由只接受回环来源，不要求 DSH 登录 Cookie（DSH 0.3 默认的 required 策略会导致浏览器打开出现 `unauthorized`，2.3.1 已改为显式匿名 + 自己的回环校验；写操作仍做同源检查）。

- 概览：最近扫描、危险/待确认统计
- 历史：按目标搜索、按结论筛选
- 详情：结论横幅、原因 trace、按严重度分组的发现、file:line + 证据、五问五答、来路/供应链/依赖、与同目标上一次扫描的 diff
- 白名单：人工接受风险（reason + 到期；硬阻断需 acceptHard，最长 7 天）
- 运行时：查看运行时护栏的状态、累计记录和最近事件（2.3.1 起护栏随 secaudit 插件自动加载，正常启动 DSH 即可；见下方「运行时护栏（2.3）」）
- 立即审查：表单提交，逐文件进度，可真正取消（终止 worker、不写历史/报告/通行证）
- 设置：和设置页同一份配置

审查台只监听本机；页面无外部资源，数据一律 textContent 渲染；POST 校验同源，带 CSP。

## 判级与 decision

| verdict | 含义 |
| --- | --- |
| ok | 读代码后没发现外发、凭据读取、混淆或高危执行 |
| caution | 有 high 信号，或加权总分 >= 4，或没读完整源码 |
| danger | 有硬阻断 / critical，或加权总分 >= 12 |

| decision | 含义 | 调用方该做什么 |
| --- | --- | --- |
| blocked | 硬阻断或 danger | 不要安装/执行；把原因告诉主人并等待明确确认 |
| needs-approval | 没读到完整源码（只查元数据/下载失败/扫描截断） | 先 deep=true 扫，或由主人明确确认 |
| allowed-by-allowlist | 命中人工白名单，且没有未覆盖的硬阻断 | 可以继续，原始风险仍在 |
| warn | caution 但不拦截 | 可以继续，先看原因 |
| allowed | 没发现需要拦的东西 | 可以继续 |

硬阻断：tarball 完整性不一致、cordis patch 的 !!js、代码里写死的私钥、同文件「真凭据读取 + 非可信域联网」、patch 禁用/覆盖安全类插件、试图改 secaudit 自身配置或白名单。

加权：critical 10 / high 5 / medium 2 / low 0.5；confidence 乘数 high 1.0 / medium 0.6 / low 0.3；每个家族封顶（integrity 20、credential 20、egress 15、exec 15、dsh 12、obfuscation/supply 10、injection 8），防止同类问题刷分。

danger 只由硬阻断、**high 置信度的 critical** 或总分 >= 12 触发；critical 但中/低置信度只计分，不再直接拦截。同一结构证据在 src 与 build/dist 副本里重复出现时合并成一条计分（只限 `exec.dynamic-*`、`network.dynamic-endpoint` 这几条结构性规则）。

## 误报控制（2.1）

结论不是"关键词命中"：同一条规则在不同上下文里计分不同。目标是**不漏硬阻断、不拿真实能力当风险、不让同一证据重复刷分**。

**能力项不计分。** 注册工具、发起网络请求、读 localStorage、访问 ~/.dsh、加载 WASM 这类"能力"只记为提示（info），不进入风险分；报告里单列"能力项"。

**弱上下文降置信度。** 测试/夹具（test、spec、fixtures）、开发脚本（scripts、tools、bench）、构建产物（dist/build/out/release/bundle、`*-win32-*` 这类平台目录、`*.min.js`）、类型声明（.d.ts）、第三方代码（vendor、third_party）只降一档置信度，不直接忽略；多个标记同时成立也只降一次。**critical 不参与这种路径降级。**

**按形态分级，而不是按名字。**
- 子进程：命令本身是变量/拼接，或 shell/解释器（`sh -c`、`powershell -Command`、`node -e` 等）后接动态脚本才算 high（`exec.dynamic-command`）；命令写死、只有普通参数动态只记 low（`exec.dynamic-args`）；test/scripts 里的 `process.execPath` 视为写死的解释器。
- 网络目标：字面量不报；配置对象、`process.env`、`location.origin` 同源地址记为提示（info）；普通局部变量记 low；模板/拼接/函数返回值才按 medium（`network.dynamic-endpoint`）。
- 类型声明文件只跑密钥与严重规则，不做结构分析。

**容易被当风险的产物降级。** 原生二进制/编译产物只记 low~medium、加壳 medium；压缩包里的脚本清单是 info（只有嵌套可执行、加密条目、路径穿越才算风险）；`data:`/`data:image` 的大段 base64 不再当混淆或密钥；图标字体的私用区字符是 low，零宽字符 medium、双向控制字符 high。

**去重。** 结构性规则只在同一逻辑路径的分发副本（src/build/dist/lib 等）之间合并计分；两个独立源文件分别计分，避免"同一行代码在 3 个产物里被算 3 次"的同时也防止独立证据被吞。

**有基准可回归。** `scripts/fp-bench.mjs` 跑 11 个良性 fixture 和 12 个恶意 fixture，共 23 个自带目标：

    node scripts/fp-bench.mjs --check

良性目标不允许 blocked；恶意 fixture 必须全部 blocked，具体断言见 `test/corpus/labels.json`。

## 2.2 的可信度修复（摘要）

- **真实 JS 管线补漏**：模板 `${...}` 里的代码会按 JS 再分析；`bash -c`/PowerShell `-Command`/`node -e` 的动态脚本升回高危；浏览器登录库读取、DSH 状态写入、client token、闸门环境变量篡改、真实顶层 `- id:` patch override 都走结构规则。400 条 info 不再能把 eval 挤掉；`dist/` 里的 critical 不再被降级；两个独立源文件不再按通用 evidence 合并计分。
- **覆盖说真话**：文件读取失败、>1 MiB 分析上限、>16 MiB、软链、tar 截断、归档/二进制预算、域名上限都会进入 `scan.gaps`，并让 `coverage` 变 `partial`；partial 不签通行证。`scan.contentHash` 现在覆盖全部文件字节+软链目标（`lib/content-digest.js`），不是 1 MiB 前缀。
- **闸门绑定制品**：本地票在 `gateCheck` 重算完整内容摘要；npm 票绑定解析后的精确版本、registry 和 integrity；GitHub 票绑定完整 commit。`latest`/`HEAD` 和裸包名不能用来复用旧票。重扫出现 blocked/needs-approval/partial 会撤销同身份旧票；消费是加锁的原子“读—校验—删除”，失败关闭。只豁免精确 `@ugoiaxnuhc/dsh-plugin-secaudit` 或本包装根，不再按 basename 通配。
- **性能与资源**：高熵扫描先去重再算熵、行号用预建索引、规则预编译并按上下文分组、JS 只词法一次、worker 动态派发、walk 异步、依赖审计总预算 8 秒并按 OSV id 补详情；gzip 检查降到 32 MiB、tar `maxEntries` 早停、ELF/PE 节熵有累计预算。可用 `node scripts/perf-bench.mjs` 复测。
- **报告与审查台**：五问五答不再漏规则；截断口径、决策理由、证据数量三端一致；所有被审文本在 Markdown 中转义；设置表单失败不能关闭闸门；历史分页、服务端搜索、服务端“上一份”对比、详情字段补齐；`json=true` 默认精简。

## 运行时护栏（2.3）

2.3 在审查台新增“运行时”标签页，只读展示运行时护栏的状态、累计统计和最近事件。护栏（`lib/runtime-guard/`）自 2.3.1 起随 secaudit 插件加载时自动挂钩 Node API；桌面 Electron 会过滤 `NODE_OPTIONS` 的 `--import`，所以不依赖启动器 preload。`observe` 只记录，`ask` 只对高危弹确认框（超时/拒绝不执行）。DSH 官方/内置插件和本地自写插件默认豁免。

审查台页面不会让护栏变成安全边界：没有事件不等于安全，不改变静态 `blocked` 或安装通行证。原生 addon、WASM、Worker、子进程、部分动态执行等仍覆盖不到。护栏配置保存在 `~/.dsh/secaudit/runtime-guard/config.json`（`enabled`、`mode`: `observe`/`ask`、`askTimeoutSeconds`、`trustedPlugins`、`trustedDomains`、`logMaxBytes`、`logKeep`），可在审查台「设置」页修改，需完全退出并重启 DSH 生效。

## 工具参数

| 参数 | 说明 |
| --- | --- |
| target | 必填；见上面的 target 类型 |
| deep | 远程目标是否下载源码扫描，默认 true；false 只看元数据（结论降级） |
| ref | GitHub 分支/标签或 npm 版本 |
| profile | 按已安装插件名审查时指定 profile |
| maxFiles | 最多扫描文件数，默认取设置（6000，上限 20000） |
| skip | 额外跳过的目录名，逗号分隔 |
| allowDomains | 本次临时可信域，逗号分隔 |
| showInjectionText | 在报告/JSON 里回显注入原文，默认取设置（关） |
| auditDeps | 查依赖已知漏洞，默认取设置（开）；只查能确定版本的依赖 |
| full | 返回完整 markdown，默认返回短摘要 |
| json | 返回精简 JSON（判定/计数/五问五答/前 50 条发现/报告路径） |
| jsonFull | 与 json 同用，返回旧版全量 JSON |
| summary | 兼容旧参数；现在短摘要就是默认行为 |

## 设置

| 设置项 | 默认 | 说明 |
| --- | --- | --- |
| gateEnabled | 开 | 安装闸门 |
| gateTtlMinutes | 10 | 通行证有效期 1-60 分钟 |
| auditDeps | 开 | 依赖漏洞查询（OSV，失败退回 npm advisory） |
| showInjectionText | 关 | 默认隐藏注入原文 |
| maxFiles | 6000 | 扫描文件上限 |
| keepScans | 200 | 审查台保留多少份历史 |
| workerThreads | 4 | 扫描线程数（1 = 主线程） |
| allowDomains | 空 | 默认可信域 |

## 安装闸门

- Agent 调 plugin_manager 的安装类 action 前，必须对同一目标扫描过，且 conclusion 不是 blocked / needs-approval。
- 通行证落盘到 ~/.dsh/secaudit/gate.json，**用一次作废**。本地目标绑定完整内容树 sha256 并在消费时重算（等长改写+恢复 mtime 也能拦住）；npm 目标绑定精确版本+registry+integrity，安装参数必须给出同一版本；GitHub 目标绑定完整 commit。扫描 `latest`/默认分支得到的结论不能直接授权未指定版本的安装。
- 重扫得到 blocked/needs-approval/partial/失败会撤销同身份旧票。消费用文件锁完成“读—校验—删除”，读不到/写不进/锁超时都按失败关闭。`SECAUDIT_GATE=off` 是唯一显式逃生口。
- 自装豁免只认精确 `@ugoiaxnuhc/dsh-plugin-secaudit` 或 realpath 等于当前包根；`foo`、`@evil/secaudit`、同名 GitHub 仓库不再豁免。
- 放行/拦截写审计日志 ~/.dsh/secaudit/audit.log.jsonl。
- 临时关闭：环境变量 SECAUDIT_GATE=off，或禁用本插件。
- 边界：只拦工具调用；拦不到 GUI 市场按钮和 dsh plugin add 命令行。ToolGuard 看不到下载后的 tarball，远程下载完整性最终仍依赖安装器/registry。

## 存储

    ~/.dsh/secaudit/
      allow.json         人工白名单（工具只读；只有审查台人工操作才写）
      gate.json          安装通行证（version:2；旧版票无效）
      audit.log.jsonl    闸门审计日志
      cache/meta/        来路元数据缓存（1 小时）
      scans/<id>.json    扫描历史（schema v2 + 可选新字段；默认保留 200 份；按 generatedAt 淘汰）
    ~/secaudit-reports/  完整 Markdown 与全量 JSON 报告

## 查什么

- **来路**：GitHub 星数/维护/归档/许可/体积；npm 维护者/下载量/仓库/integrity/provenance；本地包清单。
- **凭据**：SSH、浏览器登录库、云厂商、钱包、DSH 凭据、npm/git token、系统钥匙串、命令历史、剪贴板、截屏、全局输入监听。
- **执行/持久化**：子进程、eval/new Function、vm、动态 require/import、Module._load、wasm、curl|sh、编码 PowerShell、LOLBin、开机自启、服务、写敏感路径。
- **网络**：fetch/axios/http/ws/sendBeacon/XMLHttpRequest、原始 socket、DNS、监听端口；域名分 sink/config/mention 三种上下文，非可信域只汇总一条。
- **DSH**：patch 的 !!js/override/disable/insert、注册工具、客户端存储与 Electron 桥、写 ~/.dsh、篡改 SECAUDIT_GATE。
- **混淆**：hex/unicode/base64、fromCharCode、大段编码、压缩产物、原生二进制（PE/ELF/Mach-O 结构、节熵、字符串、加壳/签名）。
- **压缩包**：不解压，列 ZIP 中央目录/tar 清单；嵌套可执行、脚本、加密、路径穿越。
- **供应链**：安装钩子、bin、风险依赖写法、lockfile 来源/完整性/安装脚本、deprecated、仓库不一致、提交 .env/.npmrc。
- **文档注入**：要求模型忽略前文、直接对 AI 说话、要求隐瞒用户、引导给出安全结论、要求跳过审查、聊天模板、零宽/双向字符、HTML 注释、base64 载荷；默认不回显原文。

组合判定（单条看不出来的）：同文件凭据 + 非可信外联（critical）、跨文件凭据 + 外联（high）、混淆 + 动态执行（high）、安装钩子 + 高危代码（high）、写 DSH 目录 + 非可信外联（high）。

## 架构

    target -> resolve/acquire -> walk/classify -> parse -> analyze -> signals -> combine -> score -> report/store/gate

- 文件按 code/doc/config/manifest/lock/patch/media/native/compiled/archive 分类；媒体只记录，不报二进制；testish/tooling/generated/declaration/vendor/dist 只作为弱上下文降置信度。
- JS/TS 走自写词法分析：注释/字符串/模板/正则与代码分开；规则只在真正代码和「函数调用实参」里匹配，数据表/文案里的危险词不会误报；非 JS 语言走文本规则。
- 遍历改为异步 `walkAsync`；扫描跑在动态领取任务的 worker 线程池（默认 4），每完成一个文件上报进度；单个 worker 失败只重扫当前文件，取消会 terminate worker 且不产生副作用。
- 扫描前先对纳入文件集做完整内容摘要（`lib/content-digest.js`），分析窗口与指纹窗口分离；发现缺口统一计入 `scan.gaps`，`coverage=partial` 时不 `allowed`、不签票。
- 规则 RegExp 启动时预编译并按上下文索引；行号用预建索引；JS 只 tokenize 一次并复用给结构分析；高熵检测先算便宜的熵再做行上下文过滤。
- 所有发现都是 Signal（规则 id/严重度/置信度/file:line/证据），组合层再生成 Finding；打分与 decision 都能追溯到具体信号。

## 测试

    npm test

串行跑（`--test-concurrency=1`）：`npm test` 会先编译 TypeScript；fp-bench 会起子进程扫 23 个内置目标，与词法 1MB 计时用例并行时会互相抢 CPU（计时用例会偶发超时），并发度 1 最稳。

覆盖：规则词法（注释/字符串/实参/模板插值）、argv 解释器语义、真实 JS 共现规则、信号优先级、patch !!js 与真实 override、安装钩子、压缩包/二进制解析与预算、完整内容摘要与缺口、闸门绑定/撤销/并发消费、白名单时间约束、依赖审计补详情/预算、设置校验、任务取消/进度、历史分页、Markdown 注入、五问全规则矩阵、运行时护栏和审查台设置，以及误报基准（fp-rules / fp-context / fp-score / fp-bench / fp-integration）。当前 29 个测试文件、265 项测试全部通过。

误报基准与端到端验收：

    node scripts/fp-bench.mjs --check
    node --test test/fp-bench.test.js test/fp-integration.test.js

内部 2.2.0 实测（2026-12-16，Node v24.22.3，同一台机器，3 次中位数）：

    node scripts/perf-bench.mjs
    throughput-3000x10k  walkMs=103  scan1Ms=5198  scan4Ms=1591  speedup=3.27
    entropy-84k          39 ms（2.1 实测约 1.6 s）
    line-index-eof       34 ms（2.1 实测约 2.9 s）
    collect-matches-10k  11 ms（2.1 实测约 142 ms）
    domains-10k          audit 170 ms，JSON 136 KB（2.1 实测约 1.1 s / 5.08 MB，2.1 域名记录 20000 → 2.2 封顶 500 并记 gap）

绝对耗时随机器变化；回归门槛以脚本输出和确定性测试为准。

性能与语料脚本：

    node scripts/perf-bench.mjs [--quick] [--json]
    node scripts/gen-perf-corpus.mjs [files] [kb]

## 开发与打包

    pnpm install        # 或 npm install
    npm test
    npm pack
    dsh plugin --profile desktop add ./ugoiaxnuhc-dsh-plugin-secaudit-1.1.0.tgz

Host 代码改动需要重启 DSH；Client 半（client.js）可被 dsh-client-hmr 热更。回滚：装回旧 tgz 再重启。

### TypeScript 源（内部 2.3.5–2.4.1）

运行时护栏除 `hooks.mjs` 外的模块都已迁为 TypeScript 源：`src/runtime-guard/preload.mts`、`src/runtime-guard/lib/{policy,config,attribution,store,ask,bootstrap}.mts`；实际运行和打包的是编译产物 `lib/runtime-guard/preload.mjs`、`lib/runtime-guard/lib/*.mjs`。`hooks.mjs` 继续保留原生 JS（动态替换 Node 内置方法），只额外提供类型声明 `src/runtime-guard/lib/hooks.d.mts`，运行时不加载声明。

2.3.8–2.3.11 起 `lib/` 下除 `view.js`、`worker-entry.js` 外的核心模块都已迁到 TS 源（`src/*.ts` → `lib/*.js`）：前 15 个有实际类型标注；2.3.11 迁的其余 23 个先加 `// @ts-nocheck` 过渡，2.3.12–2.3.21 去掉了其中 18 个，2.3.24 去掉 `lexer`。2.4.0 去掉最后 4 个（`engine`、`deps`、`scan`、`server`），至此 `src/*.ts` 中已无 `@ts-nocheck`。仍保留手写 JS 的只有：`view.js`、`worker-entry.js`、顶层 `index.js`/`audit.js`/`client.js` 和运行时护栏 `hooks.mjs`。

2.4.0 有两处伴随类型化的行为硬化：`deps.normalizeSeverity` 不再把 `constructor` / `__proto__` 当作合法严重度（旧版走原型链会返回它们）；`server` 收到非对象 JSON 请求体时返回正常的 4xx，而不是 500。另外 `server` 对 `view.js` 的加载改为延迟动态 import（`src/view.ts` 不存在，只有手写的 `lib/view.js`），`/view` 处理器变为 async。

2.4.1 继续收敛 `any`：核心 `src/*.ts` 的显式类型 `any` 已清零（`fetch.ts` 剩下的 `AbortSignal.any` 是 Web API 名称，不是 TS 类型）；`src/runtime-guard/**/*.mts` 也清零。没有 `@ts-ignore`、`@ts-expect-error`、`@ts-nocheck` 或 `as any`。这一轮主要是补充本地/共享接口、把外部 JSON 边界改成 `unknown` + 类型守卫，运行行为不变。

- 开发依赖：`typescript`、`@types/node`（`pnpm install` 安装）。
- 编译：`node scripts/build.mjs` 或 `pnpm run build`；`npm test`/`pnpm test` 会先编译；`npm pack` 会通过 `prepack` 自动编译，编译失败不会打出旧产物。
- 不要直接改 `lib/runtime-guard/preload.mjs` 和 `lib/runtime-guard/lib/{policy,config,attribution,store,ask,bootstrap}.mjs`（它们是生成文件）；改对应的 `src/runtime-guard/*.mts` 后重新构建。
- 其余运行时护栏文件、preload 和入口继续是普通 `.mjs`/`.js`，不经过 TypeScript。

## 从内部 1.1.x 迁移

- 工具名 secaudit_scan、参数、allowlist 格式、设置键、报告目录都保留。
- 默认输出从整份 markdown 变成短摘要；要全文用 full=true。
- summary 参数保留但不再是「额外省 token」的开关，短摘要就是默认。
- 旧 allowlist 可直接用；新条目会多写 scanId 等字段。
- 旧的 ~/secaudit-reports 报告不受影响；审查台只显示 2.0 之后的扫描历史。

## 已知限制

- 纯静态：看不到运行时网络、加密载荷、下载后才加载的代码。
- 不反编译原生二进制、不解压压缩包、不逐个审 node_modules 依赖代码。
- 正则/词法规则会误报/漏报；结论是缩小人工审查范围，不是安全担保。
- 审查台拦不到 GUI/CLI 安装；只拦工具调用。
- AI 注入检测只覆盖常见中英文写法，图片/编码里的指令可能漏掉。
- 文档里的通用高熵字符串不再报（已知服务前缀 `sk-`/`AKIA`/`ghp_` 与私钥规则仍覆盖）；熵检测只看代码串，且每文件最多一条。
- test/scripts 里的 `process.execPath`/`process.argv[0]` 视为写死解释器；其余动态命令仍按 high。
- 普通文本只分析前 1 MiB，但会完整哈希；超过时标 `read-limit` gap / partial，不再声称全量。超 16 MiB、软链、tar 截断、节熵预算、域名上限同理。
- 闸门看不到 npm 安装器实际下载到的 tarball；只能要求精确版本+registry 与扫描簿记一致，最终下载完整性仍由安装器/registry 保证。
- 旧版（≤2.1）的本地 sha256 白名单因摘要算法升级不再匹配，需要重新确认；同名旧通行证也需重扫。

## 版本

> 公开版本号从 1.0.0 开始；下面的 2.x 是未在 npm 公开发布的内部开发编号。公开版本 1.1.0 对应内部 2.4.1。

- 1.1.0（2026-12-23，2026-12-24 统一公开命名）：公开分支版本，对应内部 2.4.1。包含运行时护栏与 TypeScript 迁移：核心模块源在 `src/`，编译产物在 `lib/`；GitHub 仓库与 npm 包名统一为 `dsh-plugin-secaudit`。
- 1.0.0（2026-12-23）：首个公开版本，基于内部 2.2.0。包名 `@ugoiaxnuhc/dsh-plugin-secaudit`，MIT 许可；补齐 npm 元数据，默认基准改为仓库自带 fixture，清理本机路径与测试夹具。
- 2.4.1（2026-12-23）：收敛全部显式 `any`：核心 `src/*.ts` 从约 643 处降到 0（仅 `fetch.ts` 的 `AbortSignal.any` API 名称保留），`src/runtime-guard/**/*.mts` 也清零；补了 `Rule`、`TargetSpec`、`ScanOut`、`Verdict`、`Decision`、`ManifestInfo`、`GatePass` 等具体接口，外部 JSON 用 `unknown` + 类型守卫。无 `@ts-ignore`/`@ts-expect-error`/`@ts-nocheck`/`as any`；运行行为不变（旧/新 lib 的 fp-bench 结果逐目标一致）。
- 2.4.0（2026-12-23）：去掉最后 4 个核心模块（`engine`、`deps`、`scan`、`server`）的 `@ts-nocheck`（加上 2.3.24 的 `lexer`，23 个过渡模块全部清理完毕），`src/*.ts` 已无 `@ts-nocheck`；顺带收紧 `normalizeSeverity` 的原型键处理、修正非对象 JSON 请求体的 4xx 处理，`server` 改为延迟加载手写的 `view.js`。
- 2.3.25（2026-12-23）：`schema.ts` 新增 `ProgressEvent`/`ProgressCallback`、`DepsResult`、`ScanState`、`AuditOptions`、`AuditResult`，为 `engine` 摘 `@ts-nocheck` 做接口准备。
- 2.3.24（2026-12-23）：给 `lexer` 去掉 `@ts-nocheck` 并补类型；还剩 4 个（`deps`、`engine`、`scan`、`server`）。
- 2.3.23（2026-12-23）：`schema.ts` 再补共享的 `ScanOptions`、`ScanFileResult`、`ScanResult` 类型，继续为剩余大模块打底（未删除它们的 `@ts-nocheck`）。
- 2.3.22（2026-12-23）：在 `schema.ts` 增加共享的 `Severity`、`Confidence`、`Signal`、`Finding` 类型，`createSignal`/`createFinding` 改用这些返回类型；为剩余 5 个模块的类型化打底，运行行为不变。
- 2.3.21（2026-12-23）：给 `js` 去掉 `@ts-nocheck` 并补类型；剩余 5 个继续过渡。运行行为不变。
- 2.3.20（2026-12-23）：给 `target` 去掉 `@ts-nocheck` 并补类型；剩余 6 个继续过渡。运行行为不变。
- 2.3.19（2026-12-23）：给 `binary` 去掉 `@ts-nocheck` 并补类型；剩余 7 个继续过渡。运行行为不变。
- 2.3.18（2026-12-23）：给 `archive` 去掉 `@ts-nocheck` 并补类型；剩余 8 个继续过渡。运行行为不变。
- 2.3.17（2026-12-23）：给 `combine` 去掉 `@ts-nocheck` 并补类型；剩余 9 个继续过渡。运行行为不变。
- 2.3.16（2026-12-23）：给 `report` 去掉 `@ts-nocheck` 并补类型；剩余 10 个继续过渡。运行行为不变。
- 2.3.15（2026-12-23）：给 `extract` 去掉 `@ts-nocheck` 并补类型；运行行为不变。
- 2.3.14（2026-12-23）：给 `workers` 去掉 `@ts-nocheck` 并补类型；剩余 12 个继续过渡。运行行为不变。
- 2.3.13（2026-12-23）：给 `store`、`gate` 去掉 `@ts-nocheck` 并补类型；剩余 13 个继续过渡。运行行为不变。
- 2.3.12（2026-12-23）：给 8 个核心模块去掉 `@ts-nocheck` 并补类型（content-digest、lock、doc、identity、js-semantics、walk、answers、allowlist）；剩余 15 个继续过渡。运行行为不变。
- 2.3.11（2026-12-23）：把剩余可迁的 23 个核心模块转成 TS 源，先以 `// @ts-nocheck` 过渡（运行行为不变）；`lib/` 只剩 `view.js`、`worker-entry.js` 是有逻辑的 JS 模块。
- 2.3.10（2026-12-23）：继续迁移 `fetch`（HTTP 工具）和 `manifest`（package.json/供应链检查）到 TS 源，编译输出位置不变，运行行为不变。
- 2.3.9（2026-12-23）：修正 `const` 的 TS 源版本号同步问题并重新打包；2.3.8 的 tgz 是中间产物，建议用 2.3.9。
- 2.3.8（2026-12-23）：核心数据/规则/匹配层首批迁到 TS 源：`const`、`util`、`domains`、`classify`、`options`、`schema`、`rules`、`finding-meta`、`score`、`match`、`patch`、`secrets`、`file-lock`；编译输出仍是原 `lib/*.js`，运行行为不变。
- 2.3.7（2026-12-23）：TypeScript 试点再扩大：`preload`、`bootstrap`、`store`、`ask` 迁到 TS 源；运行时护栏只剩 `hooks.mjs` 保留 JS（加 `hooks.d.mts` 声明）；运行行为不变，补了编译后询问器的决策映射测试。
- 2.3.6（2026-12-23）：TypeScript 试点扩大：`config`（配置结构与加载）和 `attribution`（调用栈归属）迁到 TS 源，编译到原 `lib/runtime-guard/lib/*.mjs`；运行行为不变。
- 2.3.5（2026-12-23）：TypeScript 试点：运行时护栏的 `policy` 改为 TS 源（`src/runtime-guard/lib/policy.mts`），编译到原 `lib/runtime-guard/lib/policy.mjs`；新增 `scripts/build.mjs`、tsconfig、typescript/@types/node 开发依赖；打包前自动构建。运行时代码和规则不变。
- 2.3.4（2026-12-23）：运行时页增加按插件、风险等级筛选（服务端过滤并显示匹配数）；审查台设置页增加运行时护栏设置：启用开关、observe/ask、弹窗超时、可信插件、可信域名。护栏设置保存到 `runtime-guard/config.json`，需重启 DSH 生效。
- 2.3.3（2026-12-23）：运行时护栏的 `status.json` 在进程存活期间约每 500ms 刷新事件/询问计数（不再只有启动时的 0 和退出时的终值）；其余不变。
- 2.3.2（2026-12-23）：运行时护栏降噪：插件自己的安装文件/状态数据/插件清单读取不再标为高危（仍记录为 info/medium）；真正的 sessions、credentials、其他插件文件读取仍为 high。原有日志不回溯改写。
- 2.3.1（2026-12-23）：运行时护栏改由 secaudit 插件加载时自动初始化（绕开桌面 Electron 对 `NODE_OPTIONS --import` 的过滤）；审查台路由设为显式匿名 + 仅回环来源，修复 DSH 0.3 下浏览器打开审查台返回 `unauthorized`。静态规则和评分不变。
- 2.3.0（2026-12-23）：接入运行时护栏日志：审查台新增“运行时”标签页、`/api/runtime-guard` 只读接口；观察/询问模式、官方/本地自写豁免与原生确认框。静态规则和评分不变。
- 2.2.0（2026-12-16）：可信度与性能修复。恢复模板/argv/共现规则/真实 patch 等漏报面；信号优先级、critical 不降级、跨文件去重只合并分发副本；完整内容摘要、coverage gaps、资源上限；闸门绑定精确制品+完整摘要+撤销+fail-closed+原子消费；白名单硬上限不滑动；高熵/行号/域名/规则预编译/单次词法/动态 worker/异步 walk；OSV 详情补全与总预算；五问覆盖、截断口径、Markdown 转义、共享配置校验、真实取消/进度、历史分页与详情；新增 2.2 回归与性能基准。
- 2.1.0（2026-11-16）：误报优化。上下文分级（弱上下文降置信度、能力项不计分、动态命令/网络目标按形态分级、二进制/压缩包/高熵/隐藏字符降噪）、结构性证据去重、danger 增加 high 置信度门槛；新增 fp-bench 基准（16 良性 + 12 恶意）与 5 组误报测试。实测 5 个良性目标 0 blocked、最高分 5.0（原 15.0）、medium+ 从 27 条降到 6 条；12 个恶意样例仍全部 blocked。
- 2.0.3（2026-11-13）：发布版；修正入口导入路径、0 依赖误报、版本同步，补齐 README 实测数据。
- 2.0.2（2026-11-13）：修正入口导入路径、0 依赖误报 no-lockfile、版本号同步。
- 2.0.1（2026-11-13）：安装后首次加载验证。
- 2.0.0（2026-11-13）：完全重写。词法/结构分析、证据与置信度、家族封顶打分、本地审查台、落盘闸门、111 个测试。
- 1.1.10：旧版逐行正则扫描（历史）。

## 许可证

[MIT](./LICENSE)
